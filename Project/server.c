#define _POSIX_C_SOURCE 200809L
#define _FILE_OFFSET_BITS 64
#include "protocol.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#ifndef DEBUG
#define DEBUG 1
#endif

enum {
    MS_PER_SECOND = 1000,
    NS_PER_MS = 1000000,
    MAX_POLL_WAIT_MS = MS_PER_SECOND,
    ACK_SEQ_SIZE = sizeof(uint64_t),
    MAX_SESSIONS = 64,
    ACTIVE_IDLE_MS = 60 * MS_PER_SECOND,
    FIN_LINGER_MS = RUDP_RETRY_MS * RUDP_MAX_ATTEMPTS + 3 * MS_PER_SECOND
};


/*구조체 packet*/

struct packet {
    uint16_t type;
    uint16_t length;
    uint32_t session_id;
    uint64_t seq;
    const uint8_t *payload;
};

enum session_state { UNUSED, RECEIVING, COMPLETED };

_Static_assert(RUDP_WINDOW > 0 && RUDP_WINDOW <= 32, "수신 윈도우는 32비트에 들어가야 합니다.");



/*구조체 session*/

struct session {
    enum session_state state;   /*세션 상태*/
    struct sockaddr_in peer;    /* 클라이언트 ip, 포트*/
    uint32_t id;                /*세션 ID*/
    FILE *file;
    char name[RUDP_MAX_NAME + 1];
    uint64_t total_size;
    uint64_t bytes_written;
    uint64_t expected_seq;     /* 아직 기록하지 못한 가장 작은 번호 */
    uint32_t received;         /* 비트 i는 expected_seq + i의 기록 완료 여부 */
    unsigned pending_ack;
    int64_t ack_due_ms;
    int64_t expires_at_ms;
};


/*구조체 server*/

struct server {
    int socket_fd;
    int dir_fd;
    struct session sessions[MAX_SESSIONS];
};

static volatile sig_atomic_t stop_requested;

/* SIGINT·SIGTERM에서는 종료 표시만 한다. 파일 정리는 수신 루프를 빠져나온 main이 맡는다. */
static void request_stop(int signo)
{
    (void)signo;
    stop_requested = 1;
}

/* 단조시각을 now 구조체에 저장 (타임아웃 계산) */

static int64_t monotonic_ms(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) < 0)
        return -1;
    return (int64_t)now.tv_sec * MS_PER_SECOND + now.tv_nsec / NS_PER_MS;
}



/* 패킷 해석, 오류 검사. */

static int decode_packet(const uint8_t *wire, size_t received, struct packet *out)
{
    if (received < RUDP_HEADER_SIZE || received > RUDP_MAX_PACKET)
        return -1;
    uint16_t type = rudp_get_u16(wire + RUDP_TYPE_OFFSET);
    uint16_t length = rudp_get_u16(wire + RUDP_LENGTH_OFFSET);
    uint64_t seq = rudp_get_u64(wire + RUDP_SEQ_OFFSET);
    const uint8_t *body = wire + RUDP_HEADER_SIZE;
    if (received != (size_t)RUDP_HEADER_SIZE + length ||
        rudp_get_u32(wire + RUDP_CRC_OFFSET) != rudp_packet_crc32(wire, received))
        return -1;

    switch (type) {  /*서버가 처리하는 패킷은 SYN, DATA, FIN*/
    case RUDP_SYN: {
        if (seq != 0 || length <= RUDP_NAME_OFFSET || length > RUDP_NAME_OFFSET + RUDP_MAX_NAME)
            return -1;
        uint16_t name_length = rudp_get_u16(body + RUDP_NAME_LENGTH_OFFSET);
        if (rudp_get_u64(body + RUDP_FILE_SIZE_OFFSET) > INT64_MAX ||
            name_length != length - RUDP_NAME_OFFSET ||
            !rudp_valid_filename(body + RUDP_NAME_OFFSET, name_length))
            return -1;
        break;
    }
    case RUDP_DATA:
        if (length == 0 || length > RUDP_MAX_DATA)
            return -1;
        break;
    case RUDP_FIN:
        if (seq != 0 || length != 0)
            return -1;
        break;
    default:
        return -1;  
    }

    *out = (struct packet){ .type = type, .length = length, .seq = seq,
                            .session_id = rudp_get_u32(wire + RUDP_SESSION_OFFSET), .payload = body };
    return 0;
}

/* 유효한 패킷마다 기존 세션을 찾는다. 없으면 SYN에 쓸 빈 자리, 표가 가득 찼으면 NULL을 돌려준다. */
static struct session *find_slot(struct server *server, const struct sockaddr_in *peer, uint32_t id)
{
    struct session *empty = NULL;
    for (size_t i = 0; i < MAX_SESSIONS; ++i) {
        struct session *s = &server->sessions[i];
        if (s->state == UNUSED) {
            if (empty == NULL)
                empty = s;
        } else if (s->id == id && s->peer.sin_addr.s_addr == peer->sin_addr.s_addr &&
                   s->peer.sin_port == peer->sin_port) {
            return s;  /* CRC가 맞아도 다른 송신자의 파일이나 과거 조각일 수 있어 주소·ID와 seq를 따로 본다. */
        }
    }
    return empty;
}




/* 중요!! ACK 범위 만들기  */

static size_t encode_ranges(uint8_t *body, const struct session *s)
{
    size_t length = 0;
    if (s->expected_seq > 0) {
        rudp_put_u64(body, 0);
        rudp_put_u64(body + ACK_SEQ_SIZE, s->expected_seq - 1);
        length = RUDP_RANGE_SIZE;
    }
    uint32_t bits = s->received;
    uint64_t seq = s->expected_seq;

    while (bits != 0) {
        while ((bits & 1u) == 0) {
            bits >>= 1;
            ++seq;
        }
        rudp_put_u64(body + length, seq);
        while (bits & 1u) {
            bits >>= 1;
            ++seq;
        }
        rudp_put_u64(body + length + ACK_SEQ_SIZE, seq - 1);
        length += RUDP_RANGE_SIZE;
    }
    return length;
}



/* 서버가 클라이언트한테 보내는 응답 (SYN_ACK,ACK,FIN_ACK) */

static void send_reply(int fd, struct session *s, uint16_t type)
{
    uint8_t wire[RUDP_HEADER_SIZE + RUDP_MAX_ACK_BODY];
    size_t length = 0;
    uint64_t seq = 0;
    if (type == RUDP_ACK) {
        uint8_t *body = wire + RUDP_HEADER_SIZE;
        length = encode_ranges(body, s);
        if (length == 0)
            return;
        seq = rudp_get_u64(body + length - ACK_SEQ_SIZE);
        s->pending_ack = 0;
        if (DEBUG) {
            printf("[세션 %" PRIu32 "] 묶음 ACK", s->id);
            for (size_t i = 0; i < length; i += RUDP_RANGE_SIZE)
                printf(" [%" PRIu64 ",%" PRIu64 "]", rudp_get_u64(body + i), rudp_get_u64(body + i + ACK_SEQ_SIZE));
            putchar('\n');
        }
    }
    size_t total = rudp_encode_header(wire, type, s->id, seq, length);
    ssize_t sent = sendto(fd, wire, total, 0, (const struct sockaddr *)&s->peer, sizeof s->peer);
    if (sent != (ssize_t)total) {
        const char *reason = sent < 0 ? strerror(errno) : "송신 길이 불일치";
        fprintf(stderr, "[세션 %" PRIu32 "] 응답 종류 %u, seq %" PRIu64 " 송신 실패 (%s), 상태 유지\n",
                s->id, (unsigned)type, seq, reason);
    }
}

/* 쓰기 실패·중단·만료 때 호출한다. 이 세션이 만든 부분 파일을 닫아 삭제하고 자리를 비운다. */
static void discard_partial(struct server *server, struct session *s)
{
    if (s->file != NULL && fclose(s->file) == EOF)
        perror("부분 파일 닫기");
    if (unlinkat(server->dir_fd, s->name, 0) < 0)
        perror("부분 파일 삭제");
    *s = (struct session){0};
}

static FILE *create_output_file(int dir_fd, const char *name)
{
    /* SYN에서 검사한 단일 이름을 고정된 디렉터리 아래에 생성한다. O_EXCL이 이름 충돌과 심볼릭 링크를 거부한다. */
    int fd = openat(dir_fd, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) {
        printf("SYN 거부, '%s' 생성 실패 (%s)\n", name, strerror(errno));
        return NULL;
    }
    FILE *file = fdopen(fd, "wb");
    if (file == NULL) {
        printf("SYN 거부, 파일 스트림 준비 실패 (%s)\n", strerror(errno));
        close(fd);
        if (unlinkat(dir_fd, name, 0) < 0)
            perror("빈 파일 삭제");
        return NULL;
    }
    return file;
}



/* SYN */

static void handle_syn(struct server *server, struct session *s, const struct sockaddr_in *peer,
                       const struct packet *p, int64_t now)
{
    if (s == NULL) {
        puts("SYN 거부, 빈 세션 자리가 없음");
        return;
    }
    uint64_t size = rudp_get_u64(p->payload + RUDP_FILE_SIZE_OFFSET);
    size_t name_length = p->length - RUDP_NAME_OFFSET;
    char name[RUDP_MAX_NAME + 1];
    memcpy(name, p->payload + RUDP_NAME_OFFSET, name_length);
    name[name_length] = '\0';

    if (s->state != UNUSED) {
        if (size != s->total_size || strcmp(name, s->name) != 0) {
            puts("SYN 거부, 같은 세션 ID의 파일명 또는 크기가 다름");
            return;
        }
        if (s->state == RECEIVING)
            s->expires_at_ms = now + ACTIVE_IDLE_MS;
        if (DEBUG)
            puts("SYN 중복, 파일과 기대 번호 유지, SYN_ACK 재전송");
        send_reply(server->socket_fd, s, RUDP_SYN_ACK);
        return;
    }

    FILE *file = create_output_file(server->dir_fd, name);
    if (file == NULL)
        return;

    /* UDP에는 연결별 소켓이 없다. recvfrom의 IP·포트를 보관해야 같은 ID를 구별하고 정확한 상대에게 답한다. */
    *s = (struct session){
        .state = RECEIVING,
        .peer = *peer,
        .id = p->session_id,
        .file = file,
        .total_size = size,
        .expires_at_ms = now + ACTIVE_IDLE_MS
    };
    memcpy(s->name, name, name_length + 1);
    printf("SYN 수락, '%s' %" PRIu64 "바이트, 첫 기대 번호 0\n", name, size);
    send_reply(server->socket_fd, s, RUDP_SYN_ACK);
}



/* DATA */

static void handle_data(struct server *server, struct session *s, const struct packet *p, int64_t now)
{
    
    if (p->length != rudp_data_length(s->total_size, p->seq)) {
        printf("DATA %" PRIu64 " 거부, 파일 범위 또는 조각 길이 오류\n", p->seq);
        return;
    }

    bool duplicate = p->seq < s->expected_seq;
    uint32_t bit = 0;
    if (duplicate) {
        if (s->expected_seq - p->seq > RUDP_WINDOW) {
            if (DEBUG)
                printf("오래된 DATA %" PRIu64 ", 응답 생략\n", p->seq);
            return;
        }
    } else {
        uint64_t distance = p->seq - s->expected_seq;
        if (distance >= RUDP_WINDOW || s->state != RECEIVING) {
            printf("DATA %" PRIu64 " 수신 윈도우 밖, 응답 생략\n", p->seq);
            return;
        }
        bit = UINT32_C(1) << distance;
        duplicate = (s->received & bit) != 0;
    }
    if (duplicate) {
        if (DEBUG)
            printf("DATA %" PRIu64 " 중복, 쓰기 생략, 묶음 ACK 재전송\n", p->seq);
        send_reply(server->socket_fd, s, RUDP_ACK);
        return;
    }

    
    off_t offset = (off_t)(p->seq * RUDP_MAX_DATA);
    if (fseeko(s->file, offset, SEEK_SET) < 0 ||
        fwrite(p->payload, 1, p->length, s->file) != p->length ||
        ferror(s->file) || fflush(s->file) == EOF) {
        printf("DATA %" PRIu64 " 기록 실패 (%s), 전송 중단 및 부분 파일 삭제\n", p->seq, strerror(errno));
        discard_partial(server, s);
        return;
    }
    s->bytes_written += p->length;
    s->received |= bit;
    

/*슬라이딩 윈도우 구현*/
    while (s->received & 1u) {
        s->received >>= 1;
        ++s->expected_seq;
    }

    s->expires_at_ms = now + ACTIVE_IDLE_MS;
    if (DEBUG)
        printf("DATA %" PRIu64 " 기록 완료, 다음 미수신 번호 %" PRIu64 "\n", p->seq, s->expected_seq);

    /* DATA 여러개가 도착할때까지 기다렸다가 묶어서 ACK 전송& ACK를 즉시 보내는 2가지 상황 */
    if (s->pending_ack == 0)
        s->ack_due_ms = now + RUDP_ACK_DELAY_MS;
    ++s->pending_ack;
    if (s->pending_ack >= RUDP_ACK_BATCH || s->bytes_written == s->total_size)
        send_reply(server->socket_fd, s, RUDP_ACK);
}



/* FIN */

static void handle_fin(struct server *server, struct session *s, int64_t now)
{
    if (s->state == COMPLETED) {
        if (DEBUG)
            puts("FIN 중복, 닫기 생략, FIN_ACK 재전송");
    } else {
        /* 뒤쪽 조각부터 쓴 파일은 겉보기 크기만으로 중간 누락을 판단할 수 없다. */
        if (s->bytes_written != s->total_size || s->received != 0) {
            printf("FIN 보류, %" PRIu64 "/%" PRIu64 "바이트 기록, FIN_ACK 생략\n", s->bytes_written, s->total_size);
            return;
        }
        int result = fclose(s->file);
        s->file = NULL;  /* fclose가 실패해도 이 스트림을 두 번 닫을 수 없다. */
        if (result == EOF) {
            printf("FIN 실패, 파일 닫기 오류 (%s), 부분 파일 삭제\n", strerror(errno));
            discard_partial(server, s);
            return;
        }
        s->state = COMPLETED;
        /* 닫기가 지연돼도 완료 후 5초를 보장한다. 시계를 다시 읽지 못하면 직전 FIN 수신 시각을 쓴다. */
        int64_t closed_at = monotonic_ms();
        s->expires_at_ms = (closed_at < 0 ? now : closed_at) + FIN_LINGER_MS;
        printf("FIN 완료, '%s' %" PRIu64 "바이트 닫기 성공, FIN_ACK 송신\n", s->name, s->bytes_written);
    }
    send_reply(server->socket_fd, s, RUDP_FIN_ACK);
}



/* ACK 타이머 & 세션 만료 관리 */

static int service_sessions(struct server *server, int64_t now)
{
    int wait_ms = MAX_POLL_WAIT_MS;
    for (size_t i = 0; i < MAX_SESSIONS; ++i) {
        struct session *s = &server->sessions[i];
        if (s->state == UNUSED)
            continue;
        if (s->expires_at_ms <= now) {
            if (s->state == RECEIVING) {
                printf("[세션 %" PRIu32 "] %d초 동안 전송이 없어 부분 파일 삭제\n",
                       s->id, ACTIVE_IDLE_MS / MS_PER_SECOND);
                discard_partial(server, s);
            } else {
                *s = (struct session){0};
            }
            continue;
        }
        if (s->pending_ack && s->ack_due_ms <= now)
            send_reply(server->socket_fd, s, RUDP_ACK);
        int64_t next = s->pending_ack ? s->ack_due_ms : s->expires_at_ms;
        if (next - now < wait_ms)
            wait_ms = (int)(next - now);
    }
    return wait_ms;
}

/* 패킷 분류 및 담당함수 호출 */
static void dispatch_packet(struct server *server, const struct sockaddr_in *peer,
                            const struct packet *p, int64_t now)
{
    if (DEBUG) {
        char ip[INET_ADDRSTRLEN];
        const char *address = inet_ntop(AF_INET, &peer->sin_addr, ip, sizeof ip);
        printf("[%s:%u 세션 %" PRIu32 "] ", address ? address : "?", (unsigned)ntohs(peer->sin_port), p->session_id);
    }
    struct session *s = find_slot(server, peer, p->session_id);
    if (p->type == RUDP_SYN)
        handle_syn(server, s, peer, p, now);
    else if (s == NULL || s->state == UNUSED)
        printf("%s %" PRIu64 " 폐기, 일치하는 세션 없음\n", p->type == RUDP_DATA ? "DATA" : "FIN", p->seq);
    else if (p->type == RUDP_DATA)
        handle_data(server, s, p, now);
    else
        handle_fin(server, s, now);
}



static long parse_port(const char *text)
{
    char *end;
    errno = 0;
    long port = strtol(text, &end, 10);
    if (errno != 0 || *end != '\0' || port < 1 || port > UINT16_MAX)
        return -1;
    return port;
}

static int prepare_directory(struct server *server, const char *directory)
{
    if (mkdir(directory, 0700) < 0 && errno != EEXIST) {
        perror("수신 디렉터리 생성");
        return -1;
    }
    server->dir_fd = open(directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (server->dir_fd < 0) {
        perror("수신 디렉터리 열기");
        return -1;
    }
    return 0;
}


/* UDP 소켓 생성 및 bind*/

static int setup_socket(struct server *server, uint16_t port)
{
    server->socket_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (server->socket_fd < 0) {
        perror("socket");
        return -1;
    }
    struct sockaddr_in local = {
        .sin_family = AF_INET,
        .sin_port = htons(port),
        .sin_addr.s_addr = htonl(INADDR_ANY)
    };
    if (bind(server->socket_fd, (const struct sockaddr *)&local, sizeof local) < 0) {
        perror("bind");
        return -1;
    }
    return 0;
}

static int setup_signals(void)
{
    struct sigaction action = { .sa_handler = request_stop };
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGINT, &action, NULL) < 0 || sigaction(SIGTERM, &action, NULL) < 0) {
        perror("종료 신호 설정");
        return -1;
    }
    /* 운영체제의 파일 크기 제한도 fwrite·fflush 오류로 처리해 다른 전송은 계속 받는다. */
    action.sa_handler = SIG_IGN;
    if (sigaction(SIGXFSZ, &action, NULL) < 0) {
        perror("파일 크기 제한 신호 설정");
        return -1;
    }
    return 0;
}



/* start_server */

static int start_server(struct server *server, int argc, char **argv)
{
    long port = argc >= 2 ? parse_port(argv[1]) : RUDP_DEFAULT_PORT;
    if (argc > 3 || port < 1) {
        fprintf(stderr, "사용법: %s [포트(1~65535) [수신디렉터리]]\n", argv[0]);
        return -1;
    }
    const char *directory = argc == 3 ? argv[2] : "received";
    if (prepare_directory(server, directory) < 0 ||
        setup_socket(server, (uint16_t)port) < 0 ||
        setup_signals() < 0)
        return -1;

    printf("UDP 서버 대기 중, 포트 %ld, 수신 디렉터리 '%s'\n", port, directory);
    return 0;
}



/* close_server */

static void close_server(struct server *server)
{
    for (size_t i = 0; i < MAX_SESSIONS; ++i) {
        if (server->sessions[i].state == RECEIVING)
            discard_partial(server, &server->sessions[i]);
    }
    if (server->socket_fd >= 0)
        close(server->socket_fd);
    if (server->dir_fd >= 0)
        close(server->dir_fd);
}



/* run_server */

static int run_server(struct server *server)
{
    struct pollfd socket_event = { .fd = server->socket_fd, .events = POLLIN };
    while (!stop_requested) {
        int64_t now = monotonic_ms();
        if (now < 0) {
            perror("단조 시계 읽기");
            return -1;
        }

        
        int ready = poll(&socket_event, 1, service_sessions(server, now));
        if (ready == 0 || (ready < 0 && errno == EINTR))
            continue;
        if (ready < 0) {
            perror("수신 대기");
            return -1;
        }

        uint8_t wire[RUDP_MAX_PACKET];
        struct sockaddr_in peer;
        socklen_t peer_len = sizeof peer;
        

        /* recvfrom*/
        ssize_t n = recvfrom(server->socket_fd, wire, sizeof wire, MSG_TRUNC | MSG_DONTWAIT,
                             (struct sockaddr *)&peer, &peer_len);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
            continue;
        if (n < 0) {
            perror("recvfrom");
            return -1;
        }

        struct packet packet = {0};
        if (decode_packet(wire, (size_t)n, &packet) < 0) {
            printf("수신 %zd바이트 폐기, 패킷 형식 또는 CRC 오류\n", n);
            continue;
        }
        now = monotonic_ms();
        if (now < 0) {
            perror("단조 시계 읽기");
            return -1;
        }
        dispatch_packet(server, &peer, &packet, now);
    }
    return 0;
}

int main(int argc, char **argv)
{
    struct server server = { .socket_fd = -1, .dir_fd = -1 };
    setvbuf(stdout, NULL, _IOLBF, 0);
    int status = start_server(&server, argc, argv);
    if (status == 0)
        status = run_server(&server);
    close_server(&server);
    return status == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
