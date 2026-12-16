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
    /* 발표 설계의 FIN 재시도는 200ms × 10회 = 2초. 지연 여유 3초를 더해 5초간 FIN_ACK를 다시 보낸다. */
    FIN_LINGER_MS = RUDP_RETRY_MS * RUDP_MAX_ATTEMPTS + 3 * MS_PER_SECOND
};

struct packet {
    uint16_t type;
    uint16_t length;
    uint32_t session_id;
    uint64_t seq;
    const uint8_t *payload;
};

enum session_state { UNUSED, RECEIVING, COMPLETED };

_Static_assert(RUDP_WINDOW > 0 && RUDP_WINDOW <= 32, "수신 윈도우는 32비트에 들어가야 합니다.");

struct session {
    enum session_state state;
    struct sockaddr_in peer;
    uint32_t id;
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

/* 기한 계산에 쓰는 단조 시각(ms)을 돌려준다. -1이면 수신 루프는 종료하고 FIN 처리 중에는 직전 수신 시각을 쓴다. */
static int64_t monotonic_ms(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) < 0)
        return -1;
    return (int64_t)now.tv_sec * MS_PER_SECOND + now.tv_nsec / NS_PER_MS;
}

/* recvfrom 직후 요청 하나를 검사한다. 0일 때만 out을 채우고 -1이면 호출자가 무응답 폐기한다. */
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

    switch (type) {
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
        return -1;  /* 응답 종류와 알 수 없는 종류는 수신 서버가 처리할 요청이 아니다. */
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

/* ACK마다 처음부터 연속된 구간과 그 뒤에 따로 기록된 구간들을 보낸다.
 * 이전 ACK가 사라져도 다음 묶음에 같은 번호가 포함된다. 반환값은 본문 바이트 수다. */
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

/* 제어 응답은 헤더만, DATA 응답은 기록한 범위까지 보낸다. 송신 실패 후에도 기록 상태를 보존한다. */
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

/* 유효한 SYN에서 호출한다. 새 파일 준비나 기존 메타데이터 확인에 성공해야 SYN_ACK를 보낸다. */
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

/* [TFTP 참고] tftp_recvfile()의 기록 길이 확인과 중복 쓰기 방지 흐름을 참고했다.
 * https://kernel.googlesource.com/pub/scm/network/tftp/tftp-hpa/+/40dc1a4a20001585eda22cf016ad17f0e8bdad37/tftpd/tftpd.c#1803
 * [공개 RUDP 참고] receive_callback()의 최근 윈도우 중복 판별을 응용했다.
 * https://github.com/andrewzk/Reliable-UDP/blob/a009a11d7500858519e04690bce6fee25e38bec7/rudp.c#L567-L588
 * 우리 서버는 32칸 안에서 순서가 바뀐 조각도 파일의 제 위치에 기록하고, 성공한 번호만 범위로 묶어 ACK한다.
 * 유효한 DATA에서 호출한다. 위치 이동이나 쓰기 실패는 해당 전송만 중단하고 부분 파일을 정리한다. */
static void handle_data(struct server *server, struct session *s, const struct packet *p, int64_t now)
{
    /* 마지막 조각도 SYN에서 약속한 크기와 맞아야 파일 중간에 빈 바이트가 남지 않는다. */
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
        /* ACK가 유실되면 같은 조각이 다시 올 수 있다. 이미 닫은 파일에도 접근하지 않는다. */
        if (DEBUG)
            printf("DATA %" PRIu64 " 중복, 쓰기 생략, 묶음 ACK 재전송\n", p->seq);
        send_reply(server->socket_fd, s, RUDP_ACK);
        return;
    }

    /* DATA 1이 빠져도 DATA 2는 오프셋 2048부터 쓴다. 나중에 1이 오면 그 자리만 채운다. */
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
    /* 첫 빈칸까지만 전진한다. 그 뒤의 기록 상태는 비트에 남겨 ACK에 포함한다. */
    while (s->received & 1u) {
        s->received >>= 1;
        ++s->expected_seq;
    }
    s->expires_at_ms = now + ACTIVE_IDLE_MS;
    if (DEBUG)
        printf("DATA %" PRIu64 " 기록 완료, 다음 미수신 번호 %" PRIu64 "\n", p->seq, s->expected_seq);

    /* 첫 조각 기준으로 기한을 정한다. 여덟 개 미만만 도착해도 타임아웃 전에 응답한다. */
    if (s->pending_ack == 0)
        s->ack_due_ms = now + RUDP_ACK_DELAY_MS;
    ++s->pending_ack;
    if (s->pending_ack >= RUDP_ACK_BATCH || s->bytes_written == s->total_size)
        send_reply(server->socket_fd, s, RUDP_ACK);
}

/* FIN을 받으면 크기와 닫기 결과를 확인한다. 완료 상태를 먼저 남겨 두어 응답 실패 후에도 다시 답할 수 있다. */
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

/* 수신 루프에서 세션별 ACK와 만료를 처리한다. 가장 가까운 기한까지만 poll이 기다리도록 밀리초를 반환한다. */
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

/* 검사한 요청의 송신자와 세션을 찾아 담당 함수로 넘긴다. 등록되지 않은 DATA·FIN은 상태를 만들지 않는다. */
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

/* 초기화 도중 실패해도 main에서 close_server로 열린 자원을 정리한다. */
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

/* 서버 종료 때 아직 진행 중인 파일만 정리한 뒤 소켓과 디렉터리를 닫는다. */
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

/* 패킷 수신과 세션 관리를 반복한다. 종료 신호는 정상 종료로 처리한다. */
static int run_server(struct server *server)
{
    struct pollfd socket_event = { .fd = server->socket_fd, .events = POLLIN };
    while (!stop_requested) {
        int64_t now = monotonic_ms();
        if (now < 0) {
            perror("단조 시계 읽기");
            return -1;
        }

        /* 새 DATA가 오지 않아도 기한이 된 묶음 ACK를 보낸다. 다른 세션의 트래픽도 기한을 미루지 않는다. */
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
        /* Linux의 MSG_TRUNC는 버퍼보다 큰 데이터그램의 원래 길이를 알려 주므로 정상 접두부만 받아들이지 않는다. */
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
