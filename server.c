#define _POSIX_C_SOURCE 200809L
#include "protocol.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

enum {
    MAX_SESSIONS = 64,
    ACTIVE_IDLE_MS = 60000,
    /* 발표 설계의 FIN 재시도는 200ms × 10회 = 2초. 지연 여유 3초를 더해 5초간 FIN_ACK를 다시 보낸다. */
    FIN_LINGER_MS = RUDP_RETRY_MS * RUDP_MAX_ATTEMPTS + 3000
};

struct packet {
    uint16_t type;
    uint16_t length;
    uint32_t session_id;
    uint64_t seq;
    const uint8_t *payload;
};

enum session_state { UNUSED, RECEIVING, COMPLETED };

struct session {
    enum session_state state;
    struct sockaddr_in peer;
    uint32_t id;
    FILE *file;
    char name[RUDP_MAX_NAME + 1];
    uint64_t total_size;
    uint64_t bytes_written;
    uint64_t expected_seq;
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
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

/* SYN 이름의 길이가 확인된 뒤 호출한다. 경로 성분 하나로 쓸 수 있어야 디코더가 파일명을 넘긴다. */
static bool valid_filename(const uint8_t *name, size_t length)
{
    if ((length == 1 && name[0] == '.') || (length == 2 && memcmp(name, "..", 2) == 0))
        return false;
    for (size_t i = 0; i < length; ++i) {
        if (name[i] == '/' || name[i] == '\\' || name[i] < 0x20 || name[i] == 0x7f)
            return false;  /* 중간 NUL도 거부해야 검사한 이름과 openat이 보는 이름이 같다. */
    }
    return true;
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
        if (name_length != length - RUDP_NAME_OFFSET ||
            !valid_filename(body + RUDP_NAME_OFFSET, name_length))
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

/* 세 핸들러가 응답할 때 호출한다. sendto가 -1이면 실패를 알리고 돌아가며 세션은 재전송을 위해 보존한다. */
static void send_reply(int fd, const struct session *s, uint16_t type, uint64_t seq)
{
    uint8_t wire[RUDP_HEADER_SIZE] = {0};  /* 모든 응답은 본문 길이가 0이다. */
    rudp_put_u16(wire + RUDP_TYPE_OFFSET, type);
    rudp_put_u32(wire + RUDP_SESSION_OFFSET, s->id);
    rudp_put_u64(wire + RUDP_SEQ_OFFSET, seq);
    rudp_put_u32(wire + RUDP_CRC_OFFSET, rudp_packet_crc32(wire, sizeof wire));

    ssize_t sent = sendto(fd, wire, sizeof wire, 0, (const struct sockaddr *)&s->peer, sizeof s->peer);
    if (sent != (ssize_t)sizeof wire) {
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
        puts("SYN 중복, 파일과 기대 번호 유지, SYN_ACK 재전송");
        send_reply(server->socket_fd, s, RUDP_SYN_ACK, 0);
        return;
    }

    /* SYN에서 검사한 단일 이름을 고정된 디렉터리 아래에 생성한다. O_EXCL이 이름 충돌과 심볼릭 링크를 거부한다. */
    int fd = openat(server->dir_fd, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) {
        printf("SYN 거부, '%s' 생성 실패 (%s)\n", name, strerror(errno));
        return;
    }
    FILE *file = fdopen(fd, "wb");
    if (file == NULL) {
        printf("SYN 거부, 파일 스트림 준비 실패 (%s)\n", strerror(errno));
        close(fd);
        if (unlinkat(server->dir_fd, name, 0) < 0)
            perror("빈 파일 삭제");
        return;
    }

    /* UDP에는 연결별 소켓이 없다. recvfrom의 IP·포트를 보관해야 같은 ID를 구별하고 정확한 상대에게 답한다. */
    *s = (struct session){ .state = RECEIVING, .peer = *peer, .id = p->session_id, .file = file,
                           .total_size = size, .expires_at_ms = now + ACTIVE_IDLE_MS };
    memcpy(s->name, name, name_length + 1);
    printf("SYN 수락, '%s' %" PRIu64 "바이트, 첫 기대 번호 0\n", name, size);
    send_reply(server->socket_fd, s, RUDP_SYN_ACK, 0);
}

/* [TFTP 참고] tftp-hpa tftpd/tftpd.c의 tftp_recvfile()은 기대 블록만 writeit()로 넘겨 기록 길이를 검사한다.
 * https://kernel.googlesource.com/pub/scm/network/tftp/tftp-hpa/+/40dc1a4a20001585eda22cf016ad17f0e8bdad37/tftpd/tftpd.c#1803
 * 원본은 직전 블록이 다시 오면 쓰기 전에 ACK로 돌아간다. 여기서는 해당 세션의 seq < expected_seq 전체에 ACK한다.
 * 원문 코드 복사 없이 직접 작성했다. SYN/FIN, 세션 번호, CRC32는 우리 규칙이다.
 * 검사를 통과한 DATA에서 호출하며 전체 쓰기 성공 때만 상태를 전진시킨다. 쓰기 실패는 해당 전송만 정리한다. */
static void handle_data(struct server *server, struct session *s, const struct packet *p, int64_t now)
{
    if (p->seq == s->expected_seq) {
        /* decode_packet에서 1~1024를 확인했다. 뺄셈으로 비교해야 큰 파일에서도 덧셈이 넘치지 않는다. */
        if (s->state != RECEIVING || p->length > s->total_size - s->bytes_written) {
            printf("DATA %" PRIu64 " 거부, 기록할 수 있는 크기 초과\n", p->seq);
            return;
        }
        size_t written = fwrite(p->payload, 1, p->length, s->file);
        if (written != p->length || ferror(s->file) || fflush(s->file) == EOF) {
            printf("DATA %" PRIu64 " 기록 실패 (fwrite %zu/%u바이트, %s), 전송 중단 및 부분 파일 삭제\n",
                   p->seq, written, (unsigned)p->length, strerror(errno));
            discard_partial(server, s);
            return;
        }
        /* 짧게 쓰거나 버퍼를 비우지 못한 조각을 ACK하면 클라이언트가 복구할 기회를 잃는다. */
        s->bytes_written += written;
        ++s->expected_seq;
        printf("DATA %" PRIu64 " 기록 완료, 다음 기대 번호 %" PRIu64 "\n", p->seq, s->expected_seq);
    } else if (p->seq < s->expected_seq) {
        /* ACK 1을 못 받은 상대가 DATA 1을 다시 보내면 여기서 fwrite를 건너뛴다. */
        printf("DATA %" PRIu64 " 중복, 쓰기 생략, ACK %" PRIu64 " 재전송\n", p->seq, p->seq);
    } else {
        /* seq > expected_seq이면 앞 조각이 비었다. ACK를 보내면 그 빈자리를 건너뛰게 된다. */
        printf("DATA %" PRIu64 " 순서 앞섬, 기대 번호 %" PRIu64 " 유지, 응답 생략\n", p->seq, s->expected_seq);
        return;
    }
    if (s->state == RECEIVING)
        s->expires_at_ms = now + ACTIVE_IDLE_MS;
    /* DATA 1을 다 쓰면 기대 번호는 2지만 확인할 조각은 1이다. 송신 실패 때도 기록 상태를 되돌리지 않는다. */
    send_reply(server->socket_fd, s, RUDP_ACK, p->seq);
}

/* FIN을 받으면 크기와 닫기 결과를 확인한다. 완료 상태를 먼저 남겨 두어 응답 실패 후에도 다시 답할 수 있다. */
static void handle_fin(struct server *server, struct session *s, int64_t now)
{
    if (s->state == COMPLETED) {
        puts("FIN 중복, 닫기 생략, FIN_ACK 재전송");
    } else {
        if (s->bytes_written != s->total_size) {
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
    send_reply(server->socket_fd, s, RUDP_FIN_ACK, 0);
}

/* 수신 루프가 주기적으로 호출한다. 중단된 전송의 부분 파일과 기한이 지난 완료 기록을 각각 회수한다. */
static void expire_sessions(struct server *server, int64_t now)
{
    for (size_t i = 0; i < MAX_SESSIONS; ++i) {
        struct session *s = &server->sessions[i];
        if (s->state == UNUSED || s->expires_at_ms > now)
            continue;
        if (s->state == RECEIVING) {
            printf("[세션 %" PRIu32 "] 60초 동안 전송이 없어 부분 파일 삭제\n", s->id);
            discard_partial(server, s);
        } else {
            *s = (struct session){0};  /* 완료 파일은 보존하고 중복 FIN을 위한 기록만 지운다. */
        }
    }
}

/* 검사한 요청의 송신자와 세션을 찾아 담당 함수로 넘긴다. 등록되지 않은 DATA·FIN은 상태를 만들지 않는다. */
static void dispatch_packet(struct server *server, const struct sockaddr_in *peer,
                            const struct packet *p, int64_t now)
{
    char ip[INET_ADDRSTRLEN];
    const char *address = inet_ntop(AF_INET, &peer->sin_addr, ip, sizeof ip);
    printf("[%s:%u 세션 %" PRIu32 "] ", address ? address : "?", (unsigned)ntohs(peer->sin_port), p->session_id);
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

/* 시작 때 인자를 검사하고 수신 디렉터리와 UDP 소켓을 준비한다. -1이면 main이 열린 자원을 정리하고 종료한다. */
static int start_server(struct server *server, int argc, char **argv)
{
    long port = RUDP_DEFAULT_PORT;
    if (argc >= 2) {
        char *end;
        errno = 0;
        port = strtol(argv[1], &end, 10);
        if (errno != 0 || *end != '\0' || port < 1 || port > UINT16_MAX)
            port = -1;
    }
    if (argc > 3 || port < 1) {
        fprintf(stderr, "사용법: %s [포트(1~65535) [수신디렉터리]]\n", argv[0]);
        return -1;
    }
    const char *directory = argc == 3 ? argv[2] : "received";
    if (mkdir(directory, 0700) < 0 && errno != EEXIST) {
        perror("수신 디렉터리 생성");
        return -1;
    }
    server->dir_fd = open(directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (server->dir_fd < 0) {
        perror("수신 디렉터리 열기");
        return -1;
    }

    server->socket_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (server->socket_fd < 0) {
        perror("socket");
        return -1;
    }
    struct sockaddr_in local = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port),
                                 .sin_addr.s_addr = htonl(INADDR_ANY) };
    if (bind(server->socket_fd, (const struct sockaddr *)&local, sizeof local) < 0) {
        perror("bind");
        return -1;
    }
    /* 이 1초는 트래픽이 없어도 만료 파일을 정리하기 위한 주기다. 200ms ACK 대기는 클라이언트가 맡는다. */
    struct timeval tick = { .tv_sec = 1 };
    if (setsockopt(server->socket_fd, SOL_SOCKET, SO_RCVTIMEO, &tick, sizeof tick) < 0) {
        perror("수신 대기 시간 설정");
        return -1;
    }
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

/* socket·bind 후 recvfrom → 검사 → SYN/DATA/FIN 처리를 반복한다. 서버 자체 오류만 실패 종료로 돌려준다. */
int main(int argc, char **argv)
{
    struct server server = { .socket_fd = -1, .dir_fd = -1 };
    setvbuf(stdout, NULL, _IOLBF, 0);
    int status = start_server(&server, argc, argv);
    while (status == 0 && !stop_requested) {
        uint8_t wire[RUDP_MAX_PACKET];
        struct sockaddr_in peer;
        socklen_t peer_len = sizeof peer;
        /* Linux의 MSG_TRUNC는 버퍼보다 큰 데이터그램의 원래 길이를 알려 주므로 정상 접두부만 받아들이지 않는다. */
        ssize_t n = recvfrom(server.socket_fd, wire, sizeof wire, MSG_TRUNC, (struct sockaddr *)&peer, &peer_len);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
            perror("recvfrom");
            status = -1;
            break;
        }
        struct packet packet = {0};
        if (n >= 0 && decode_packet(wire, (size_t)n, &packet) < 0) {
            printf("수신 %zd바이트 폐기, 패킷 형식 또는 CRC 오류\n", n);
            continue;
        }
        int64_t now = monotonic_ms();
        if (now < 0) {
            perror("단조 시계 읽기");
            status = -1;
            break;
        }
        expire_sessions(&server, now);
        if (n >= 0)  /* 수신 대기 시간만 지난 경우에는 만료 처리로 끝난다. */
            dispatch_packet(&server, &peer, &packet, now);
    }
    close_server(&server);
    return status == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
