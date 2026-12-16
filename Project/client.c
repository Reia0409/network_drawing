#define _POSIX_C_SOURCE 200809L
#define _FILE_OFFSET_BITS 64
#include "protocol.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#ifndef DEBUG
#define DEBUG 0
#endif
#define LOG(...) do { if (DEBUG) printf(__VA_ARGS__); } while (0)


/* 구조체 sender: 클라이언트가 파일을 전송하는 동안 유지해야하는 정보를 저장*/
struct sender {
    int fd;
    uint32_t session_id;
    uint64_t retries;
};

static const char *const packet_name[] = {
    [RUDP_SYN] = "SYN",
    [RUDP_SYN_ACK] = "SYN_ACK",
    [RUDP_DATA] = "DATA",
    [RUDP_ACK] = "ACK",
    [RUDP_FIN] = "FIN",
    [RUDP_FIN_ACK] = "FIN_ACK"
};


/* open_sender: 세션id를 생성하고 서버주소를 확인하고 UDP소켓을 준비한다 */
static int open_sender(struct sender *sender, const char *host, uint16_t port)
{
    ssize_t n;
    do {
        n = getrandom(&sender->session_id, sizeof sender->session_id, 0);
    } while (n < 0 && errno == EINTR);
    if (n != (ssize_t)sizeof sender->session_id) {
        fprintf(stderr, "세션 ID 생성 실패\n");
        return -1;
    }

    struct addrinfo hints = { .ai_family = AF_INET, .ai_socktype = SOCK_DGRAM };
    struct addrinfo *addresses;
    char service[6];
    snprintf(service, sizeof service, "%u", (unsigned)port);
    int result = getaddrinfo(host, service, &hints, &addresses);
    if (result != 0) {
        fprintf(stderr, "서버 주소 '%s' 조회 실패 (%s)\n", host, gai_strerror(result));
        return -1;
    }


    /*UDP소켓생성 & connect() 호출: 해당 소켓의 기본목적지 설정(매번 ip,포트 전달 안해도됨)*/

    for (const struct addrinfo *addr = addresses; addr != NULL; addr = addr->ai_next) {
        int fd = socket(addr->ai_family, 
                        addr->ai_socktype, 
                        addr->ai_protocol);
        if (fd < 0)
            continue;

        if (connect(fd, addr->ai_addr, addr->ai_addrlen) == 0) {
            sender->fd = fd;
            freeaddrinfo(addresses);
            return 0;
        }
        int error = errno;
        close(fd);
        errno = error;
    }
    perror("UDP 소켓 생성 또는 상대 주소 설정");
    freeaddrinfo(addresses);
    return -1;
}

/* 단조시계 */
static int64_t now_us(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) < 0) {
        perror("단조 시계 읽기");
        return -1;
    }
    return (int64_t)now.tv_sec * 1000000 + now.tv_nsec / 1000;
}

/* 구조체 pending_packet: 패킷마다 전송상태와 정보를 독립적으로 관리 */
struct pending_packet {
    uint8_t wire[RUDP_MAX_PACKET];
    size_t length;
    int attempts;
    int64_t deadline_us;
    bool acknowledged;
};


/*구조체 reply : 서버로부터 받은 응답 저장*/
struct reply {
    uint8_t wire[RUDP_HEADER_SIZE + RUDP_MAX_ACK_BODY];
};


/* wait_for_reply : ACK 수신대기 */
static int wait_for_reply(const struct sender *sender, uint16_t expected_type,
                          int64_t deadline, struct reply *reply)
{
    struct pollfd pfd = { .fd = sender->fd, .events = POLLIN };
    for (;;) {
        int64_t now = now_us();
        if (now < 0)
            return -1;
        if (now >= deadline)
            return 0;
        int left_ms = (int)((deadline - now + 999) / 1000);
        int ready = poll(&pfd, 1, left_ms);
        if (ready == 0)
            return 0;
        if (ready < 0) {
            if (errno == EINTR)
                continue;
            perror("응답 대기");
            return -1;
        }
        if (!(pfd.revents & POLLIN)) {
            fprintf(stderr, "UDP 소켓 대기 오류 (poll revents=%d)\n", pfd.revents);
            return -1;
        }

        uint8_t *wire = reply->wire;

        /* recv() */
        ssize_t n = recv(sender->fd, wire, sizeof reply->wire, MSG_TRUNC | MSG_DONTWAIT);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
                continue;
            perror("응답 수신");
            return -1;
        }

        /* 검사 */
        if (n < RUDP_HEADER_SIZE || (size_t)n > sizeof reply->wire)
            continue;
        if (rudp_get_u16(wire + RUDP_LENGTH_OFFSET) != n - RUDP_HEADER_SIZE ||
            rudp_get_u16(wire + RUDP_TYPE_OFFSET) != expected_type ||
            rudp_get_u32(wire + RUDP_SESSION_OFFSET) != sender->session_id ||
            rudp_get_u32(wire + RUDP_CRC_OFFSET) != rudp_packet_crc32(wire, (size_t)n))
            continue;

        /* 최종 응답 처리 */
        if (expected_type == RUDP_ACK ||
            (n == RUDP_HEADER_SIZE && rudp_get_u64(wire + RUDP_SEQ_OFFSET) == 0))
            return 1;
    }
}


/* transmit: SYN, DATA, FIN을 송신한다 */
static int transmit(struct sender *sender, struct pending_packet *packet)
{
    uint16_t type = rudp_get_u16(packet->wire + RUDP_TYPE_OFFSET);
    uint64_t seq = rudp_get_u64(packet->wire + RUDP_SEQ_OFFSET);
    if (packet->attempts >= RUDP_MAX_ATTEMPTS) {
        fprintf(stderr, "전송 실패 | %s %" PRIu64 " 총 %d회 송신 후 유효한 응답 없음\n",
                packet_name[type], seq, RUDP_MAX_ATTEMPTS);
        return -1;
    }
    ssize_t sent;
    do {
        sent = send(sender->fd, packet->wire, packet->length, 0);
    } while (sent < 0 && errno == EINTR);
    if (sent != (ssize_t)packet->length) {
        fprintf(stderr, "패킷 송신 실패 (%s)\n", sent < 0 ? strerror(errno) : "송신 길이 불일치");
        return -1;
    }
    int64_t now = now_us();
    if (now < 0)
        return -1;
    packet->deadline_us = now + RUDP_RETRY_MS * 1000;
    if (++packet->attempts > 1)
        ++sender->retries;
    LOG("[송신] %s %" PRIu64 " | 본문 %zu바이트 | 시도 %d/%d%s\n",
        packet_name[type], seq, packet->length - RUDP_HEADER_SIZE, packet->attempts,
        RUDP_MAX_ATTEMPTS, packet->attempts > 1 ? " (재전송)" : "");
    return 0;
}


/*  SYN, FIN을 송신한다 */
static int send_control(struct sender *sender, uint16_t type,
                        const uint8_t *payload, size_t length)
{
    uint16_t expected = type == RUDP_SYN ? RUDP_SYN_ACK : RUDP_FIN_ACK;
    struct pending_packet packet = {0};
    if (length)
        memcpy(packet.wire + RUDP_HEADER_SIZE, payload, length);
    packet.length = rudp_encode_header(packet.wire, type, sender->session_id, 0, length);
    for (;;) {
        if (transmit(sender, &packet) < 0)
            return -1;
        struct reply reply;
        int result = wait_for_reply(sender, expected, packet.deadline_us, &reply);
        if (result < 0)
            return -1;
        if (result == 1) {
            LOG("[수신] %s 0 확인\n", packet_name[expected]);
            return 0;
        }
    }
}


/* ACK Range 해석 */
static void apply_ack(const struct reply *reply, struct pending_packet window[],
                      uint64_t base, uint64_t next)
{
    const uint8_t *body = reply->wire + RUDP_HEADER_SIZE;
    size_t length = rudp_get_u16(reply->wire + RUDP_LENGTH_OFFSET);
    if (length == 0 || length % RUDP_RANGE_SIZE != 0)
        return;
    uint64_t previous = 0;
    for (size_t i = 0; i < length; i += RUDP_RANGE_SIZE) {
        uint64_t first = rudp_get_u64(body + i);
        uint64_t last = rudp_get_u64(body + i + 8);
        if (first > last || last >= next || (i > 0 && first <= previous + 1))
            return;  
        previous = last;
    }
    if (rudp_get_u64(reply->wire + RUDP_SEQ_OFFSET) != previous)
        return;

    
    LOG("[수신] ACK 범위");
    for (size_t i = 0; i < length; i += RUDP_RANGE_SIZE) {
        uint64_t first = rudp_get_u64(body + i);
        uint64_t last = rudp_get_u64(body + i + 8);
        LOG(" [%" PRIu64 ",%" PRIu64 "]", first, last);
        for (uint64_t seq = first < base ? base : first; seq <= last; ++seq)
            window[seq % RUDP_WINDOW].acknowledged = true;
    }
    LOG("\n");
}


/* 송신 윈도우 채우기 */
static int fill_window(struct sender *sender, FILE *file, uint64_t size,
                       struct pending_packet window[], uint64_t base, uint64_t *next_seq)
{
    uint64_t next = *next_seq;

    while (next - base < RUDP_WINDOW) {
        size_t length = rudp_data_length(size, next);
        if (length == 0)
            break;
        struct pending_packet *packet = &window[next % RUDP_WINDOW];
        size_t n = fread(packet->wire + RUDP_HEADER_SIZE, 1, length, file);
        if (n != length || ferror(file)) {
            fprintf(stderr, "원본 파일 읽기 실패 또는 전송 중 파일 크기 감소\n");
            return -1;
        }
        packet->length = rudp_encode_header(packet->wire, RUDP_DATA, sender->session_id, next, n);
        packet->attempts = 0;
        packet->acknowledged = false;
        if (transmit(sender, packet) < 0)
            return -1;
        ++next;
    }
    *next_seq = next;
    return 0;
}


/* 타임아웃된 패킷 재전송 */
static int64_t retransmit_expired(struct sender *sender, struct pending_packet window[],
                                  uint64_t base, uint64_t next)
{
    int64_t now = now_us();
    if (now < 0)
        return -1;
    int64_t earliest = INT64_MAX;
    for (uint64_t seq = base; seq < next; ++seq) {
        struct pending_packet *packet = &window[seq % RUDP_WINDOW];
        if (packet->acknowledged)
            continue;
        /* Selective Repeat는 각 번호의 기한을 따로 검사한다. 다른 ACK가 와도 이 기한은 그대로다. */
        if (packet->deadline_us <= now && transmit(sender, packet) < 0)
            return -1;
        if (packet->deadline_us < earliest)
            earliest = packet->deadline_us;
    }
    return earliest;
}

/* send_data: 데이터 전송 */
static int send_data(struct sender *sender, FILE *file, uint64_t size)
{
    struct pending_packet window[RUDP_WINDOW];
    uint64_t base = 0, next = 0;
    for (;;) {
        if (fill_window(sender, file, size, window, base, &next) < 0)
            return -1;
        if (base == next)
            return 0;  /* 빈 파일도 여기서 바로 FIN 단계로 넘어간다. */

        int64_t earliest = retransmit_expired(sender, window, base, next);
        if (earliest < 0)
            return -1;
        struct reply reply;
        int result = wait_for_reply(sender, RUDP_ACK, earliest, &reply);
        if (result < 0)
            return -1;
        if (result == 1) {
            apply_ack(&reply, window, base, next);
            /* 1이 빠지면 base는 1에서 멈춘다. 이후 1이 확인되면 이미 받은 2~31도 한꺼번에 지난다. */
            while (base < next && window[base % RUDP_WINDOW].acknowledged)
                ++base;
        }
    }
}


/* send_file: 전송의 시작부터 종료까지 관리 */
static int send_file(struct sender *sender, FILE *file, const char *name, uint64_t size)
{
    uint8_t payload[RUDP_NAME_OFFSET + RUDP_MAX_NAME];
    size_t name_length = strlen(name);
    rudp_put_u64(payload + RUDP_FILE_SIZE_OFFSET, size);
    rudp_put_u16(payload + RUDP_NAME_LENGTH_OFFSET, (uint16_t)name_length);
    memcpy(payload + RUDP_NAME_OFFSET, name, name_length);
    if (send_control(sender, RUDP_SYN, payload, RUDP_NAME_OFFSET + name_length) < 0 ||
        send_data(sender, file, size) < 0)
        return -1;
    if (fgetc(file) != EOF || ferror(file)) {
        fprintf(stderr, "원본 파일 읽기 실패 또는 전송 중 파일 크기 증가\n");
        return -1;
    }
    return send_control(sender, RUDP_FIN, NULL, 0);
}


/* 원본 파일 열기 */
static FILE *open_input(const char *path, uint64_t *size)
{
    /* FIFO를 잘못 지정해도 쓰는 쪽을 기다리지 않고 파일 종류를 확인한다. */
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0) {
        perror(path);
        return NULL;
    }
    struct stat info;
    if (fstat(fd, &info) < 0 || !S_ISREG(info.st_mode) || info.st_size < 0) {
        fprintf(stderr, "크기를 확인할 수 있는 일반 파일을 지정하세요.\n");
        close(fd);
        return NULL;
    }
    FILE *file = fdopen(fd, "rb");
    if (file == NULL) {
        perror("원본 파일 열기");
        close(fd);
        return NULL;
    }
    *size = (uint64_t)info.st_size;
    return file;
}

/* 파일을 열기 전 인자를 검사한다. 실패 시 0을 반환해 main이 사용법을 표시하게 한다. */
static uint16_t parse_port(const char *text)
{
    char *end;
    long port = strtol(text, &end, 10);
    if (*end != '\0' || port < 1 || port > UINT16_MAX)
        return 0;
    return (uint16_t)port;
}

/* 실행 시 입력 파일과 UDP 소켓을 준비하고, 완료 여부를 셸과 시연 도구에 종료 코드로 돌려준다. */
int main(int argc, char **argv)
{
    uint16_t port = argc == 4 ? parse_port(argv[3]) : RUDP_DEFAULT_PORT;
    if ((argc != 3 && argc != 4) || port == 0) {
        fprintf(stderr, "사용법: %s 서버주소 파일경로 [포트(1~65535)]\n", argv[0]);
        return EXIT_FAILURE;
    }
    const char *slash = strrchr(argv[2], '/');
    const char *name = slash ? slash + 1 : argv[2];
    if (!rudp_valid_filename((const uint8_t *)name, strlen(name))) {
        fprintf(stderr, "전송할 수 없는 파일명입니다. 경로를 제외한 이름은 1~%d바이트여야 합니다.\n", RUDP_MAX_NAME);
        return EXIT_FAILURE;
    }
    uint64_t size;
    FILE *file = open_input(argv[2], &size);
    if (file == NULL)
        return EXIT_FAILURE;
    struct sender sender = { .fd = -1 };
    if (open_sender(&sender, argv[1], port) < 0) {
        fclose(file);
        return EXIT_FAILURE;
    }

    setvbuf(stdout, NULL, _IOLBF, 0);
    LOG("[세션 %" PRIu32 "] '%s' %" PRIu64 "바이트 → %s:%u\n",
        sender.session_id, name, size, argv[1], (unsigned)port);
    int64_t start = now_us();
    int result = start < 0 ? -1 : send_file(&sender, file, name, size);
    int64_t end = now_us();
    fclose(file);
    close(sender.fd);
    if (result < 0)
        return EXIT_FAILURE;

    printf("[완료] '%s' %" PRIu64 "바이트 | 재전송 %" PRIu64 "회", name, size, sender.retries);
    if (end > start) {
        double seconds = (double)(end - start) / 1000000.0;
        printf(" | %.3fms | %.2f KiB/s", seconds * 1000, (double)size / 1024 / seconds);
    }
    putchar('\n');
    return EXIT_SUCCESS;
}
