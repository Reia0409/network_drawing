/*
 * [client.c와 맞출 규격]
 * 구분       항목         송신·수신 규칙 (오프셋과 길이는 바이트 단위)
 * 기존 설계  전송         IPv4 UDP, 패킷 하나당 데이터그램 하나. 같은 소켓과 세션 ID로 파일 하나를 보낸다.
 * 전송 규칙  DATA         첫 seq=0, 파일 위치=seq×1024. 마지막 조각만 짧을 수 있다. 빈 파일에는 DATA가 없다.
 *            윈도우       가장 작은 미확인 번호부터 32칸까지 송신한다. 각 패킷은 200ms 후 미확인일 때만 재송신한다.
 *            재시도       SYN·각 DATA·FIN마다 최초 포함 최대 10회. 전체 DATA가 확인돼야 FIN을 보낸다.
 *            묶음 ACK     기록된 연속 범위마다 시작/8, 끝/8을 차례로 넣는다. 양 끝 포함, 오름차순, 인접 범위는 병합.
 *                         L=16×범위 수(1~17), 헤더 seq=마지막 범위의 끝. 예: [0,0], [2,31]은 1번을 제외한다.
 *                         매번 기록한 번호 전체를 알린다. 새 조각 8개 또는 첫 조각 후 5ms 중 먼저 도달할 때 송신.
 *                         전체 기록 완료 또는 중복 수신 시 즉시 ACK. 첫 미수신 번호보다 32개 넘게 뒤진 중복은 무응답.
 * 이번 제안  주소         기본 UDP 포트 9000. ./server [포트 [수신디렉터리]]로 바꾸고 클라이언트 목적지 포트도 맞춘다.
 * 이번 제안  종류         SYN=1, SYN_ACK=2, DATA=3, ACK=4, FIN=5, FIN_ACK=6.
 * 이번 제안  헤더         모든 정수는 부호 없는 빅 엔디언. 아래 순서로 총 20바이트, 패딩 없음.
 *            오프셋/크기  0/2 종류 | 2/2 본문 길이 L | 4/4 세션 ID | 8/8 seq | 16/4 CRC32 | 20/L 본문
 * 이번 제안  SYN 본문     본문 기준 0/8 파일 크기 | 8/2 이름 길이 N | 10/N 파일명 바이트. L=10+N.
 *            파일명       경로를 뺀 이름만, 한글은 UTF-8. N=1~255, 끝 NUL 없음. '.', '..', '/', '\', ASCII 제어문자 금지.
 *            세션         파일마다 새 ID를 고른다. 재전송 SYN은 이름·크기·ID가 모두 같다.
 * 이번 제안  제어 패킷    SYN·FIN의 seq=0. 모든 응답은 요청의 세션 ID를 복사한다.
 *                         SYN_ACK·FIN_ACK의 seq=0. FIN·SYN_ACK·FIN_ACK의 본문 길이는 0.
 * 이번 제안  CRC32        CRC-32/ISO-HDLC, 다항식 0x04C11DB7 (반사형 0xEDB88320), RefIn/RefOut=true,
 *                         초기값·최종 XOR=0xFFFFFFFF. 16~19를 0으로 보고 헤더와 본문 전체 [0, 20+L)를 계산한다.
 * 이번 제안  예시(hex)    DATA, L=3, ID=0x01020304, seq=1, 본문=41 00 42, CRC=0x94CCFFC3.
 *                         00 03 00 03 01 02 03 04 00 00 00 00 00 00 00 01 94 cc ff c3 41 00 42
 */
#ifndef RUDP_PROTOCOL_H
#define RUDP_PROTOCOL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum rudp_type {
    RUDP_SYN = 1, RUDP_SYN_ACK = 2, RUDP_DATA = 3,
    RUDP_ACK = 4, RUDP_FIN = 5, RUDP_FIN_ACK = 6
};

enum {
    RUDP_DEFAULT_PORT = 9000,
    RUDP_RETRY_MS = 200, RUDP_MAX_ATTEMPTS = 10,
    RUDP_WINDOW = 32, RUDP_ACK_BATCH = 8, RUDP_ACK_DELAY_MS = 5,
    /* 0부터 연속 기록한 구간 하나와 윈도우에서 한 칸씩 건너뛴 최대 16구간을 함께 담는다. */
    RUDP_RANGE_SIZE = 16, RUDP_MAX_RANGES = 1 + RUDP_WINDOW / 2,
    RUDP_MAX_ACK_BODY = RUDP_RANGE_SIZE * RUDP_MAX_RANGES,
    RUDP_TYPE_OFFSET = 0, RUDP_LENGTH_OFFSET = 2, RUDP_SESSION_OFFSET = 4,
    RUDP_SEQ_OFFSET = 8, RUDP_CRC_OFFSET = 16, RUDP_HEADER_SIZE = 20,
    RUDP_FILE_SIZE_OFFSET = 0, RUDP_NAME_LENGTH_OFFSET = 8, RUDP_NAME_OFFSET = 10,
    RUDP_MAX_NAME = 255, RUDP_MAX_DATA = 1024,
    RUDP_MAX_PACKET = RUDP_HEADER_SIZE + RUDP_MAX_DATA
};

/* seq를 먼저 검사한 뒤 위치를 계산해야 비정상적으로 큰 번호에서도 곱셈이 넘치지 않는다. */
static inline size_t rudp_data_length(uint64_t size, uint64_t seq)
{
    if (size == 0 || seq > (size - 1) / RUDP_MAX_DATA)
        return 0;
    uint64_t remaining = size - seq * RUDP_MAX_DATA;
    return remaining < RUDP_MAX_DATA ? (size_t)remaining : RUDP_MAX_DATA;
}

/* SYN을 만들거나 읽을 때 양쪽이 같은 기준으로 경로와 중간 NUL을 거부한다. 길이는 바이트 수다. */
static inline bool rudp_valid_filename(const uint8_t *name, size_t length)
{
    if (length == 0 || length > RUDP_MAX_NAME)
        return false;
    if (name[0] == '.' && (length == 1 || (length == 2 && name[1] == '.')))
        return false;
    for (size_t i = 0; i < length; ++i) {
        if (name[i] == '/' || name[i] == '\\' || name[i] < 0x20 || name[i] == 0x7f)
            return false;
    }
    return true;
}

/* 구조체에는 기종마다 다른 패딩과 바이트 순서가 생길 수 있어 합의한 위치의 바이트만 읽고 쓴다. */

/* 헤더나 SYN에서 2바이트를 읽을 때 호출한다. 입력을 보존하고 호스트 정숫값을 돌려준다. */
static inline uint16_t rudp_get_u16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

/* 세션 ID나 CRC를 읽을 때 상위 16비트부터 조립한 값을 돌려준다. */
static inline uint32_t rudp_get_u32(const uint8_t *p)
{
    return ((uint32_t)rudp_get_u16(p) << 16) | rudp_get_u16(p + 2);
}

/* seq나 파일 크기를 읽을 때 상위 32비트부터 조립한 값을 돌려준다. */
static inline uint64_t rudp_get_u64(const uint8_t *p)
{
    return ((uint64_t)rudp_get_u32(p) << 32) | rudp_get_u32(p + 4);
}

/* 송신 버퍼의 지정 위치에 2바이트 정수를 큰 자리부터 채운다. */
static inline void rudp_put_u16(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t)(value >> 8);
    p[1] = (uint8_t)value;
}

/* 세션 ID나 CRC를 인코딩할 때 지정한 4바이트를 채운다. */
static inline void rudp_put_u32(uint8_t *p, uint32_t value)
{
    rudp_put_u16(p, (uint16_t)(value >> 16));
    rudp_put_u16(p + 2, (uint16_t)value);
}

/* seq나 파일 크기를 인코딩할 때 지정한 8바이트를 채운다. */
static inline void rudp_put_u64(uint8_t *p, uint64_t value)
{
    rudp_put_u32(p, (uint32_t)(value >> 32));
    rudp_put_u32(p + 4, (uint32_t)value);
}

/* 송신 직전과 수신 검사 때 호출한다. 입력은 그대로 두고 기록하거나 대조할 CRC를 돌려준다. */
static inline uint32_t rudp_packet_crc32(const uint8_t *wire, size_t length)
{
    uint32_t crc = UINT32_MAX;
    for (size_t i = 0; i < length; ++i) {
        uint8_t byte = (i >= RUDP_CRC_OFFSET && i < RUDP_HEADER_SIZE) ? 0 : wire[i];
        crc ^= byte;
        for (unsigned bit = 0; bit < 8; ++bit) {
            if (crc & 1u)
                crc = (crc >> 1) ^ UINT32_C(0xEDB88320);
            else
                crc >>= 1;
        }
    }
    return crc ^ UINT32_MAX;
}

/* 송신자가 본문을 채운 뒤 공통 헤더와 CRC를 완성한다. 반환한 길이만큼 한 번에 보낸다. */
static inline size_t rudp_encode_header(uint8_t *wire, uint16_t type, uint32_t session_id,
                                        uint64_t seq, size_t length)
{
    rudp_put_u16(wire + RUDP_TYPE_OFFSET, type);
    rudp_put_u16(wire + RUDP_LENGTH_OFFSET, (uint16_t)length);
    rudp_put_u32(wire + RUDP_SESSION_OFFSET, session_id);
    rudp_put_u64(wire + RUDP_SEQ_OFFSET, seq);
    size_t total = RUDP_HEADER_SIZE + length;
    rudp_put_u32(wire + RUDP_CRC_OFFSET, rudp_packet_crc32(wire, total));
    return total;
}

#endif
