"""루프백 UDP로 슬라이딩 윈도우, 선택적 재전송, ACK 범위 묶음을 확인한다."""

import argparse
from collections import Counter
from contextlib import contextmanager
from pathlib import Path
import random
import socket
import struct
import subprocess
import tempfile
import time


SOURCE = Path(__file__).resolve().parent
HOST = "127.0.0.1"
FLAGS = "-std=c11 -DDEBUG=1 -O2 -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror".split()
HEADER = struct.Struct("!HHIQI")  # protocol.h 순서대로 종류, 본문 길이, 세션, seq, CRC
ACK_RANGE = struct.Struct("!QQ")  # 첫 번호와 마지막 번호를 모두 포함
WINDOW = 32
SYN, DATA, ACK, FIN_ACK = 1, 3, 4, 6


def ack_ranges(packet):
    """중계기에서 실제 ACK의 범위와 헤더에 기록된 최댓값을 대조한다."""
    _, length, _, seq, _ = HEADER.unpack_from(packet)
    body = packet[HEADER.size:]
    if length != len(body) or length % ACK_RANGE.size or not 1 <= length // ACK_RANGE.size <= 17:
        raise ValueError("ACK 범위 본문 길이가 잘못되었습니다.")
    ranges = tuple(ACK_RANGE.iter_unpack(body))
    previous = -2
    for first, last in ranges:
        if first > last or first <= previous + 1:
            raise ValueError(f"ACK 범위 순서 또는 병합 오류 {ranges}")
        previous = last
    if seq != previous:
        raise ValueError(f"ACK 번호 {seq}와 마지막 범위가 다릅니다. {ranges}")
    return ranges


def relay_packets(sock, server, client, log, loss_rate):
    """시연용 중계기. 선택한 패킷만 버리고 나머지는 받은 바이트 그대로 전달한다."""
    rng = random.Random(9000)
    data_seqs = []
    acks = []
    first_window = []
    dropped = Counter()
    sock.settimeout(3)
    packet, client_address = sock.recvfrom(65535)
    if HEADER.unpack_from(packet)[0] != SYN:
        raise RuntimeError("첫 패킷은 SYN이어야 합니다.")
    start = time.monotonic()
    sock.sendto(packet, server)
    sock.settimeout(0.1)
    while client.poll() is None:
        if time.monotonic() - start >= 20:
            raise TimeoutError("시연 시간 초과")
        try:
            packet, address = sock.recvfrom(65535)
        except socket.timeout:
            continue
        if address not in (server, client_address):
            continue
        kind, _, _, seq, _ = HEADER.unpack_from(packet)
        destination = client_address if address == server else server
        if kind == DATA:
            data_seqs.append(seq)
            if loss_rate is None and len(data_seqs) <= WINDOW:
                # 첫 32개를 모아야 서버에 전달하므로 ACK 없이 보낸 조각 수를 확인할 수 있다.
                if seq != len(data_seqs) - 1:
                    raise RuntimeError(f"첫 윈도우가 채워지지 않았습니다. DATA {data_seqs}")
                if seq == 1:
                    dropped[DATA] += 1
                    print("[모의 손실] 첫 DATA 1 전달 생략", file=log, flush=True)
                else:
                    first_window.append(packet)
                if len(data_seqs) == WINDOW:
                    for frame in first_window:
                        sock.sendto(frame, server)
                continue
            if loss_rate is not None and rng.randrange(100) < loss_rate:
                dropped[DATA] += 1
                print(f"[모의 손실] DATA {seq} 전달 생략", file=log, flush=True)
                continue
        elif kind == ACK:
            ranges = ack_ranges(packet)
            # 첫 묶음 ACK를 버려도 뒤의 ACK에 같은 범위가 다시 실린다.
            drop = (len(ranges) > 1 and not dropped[ACK] if loss_rate is None
                    else rng.randrange(100) < loss_rate)
            acks.append((len(data_seqs), ranges, drop))
            if drop:
                dropped[ACK] += 1
                print(f"[모의 손실] ACK {ranges} 전달 생략", file=log, flush=True)
                continue
        sock.sendto(packet, destination)
        if address == server and kind == FIN_ACK:
            return data_seqs, acks, dropped, time.monotonic() - start
    raise RuntimeError(f"클라이언트가 FIN_ACK 확인 전에 종료했습니다. 로그 {log.name}")


def verify_retry(data_seqs, acks, dropped, chunks):
    """첫 윈도우, 누락 구간을 제외한 ACK, 윈도우 이동과 재전송 순서를 검증한다."""
    before_ack = next((count for count, _, drop in acks if not drop), None)
    if before_ack != WINDOW or len(acks) >= chunks:
        raise RuntimeError("첫 ACK 전 DATA 32개 송신 또는 ACK 묶음 확인 실패")
    if dropped != {DATA: 1, ACK: 1} or not any(drop for _, _, drop in acks):
        raise RuntimeError("DATA 1과 묶음 ACK를 각각 한 번씩 차단하지 못했습니다.")
    # 0 확인 후에는 32까지 보낼 수 있다. 33부터는 1을 재전송해 빈칸을 채워야 한다.
    expected = list(range(WINDOW + 1)) + [1] + list(range(WINDOW + 1, chunks))
    if data_seqs != expected:
        raise RuntimeError(f"윈도우 이동 또는 선택적 재전송 순서 오류. DATA {data_seqs}")
    if (WINDOW + 1, ((0, 0), (2, WINDOW)), False) not in acks:
        raise RuntimeError("DATA 1 재전송 전에 0과 2~32의 수신 확인이 필요합니다.")
    if acks[-1][1] != ((0, chunks - 1),):
        raise RuntimeError("마지막 ACK가 전체 DATA를 한 범위로 확인하지 않았습니다.")
    print(f"[검증] 첫 ACK 전달 전 DATA {before_ack}개 송신 | 첫 DATA 1 손실")
    for _, ranges, drop in acks:
        label = ", ".join(str(a) if a == b else f"{a}~{b}" for a, b in ranges)
        print(f"[묶음 ACK] {label}" + (" (손실)" if drop else ""))
    retries = [seq for seq, count in Counter(data_seqs).items() if count > 1]
    print(f"[검증] DATA 32 송신 후 재전송한 번호 {retries} | {chunks}개 조각, ACK {len(acks)}개")


@contextmanager
def running_server(build, directory, log):
    """동적 포트에 서버를 띄우고 각 시연이 끝날 때 서버를 종료한다."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind((HOST, 0))
        server = probe.getsockname()
    args = [build / "server", str(server[1]), directory]
    with subprocess.Popen(args, stdout=log, stderr=subprocess.STDOUT) as receiver:
        try:
            # server.c는 bind 성공 후 첫 줄을 출력한다. 그 전에 SYN을 보내지 않는다.
            deadline = time.monotonic() + 3
            while not Path(log.name).stat().st_size:
                if receiver.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError(f"서버 준비 실패. 로그 {log.name}")
                time.sleep(0.01)
            if receiver.poll() is not None:
                raise RuntimeError(f"서버 종료. 로그 {log.name}")
            yield server
        finally:
            receiver.terminate()
            try:
                receiver.wait(timeout=3)
            except subprocess.TimeoutExpired:
                receiver.kill()


def via_relay(build, original, server, log, loss_rate):
    """클라이언트의 목적지 포트만 중계기로 바꿔 실제로 미전달된 패킷을 계수한다."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as relay:
        relay.bind((HOST, 0))
        args = [build / "client", HOST, original, str(relay.getsockname()[1])]
        with subprocess.Popen(args, stdout=log, stderr=subprocess.STDOUT) as client:
            try:
                stats = relay_packets(relay, server, client, log, loss_rate)
                if client.wait(timeout=3) != 0:
                    raise RuntimeError(f"전송 실패. 로그 {log.name}")
                return stats
            finally:
                if client.poll() is None:
                    client.kill()


def transfer(build, root, name, data, *, direct=False, loss_rate=None):
    """실제 C 프로그램끼리 전송한 파일을 원본과 바이트 단위로 대조한다."""
    original = root / "original" / name
    received = root / "received" / name
    log_path = root / (name + ".log")
    original.write_bytes(data)
    with log_path.open("w", encoding="utf-8") as log:
        with running_server(build, received.parent, log) as server:
            if direct:
                args = [build / "client", HOST, original, str(server[1])]
                subprocess.run(args, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=10)
            else:
                data_seqs, acks, dropped, seconds = via_relay(build, original, server, log, loss_rate)

    if direct:
        print(log_path.read_text(encoding="utf-8"), end="")
    if received.read_bytes() != original.read_bytes():
        raise RuntimeError(f"원본과 수신 파일이 다릅니다. {received}")
    if loss_rate is not None:
        retries = len(data_seqs) - len(set(data_seqs))
        print(f"{loss_rate:>3}%  {dropped[DATA]:>6}  {len(acks):>6}  {dropped[ACK]:>6}  {retries:>6}  "
              f"{seconds * 1000:>9.2f}  {len(data) / 1024 / seconds:>11.2f}  일치", flush=True)
        return
    if not direct:
        verify_retry(data_seqs, acks, dropped, (len(data) + 1023) // 1024)
    print(f"[검증] {name} 원본과 수신본 {len(data):,}바이트 전체 일치", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", action="store_true", help="DATA·ACK 손실 확률별 전송 결과도 비교")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="rudp-build-") as temp:
        build = Path(temp)
        for program in ("server", "client"):
            subprocess.run(["cc", *FLAGS, SOURCE / (program + ".c"), "-o", build / program], check=True)
        root = Path(tempfile.mkdtemp(prefix="rudp-demo-"))
        (root / "original").mkdir()
        print(f"빌드 성공 | 시연 결과와 로그 {root}", flush=True)
        # 조각마다 내용이 다르고 중간 NUL이 있는 파일로 누락과 중복 기록을 확인한다.
        data = bytes((i * 71 + i // 1024) % 256 for i in range(40 * 1024))
        print("\n1. 정상 전송 | 1,024 + 1,024 + 452바이트", flush=True)
        transfer(build, root, "normal.bin", data[:2500], direct=True)
        print("\n2. 40 KiB 전송 | 첫 DATA 1과 묶음 ACK 한 개 차단", flush=True)
        transfer(build, root, "retry.bin", data)
        print("\n3. 빈 파일 | SYN과 FIN만으로 완료", flush=True)
        transfer(build, root, "empty.bin", b"", direct=True)
        if options.compare:
            print("\n4. 같은 20 KiB 파일, DATA와 ACK 각각에 적용한 손실 확률 (난수 시드 9000)")
            print("확률  DATA누락 ACK송신 ACK누락  재전송   시간(ms)     KiB/s      내용")
            for rate in (0, 5, 10, 20):
                transfer(build, root, f"loss-{rate}.bin", data[:20 * 1024], loss_rate=rate)
        print(f"\n모든 전송 확인 완료 | {root}/original/ ↔ {root}/received/")


if __name__ == "__main__":
    main()
