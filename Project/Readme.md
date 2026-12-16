# Reliable UDP 파일 전송 프로그램

팀원 여신후, 백지윤

DATA 전송에 **크기 32의 슬라이딩 윈도우**, **선택적 재전송(Selective Repeat ARQ)**, **범위 ACK(ACK Aggregation)**를 사용한다. SYN과 FIN은 각각 응답을 확인한 뒤 다음 단계로 넘어간다.

## 한 번에 시연하기

Linux 또는 WSL에서 저장소 루트로 이동해 실행한다. C11 컴파일러 `cc`와 Python 3 표준 라이브러리를 사용한다.

```bash
python3 Project/demo.py
```

시연 도구가 `client.c`와 `server.c`를 새로 컴파일하고 두 프로세스를 로컬 UDP로 연결한다. 실행할 때마다 새 임시 폴더를 만들고, 마지막에 원본(`original/`)과 수신본(`received/`), 전송별 로그(`*.log`)가 있는 경로를 출력한다.

| 시연 | 화면에서 확인할 내용 |
| --- | --- |
| 정상 전송 | 2,500바이트를 1,024·1,024·452바이트로 보낸다. 서버는 세 조각을 `ACK [0,2]`로 한꺼번에 확인한다. FIN_ACK 후 파일 전체를 대조한다. |
| 손실 복구 | 40 KiB 파일을 보낸다. 중계기는 첫 32개를 모은 뒤 DATA 1을 빼고 전달하며, 첫 묶음 ACK도 한 번 버린다. 재전송 번호가 1뿐인지 검증한다. |
| 빈 파일 | DATA 없이 SYN과 FIN으로 완료하고 0바이트 파일을 확인한다. |

두 번째 시연에서 확인할 핵심은 **DATA 1이 빠진 동안에도 DATA 2~32는 한 번만 보낸다**는 점이다.

1. 클라이언트가 ACK를 받기 전에 DATA 0~31을 연속으로 보낸다. 서버는 각 조각을 파일의 `seq × 1024` 위치에 쓴다. 마지막 조각만 1,024바이트보다 짧을 수 있다.
2. 서버는 쓰기와 `fflush()`에 성공한 번호를 묶는다. 새 조각 8개가 모이거나 묶음의 첫 조각을 받은 뒤 5ms가 지나면 ACK를 보낸다. 전체 기록을 마치거나 최근 중복을 받으면 즉시 응답한다. 각 ACK에는 지금까지 기록한 모든 범위가 들어가므로 앞선 ACK가 사라져도 뒤의 ACK로 확인할 수 있다.
3. 0번이 확인되면 송신 윈도우가 1~32로 이동해 DATA 32를 보낼 수 있다. `ACK [0,0] [2,32]`의 양 끝 번호는 모두 포함된다. 헤더의 `seq=32`는 확인된 최댓값이고, 범위에서 빠진 1번은 계속 미확인 상태다.
4. 1번의 **개별 기한 200ms**가 지나면 1번만 다시 보낸다. `ACK [0,32]`가 오면 다음 미확인 번호가 33으로 이동해 나머지 33~39를 보낸다. ACK가 일찍 오면 남은 시간을 기다리지 않는다.
5. 모든 조각을 확인한 뒤 FIN을 보낸다. 서버는 기록한 바이트 수, 누락 여부, 파일 닫기 성공을 확인하고 FIN_ACK를 보낸다. SYN·각 DATA·FIN은 각각 최초 송신을 포함해 최대 10번 시도한다.

발표 15장의 손실률 비교까지 보려면 다음 명령을 사용한다.

```bash
python3 Project/demo.py --compare
```

같은 20 KiB 파일을 네 번 보내며 중계기가 DATA와 ACK 각각에 0%, 5%, 10%, 20%의 누락 확률을 적용한다. 매 실험의 난수 시드는 9000이다. 표의 누락 횟수는 실제로 버린 패킷 수다. 중계기가 첫 SYN을 받은 시점부터 FIN_ACK를 전달할 때까지의 시간으로 유효 처리량을 계산한다. 실행 환경에 따라 시간이 달라진다.

## 두 터미널에서 직접 파일 보내기

두 터미널 모두 저장소 루트에서 시작한다. **기존 Stop-and-Wait 실행 파일과 ACK 형식이 다르므로 두 프로그램을 함께 다시 빌드한다.** 첫 번째 터미널에서 다음을 실행한다.

```bash
cc -std=c11 -O2 -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror Project/server.c -o Project/server
cc -std=c11 -O2 -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror Project/client.c -o Project/client
./Project/server 9000 received
```

두 번째 터미널에서 프로젝트의 공통 헤더를 예시 파일로 보내고 수신본을 비교한다.

```bash
./Project/client 127.0.0.1 Project/protocol.h 9000
cmp Project/protocol.h received/protocol.h
```

클라이언트는 기본적으로 성공 시 `[완료]` 요약만 출력한다. 패킷별 송수신과 `FIN_ACK 0 확인`을 보려면 클라이언트 컴파일 명령에 `-DDEBUG=1`을 추가한다. `demo.py`는 상세 로그를 자동으로 켠다. `cmp`는 두 파일이 같으면 출력 없이 성공한다. 서버는 `Ctrl+C`로 종료한다.

- 서버 사용법은 `./Project/server [포트 [수신디렉터리]]`, 클라이언트는 `./Project/client 서버주소 파일경로 [포트]`다. 기본 포트는 9000이다.
- 직접 고른 파일을 보내려면 위 `./Project/client` 명령에서 `Project/protocol.h`를 사진이나 PDF 등 전송할 파일의 경로로 바꾼다.
- 다른 컴퓨터로 보낼 때는 `127.0.0.1` 자리에 서버의 IPv4 주소를 넣는다. 파일 경로에 공백이 있으면 따옴표로 묶는다.
- 수신 폴더에 같은 이름의 파일이 있으면 서버가 SYN을 거부한다. 다시 시연할 때는 새 수신 폴더를 지정하거나 다른 파일명으로 보낸다.

## 수업 예제와 공개 RUDP를 적용한 위치

수업 예제는 저장소의 「Reliable UDP 파일 전송 설계 발표 (2)」 3장과 8~11장의 발췌 및 발표자 노트를 참고했다.

| 근거 | 이 프로젝트에서 확인할 함수와 동작 |
| --- | --- |
| `pi_client.c`, `sender.c` | `client.c`의 `open_sender()`가 서버 주소를 찾는다. `send_data()`가 파일을 분할하고 각 조각의 바이트를 최대 32칸에 보관한다. |
| `concurrrent_server_poll.c`, `poll_ack_demo.c` | 클라이언트의 `wait_for_reply()`가 가장 이른 재전송 기한까지 기다린다. 서버의 `service_sessions()`는 새 패킷이 오지 않아도 밀린 ACK를 보낸다. |
| andrewzk/Reliable-UDP | `apply_ack()`가 확인된 조각을 표시하고, `send_data()`와 `transmit()`이 미확인 조각별로 재전송한다. 서버의 `handle_data()`는 중복을 걸러내고 `encode_ranges()`가 기록한 구간을 만든다. |

공개 구현에서 ACK 확인, 시간 초과 처리, 최근 중복 판별 흐름을 참고했다. 원본은 윈도우가 3이고 `seq + 1`로 응답한다. 이 프로젝트의 32칸 송수신 관리, 순서가 바뀐 조각의 파일 기록, 범위 ACK는 팀 규격에 맞게 직접 구현했다. 20바이트 헤더와 CRC32 계산법은 유지하고 ACK 본문에 빅 엔디언 64비트 시작·끝 번호 쌍을 1~17개 넣는다.

[팀 패킷 규격](protocol.h) · [원본 ACK 확인](https://github.com/andrewzk/Reliable-UDP/blob/a009a11d7500858519e04690bce6fee25e38bec7/rudp.c#L433-L448) · [재전송](https://github.com/andrewzk/Reliable-UDP/blob/a009a11d7500858519e04690bce6fee25e38bec7/rudp.c#L874-L911) · [중복 DATA](https://github.com/andrewzk/Reliable-UDP/blob/a009a11d7500858519e04690bce6fee25e38bec7/rudp.c#L567-L588) · [윈도우 정의](https://github.com/andrewzk/Reliable-UDP/blob/a009a11d7500858519e04690bce6fee25e38bec7/rudp.h#L8)
