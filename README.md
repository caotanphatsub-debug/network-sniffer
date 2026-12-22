# Network Sniffer (Client – Server) – phiên bản 2

Chương trình bắt và phân tích gói tin theo họ giao thức TCP/IP. Mô hình: **máy Client** bắt gói tin trên card mạng rồi gửi về **máy Server**; Server hiển thị, lưu log, xuất file `.pcap` và có **dashboard web**.

```
 [Máy Client]                                                 [Máy Server]
 card mạng → raw socket → packet_parser → ghép luồng TCP      sniffer_server.py
 (sniffer_client.py)      (JSON từng gói)  ──TCP + token (+TLS)──▶  ├─ console + capture.jsonl
 hàng đợi, tự kết nối lại                                         ├─ capture.pcap (Wireshark)
                                                                  └─ dashboard http://127.0.0.1:8080
```

## 1. Họ giao thức TCP/IP

| Tầng (TCP/IP) | Tầng OSI | Giao thức / đơn vị dữ liệu | Hàm xử lý |
|---|---|---|---|
| Ứng dụng | 5–7 | HTTP, DNS, TLS (ClientHello/SNI) | `parse_dns`, `app_layer.detect` |
| Giao vận | 4 | TCP (segment), UDP (datagram) | `parse_tcp`, `parse_udp` |
| Internet | 3 | IPv4, IPv6, ICMP, ICMPv6 | `parse_ipv4`, `parse_ipv6`, `parse_icmp` |
| Truy cập mạng | 1–2 | Ethernet II, VLAN 802.1Q, ARP | `parse_ethernet`, `parse_arp` |

**Đóng gói (encapsulation):** dữ liệu ứng dụng → header TCP/UDP → header IP → header Ethernet. Sniffer giải đóng gói theo chiều ngược lại bằng `struct.unpack` với thứ tự byte mạng (big-endian, ký hiệu `!`).

**Header cần nhớ**

- **Ethernet II (14 byte):** MAC đích (6) | MAC nguồn (6) | EtherType (2; 0x0800 IPv4, 0x86DD IPv6, 0x0806 ARP, 0x8100 VLAN).
- **IPv4 (≥ 20 byte):** Version/IHL, TOS, Total Length, Identification, Flags/Fragment Offset, TTL, Protocol (1 ICMP, 6 TCP, 17 UDP), Checksum, IP nguồn, IP đích.
- **IPv6 (40 byte cố định):** Version/Traffic Class/Flow Label, Payload Length, Next Header, Hop Limit, địa chỉ nguồn/đích (16 byte); các header mở rộng nối theo chuỗi Next Header.
- **TCP (≥ 20 byte):** cổng nguồn/đích, Sequence, Acknowledgment, Data Offset + cờ (SYN, ACK, FIN, RST, PSH, URG), Window, Checksum.
- **UDP (8 byte):** cổng nguồn/đích, Length, Checksum.
- **ARP (28 byte):** Operation (1 hỏi, 2 trả lời), MAC/IP người gửi, MAC/IP đích.
- **TLS ClientHello:** record (0x16) → handshake loại 1 → các extension; extension 0 chứa tên miền **SNI** (thấy được dù HTTPS mã hóa nội dung).

**Ghép luồng TCP (reassembly):** một yêu cầu HTTP hay ClientHello có thể bị chia thành nhiều segment, đến sai thứ tự hoặc bị gửi lại. `tcp_streams.py` ghép phần đầu của mỗi luồng theo số Sequence (có xử lý vòng số 32 bit) rồi mới nhận diện giao thức.

**Promiscuous mode:** card mạng thường chỉ nhận frame gửi tới nó. Linux cần `--promisc` để nhận mọi frame trên đoạn mạng; Windows dùng `SIO_RCVALL`.

## 2. Thư viện lập trình mạng

| Thư viện | Ngôn ngữ | Vai trò |
|---|---|---|
| `socket`, `ssl` | Python (có sẵn) | Socket TCP, raw socket, TLS – **dùng trong bài** |
| `struct`, `threading`, `http.server`, `hmac` | Python (có sẵn) | Giải mã header, đa luồng, dashboard, xác thực |
| `cryptography` (tùy chọn) | Python | Chỉ để `make_cert.py` tạo chứng chỉ TLS |
| Scapy | Python | Tạo/bắt/phân tích gói tin mức cao |
| libpcap / Npcap | C | Thư viện bắt gói chuẩn (tcpdump, Wireshark) |
| Wireshark / tshark | Ứng dụng | Đối chiếu kết quả, mở file `.pcap` |
| `System.Net.Sockets`, SharpPcap | C# | Cách làm của bài tham khảo [1] |

Chạy bằng thư viện chuẩn của Python ≥ 3.8, không cần cài thêm gói nào.

## 3. Cấu trúc mã nguồn

| File | Chức năng |
|---|---|
| `packet_parser.py` | Phân tích Ethernet/VLAN, ARP, IPv4, IPv6, TCP, UDP, ICMP/ICMPv6, DNS |
| `app_layer.py` | Nhận diện HTTP (kèm Host) và TLS ClientHello (SNI) |
| `tcp_streams.py` | Ghép luồng TCP theo Sequence |
| `sniffer_client.py` | Bắt gói, lọc, gửi về server (hàng đợi, tự kết nối lại, token, TLS) |
| `sniffer_server.py` | Nhận nhiều client, xác thực, log, pcap, API + dashboard |
| `dashboard.html` | Giao diện web (thống kê, lọc, chi tiết gói, tải pcap) |
| `pcap_writer.py` | Ghi file `.pcap` |
| `make_cert.py` | Tạo chứng chỉ TLS tự ký |
| `config.json`, `config_util.py` | Cấu hình tập trung (dòng lệnh luôn ưu tiên hơn) |
| `Dockerfile`, `docker-compose.yml`, `docker-compose.tailscale.yml`, `.env.example`, `.dockerignore` | Đóng gói Docker (xem mục 13) |
| `verify_pcap.py` | Đối chiếu kết quả bóc tách header với Wireshark/tshark trên cùng file `.pcap` |
| `demo_packets.py`, `test_sniffer.py` | Gói giả lập (kể cả gói có IP/TCP Options) và 26 bài kiểm thử tự động |

## 4. Chạy thử nhanh trên một máy (không cần quyền admin)

```powershell
# Cửa sổ 1
python sniffer_server.py
# Cửa sổ 2
python sniffer_client.py --server 127.0.0.1 --demo
```

Mở http://127.0.0.1:8080 để xem dashboard. Chế độ `--demo` gửi 10 gói minh họa: TCP SYN, HTTP (1 segment và bị chia đôi), TLS ClientHello bị chia đôi và đến sai thứ tự, DNS, ICMP, ARP, IPv6.

Kiểm thử tự động: `python -m unittest -v test_sniffer` (26 bài; bài đối chiếu Scapy và bài TLS tự bỏ qua nếu thiếu thư viện/OpenSSL)

## 5. Triển khai 2 máy

**Tạo token dùng chung** (chạy một lần, dán cùng một chuỗi cho cả hai máy):

```powershell
python -c "import secrets; print(secrets.token_urlsafe(24))"
```

**Máy Server** (mở cổng 9999 trong firewall nếu cần):

```powershell
$env:SNIFFER_TOKEN = "chuỗi-token"
python sniffer_server.py
```

**Máy Client** (PowerShell chạy bằng quyền Administrator):

```powershell
$env:SNIFFER_TOKEN = "chuỗi-token"
python sniffer_client.py --server IP_SERVER --iface IP_CARD_MẠNG_CỦA_CLIENT
```

Linux: `sudo SNIFFER_TOKEN=... python3 sniffer_client.py --server IP_SERVER --iface eth0 --promisc`

Bộ lọc: `--proto tcp|udp|icmp|arp|dns|http|tls`, `--filter-port 80`, `--filter-host 8.8.8.8`, `--count 100`.

### Cấu hình bằng `config.json`

Mọi tham số đều có thể đặt trong mục `server` hoặc `client` của `config.json` (file nằm cạnh chương trình). Thứ tự ưu tiên: **dòng lệnh > config.json > mặc định**. Token nên đặt bằng biến môi trường `SNIFFER_TOKEN` thay vì ghi vào file.

## 6. Bảo mật

- **Token (HMAC):** server gửi một số ngẫu nhiên, client trả lời bằng `HMAC-SHA256(token, số ngẫu nhiên)`. Token không bao giờ đi qua mạng và không dùng lại được. Không đặt token thì server chấp nhận mọi client và in cảnh báo.
- **TLS (tùy chọn):** mã hóa kênh Client → Server.
  ```powershell
  python make_cert.py --ip IP_SERVER            # tạo server.crt và server.key
  python sniffer_server.py --tls-cert server.crt --tls-key server.key
  python sniffer_client.py --server IP_SERVER --tls --ca server.crt   # chép server.crt sang máy client
  ```
  Client ghim đúng chứng chỉ trong `--ca`, nên không bị giả mạo server. Khóa `server.key` chỉ giữ trên server.
- **Dữ liệu từ client không được tin:** server chỉ nhận các trường cho phép, làm sạch ký tự điều khiển, giới hạn kích thước dòng và số kết nối, ngắt client im lặng quá 45 giây.
- **Dashboard** mặc định chỉ mở cho chính máy server (`127.0.0.1`) và kiểm tra header Host. Dashboard không có mật khẩu, nên chỉ đặt `--web-host 0.0.0.0` trong mạng tin cậy như Tailscale.
- Nội dung HTTP không mã hóa có thể chứa mật khẩu: không chia sẻ file `capture.jsonl`/`capture.pcap`. Chỉ bắt gói trên mạng của bạn hoặc mạng bạn được phép kiểm tra.

## 7. Độ ổn định

- Client gửi bằng một luồng riêng với **hàng đợi** (mặc định 20 000 gói): mất mạng thì gói được giữ lại, tự **kết nối lại** với thời gian chờ tăng dần (tối đa 30 giây), khi thoát còn cố gửi nốt tối đa 8 giây.
- Ping giữ kết nối mỗi 10 giây khi không có gói mới.
- **Giới hạn tốc độ** (`max_rate`, mặc định 3000 gói/giây) và cảnh báo khi bị vượt.
- Server tách theo từng client, hiển thị tên máy, số gói và thời điểm hoạt động cuối.

## 8. Dùng qua Tailscale

1. Cài Tailscale và đăng nhập cùng tài khoản trên cả hai máy; lấy IP server bằng `tailscale ip -4` (dạng `100.x.y.z`).
2. Client: `--server 100.x.y.z`, còn `--iface` vẫn là **card mạng thật**.
3. **Vòng lặp gói tin:** Tailscale gửi dữ liệu bằng UDP (WireGuard) qua card mạng thật; nếu bắt luôn các gói này thì client sẽ gửi chính chúng, sinh gói mới và lặp vô hạn. Chương trình chống bằng 4 lớp:
   - loại gói UDP có dạng WireGuard/Tailscale (`exclude_wireguard`, bật sẵn);
   - `--tailscale-auto-exclude`: hỏi `tailscale status --json` để loại địa chỉ thật của máy server;
   - `exclude_hosts` / `--exclude-host`: loại thủ công, ví dụ IP relay DERP khi Tailscale không đi trực tiếp;
   - `max_rate`: chặn tràn gói và cảnh báo.
4. Khuyến nghị: thêm `--proto tcp` (hoặc `--filter-port`) khi demo, và đặt `--web-host 100.x.y.z` nếu muốn xem dashboard từ máy khác trong tailnet.
5. Nếu có ACL Tailscale, cho phép máy client truy cập cổng 9999 của máy server.

## 9. File `.pcap` và Wireshark

Server ghi `capture.pcap` (Ethernet; gói từ client Windows được thêm header Ethernet giả vì raw socket không có). Mở bằng Wireshark hoặc tải từ nút **Tải .pcap** trên dashboard. File bị ghi đè mỗi lần server khởi động; `capture.jsonl` thì ghi nối tiếp. Muốn không gửi dữ liệu thô thì dùng `--no-raw` (khi đó không xuất được pcap).

## 10. Hạn chế

- Windows: raw socket chỉ thấy IPv4, thường không thấy gói gửi đi từ chính máy; dùng Npcap/Scapy nếu cần đầy đủ. Linux bắt được IPv4/IPv6/ARP.
- Trên `lo` của Linux mỗi gói xuất hiện 2 lần (chiều gửi và nhận).
- Chưa ghép lại các gói bị phân mảnh IP; luồng TCP chỉ ghép phần đầu (8 KB) để nhận diện giao thức; HTTPS không giải mã được nội dung.
- TLS ClientHello nằm trên nhiều TLS record chưa được hỗ trợ.

## 11. Hiệu năng: tách luồng Producer–Consumer và cập nhật theo lô

Lưu lượng thật rất lớn (mở một tab YouTube hay tải file là có hàng nghìn gói/giây). Nếu một vòng lặp vừa bắt gói, vừa bóc tách, vừa gửi đi, chương trình sẽ chậm và bỏ sót gói. Cách giải quyết trong bài:

| Vị trí | Producer (sinh dữ liệu) | Consumer (xử lý) | Cập nhật theo lô |
|---|---|---|---|
| **Client** | Luồng chính chỉ gọi `recvfrom()` rồi bỏ gói thô vào hàng đợi `capture_queue` (mặc định 50 000) | Luồng xử lý: bóc header, ghép luồng TCP, lọc; sau đó đẩy sang luồng gửi `Uplink` | Luồng gửi gom tối đa 200 gói mỗi lần `sendall` |
| **Server** | Mỗi client một luồng nhận | Kho dữ liệu `Store` | Luồng nền flush file `.jsonl`/`.pcap` mỗi 0,2 giây (thay vì mỗi gói) |
| **Dashboard** | Trình duyệt hỏi server mỗi giây, nhận tối đa 1 000 gói/lần | Dựng cả lô trong `DocumentFragment` | Chèn vào bảng đúng 1 lần mỗi lô, không vẽ lại từng dòng |

Phòng rớt gói ở nhiều tầng, và tầng nào rớt đều được đếm và in ra khi kết thúc:

1. **Bộ đệm của hệ điều hành** được tăng lên (Linux dùng `SO_RCVBUFFORCE` khi có root). Client in số gói nhân đã bỏ (`PACKET_STATISTICS`, chỉ Linux).
2. **Hàng đợi bắt gói** (`capture_queue`) và **hàng đợi gửi** (`max_queue`) đều có giới hạn; đầy thì bỏ gói cũ/mới nhất và đếm, chứ không làm chương trình treo hay hết bộ nhớ.
3. **Giới hạn tốc độ** `max_rate` chống vòng lặp bắt–gửi–bắt.

Kết quả đo trên Linux: bắn 20 000 gói UDP qua loopback (40 000 gói thấy được vì mỗi gói hiện ở cả hai chiều) trong khoảng một giây. Trước khi nới bộ đệm, client chỉ nhận được 29 579 gói và nhân bỏ 20 998 gói. Sau khi nới, nhận đủ 40 000/40 000, nhân bỏ 0. Nếu máy bạn vẫn báo rớt gói, hãy lọc bớt bằng `--proto`, `--filter-port` để giảm tải. Trên Windows chỉ dùng được `SO_RCVBUF` thông thường và không có bộ đếm rớt gói của nhân.

Lưu ý: `--count N` đếm theo số gói đã xử lý xong, nên có thể vượt N vài chục gói.

## 12. Kiểm thử bóc header và đối chiếu Wireshark

Khi tự bóc byte thô, lỗi nguy hiểm nhất là tính sai độ dài header: **IHL** (IP) và **Data Offset** (TCP) tính theo *từ 32 bit* nên phải **nhân 4** để ra số byte, và đổi khi gói có Options. Lệch 1 byte là toàn bộ cổng, số Sequence và dữ liệu phía sau đều sai. Trong `packet_parser.py`:

```python
ihl    = (ver_ihl & 0x0F) * 4        # IPv4: 20..60 byte
offset = (off_flags >> 12) * 4       # TCP : 20..60 byte
```

Bài kiểm thử cho phần này (`python -m unittest -v test_sniffer`):

- `HeaderOptionTests.test_headers_with_options`: gói có IP Options (IHL = 6 và 7) và TCP Options (Data Offset = 8), so với giá trị tính tay khi dựng gói.
- `test_invalid_header_lengths_are_rejected`: IHL < 5 hoặc Data Offset < 5 bị từ chối thay vì đọc bậy.
- `test_against_scapy`: đối chiếu từng gói với thư viện Scapy độc lập (cần `pip install scapy`, không có thì bỏ qua).
- `VerifyPcapTests`: kiểm tra chính công cụ đối chiếu.

**Đối chiếu với Wireshark trên cùng một file pcap:**

```powershell
python verify_pcap.py capture.pcap
```

Công cụ tự tìm `tshark` (đi kèm Wireshark; Windows: `C:\Program Files\Wireshark\tshark.exe`), rồi so từng gói các trường IP Header Length, TCP Header Length, cổng, Sequence thô, độ dài dữ liệu TCP, địa chỉ nguồn/đích. Kết quả `[OK] Khớp hoàn toàn` hoặc liệt kê gói lệch (mã thoát 1). Chỉ in bảng để tự so mắt với Wireshark: thêm `--table`. Nếu tshark nằm chỗ khác: `--tshark "đường\dẫn\tshark.exe"`. Công cụ chỉ đọc định dạng `.pcap` (file `capture.pcap` do server xuất ra đúng định dạng này); file Wireshark lưu mặc định là pcapng thì phải chọn *Save As → Wireshark/tcpdump – pcap*.

## 13. Chạy bằng Docker

**Phạm vi:** Docker phù hợp nhất cho **server** (kèm dashboard). **Client** cần nhìn thấy card mạng của máy thật nên chỉ đóng gói được cho Linux.

| Thành phần | Windows / macOS (Docker Desktop) | Linux |
|---|---|---|
| Server + dashboard | Chạy tốt | Chạy tốt |
| Client | **Không bắt được lưu lượng của máy thật**: Docker Desktop chạy container trong một máy ảo Linux nên chỉ thấy mạng của máy ảo đó. Hãy chạy `sniffer_client.py` trực tiếp bằng Python như các mục trên | Chạy được (`network_mode: host`) |

### Server

```powershell
copy .env.example .env          # rồi mở .env, điền SNIFFER_TOKEN
docker compose up -d --build
docker compose logs -f server   # xem log; Ctrl+C để thoát phần xem log
```

Dashboard: http://127.0.0.1:8080. Cổng 9999 được mở cho client. Dừng: `docker compose down` (dữ liệu vẫn còn trong volume). Dừng và xóa cả dữ liệu: `docker compose down -v`.

Lấy file pcap ra ngoài: nút **Tải .pcap** trên dashboard, hoặc `docker compose cp server:/data/capture.pcap .`

Dùng **cùng giá trị `SNIFFER_TOKEN`** trong `.env` của server và khi chạy client trên máy khác.

### Dùng với Tailscale cài sẵn trên máy chủ (đơn giản nhất)

Cài Tailscale trên máy chạy Docker như mục 8, chạy server bằng Docker như trên. Cổng 9999 được mở trên mọi card mạng của máy chủ, kể cả card Tailscale, nên client chỉ cần `--server <IP Tailscale của máy chủ>`.

### Tailscale nằm trong container (không cần cài Tailscale lên máy chủ)

```powershell
# trong .env: điền SNIFFER_TOKEN và TS_AUTHKEY (tạo tại https://login.tailscale.com/admin/settings/keys)
docker compose -f docker-compose.tailscale.yml up -d --build
docker compose -f docker-compose.tailscale.yml exec tailscale tailscale ip -4
```

Server xuất hiện trong tailnet với tên `TS_HOSTNAME` (mặc định `sniffer-server`). Client dùng IP vừa lấy. Cách này **không publish cổng nào ra mạng LAN**; dashboard xem tại `http://<IP Tailscale>:8080` từ máy trong tailnet (không có mật khẩu). `TS_AUTHKEY` là bí mật, đừng chia sẻ.

### Client trên Linux

```bash
# trong .env: điền SNIFFER_TOKEN, SNIFFER_SERVER (IP server), SNIFFER_IFACE (tên card mạng, xem bằng `ip a`)
docker compose --profile client up -d --build
docker compose --profile client logs -f client
```

Container chỉ được cấp đúng hai quyền cần thiết (`NET_RAW`, `NET_ADMIN`), bỏ hết quyền còn lại.

### TLS

Tạo chứng chỉ bằng `make_cert.py` (mục 6), đặt `server.crt` và `server.key` trong thư mục `certs/`, bỏ dấu `#` dòng `./certs:/certs:ro` trong `docker-compose.yml` và thêm `--tls-cert /certs/server.crt --tls-key /certs/server.key` vào lệnh chạy server.

### Các biện pháp an toàn đã áp dụng

- Server chạy bằng người dùng thường (không phải root), hệ thống file chỉ đọc, chỉ ghi được vào `/data`, bỏ toàn bộ quyền Linux, `no-new-privileges`.
- Dashboard mặc định chỉ mở cho máy chạy Docker (`DASHBOARD_BIND=127.0.0.1`); không có mật khẩu nên đừng đặt `0.0.0.0` trên mạng không tin cậy.
- `docker compose` từ chối khởi động nếu chưa đặt `SNIFFER_TOKEN`.
- `.env`, khóa và chứng chỉ không bị đưa vào image (`.dockerignore`).
- `docker stop` gửi SIGTERM; chương trình bắt tín hiệu này để đóng file log/pcap và in thống kê trước khi thoát.

## Tài liệu tham khảo

[1] http://www.codeproject.com/KB/applications/Sniffer.aspx
