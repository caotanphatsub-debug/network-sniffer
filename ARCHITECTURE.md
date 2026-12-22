# Kiến trúc tổng thể hệ thống Network Sniffer

Dự án **Network Sniffer (Client – Server)** là hệ thống thu thập, giải mã giao thức TCP/IP, ghép luồng tầng ứng dụng, lưu trữ `.jsonl`/`.pcap` và giám sát trực quan qua web dashboard, xây dựng hoàn toàn trên **thư viện chuẩn Python ≥ 3.8** (không phụ thuộc gói bên thứ ba để chạy).

---

## 1. Tổng quan kiến trúc phân tán

Hệ thống tách biệt **máy Client** (nơi bắt gói tin trên card mạng thật) và **máy Server** (nơi tiếp nhận, xác thực, lưu trữ và phục vụ dashboard), kết nối qua TCP socket (tùy chọn mã hóa **TLS** và chạy qua **Tailscale** + **Docker**).

```mermaid
flowchart LR
    subgraph ClientHost["Máy Client (Windows / Linux)"]
        NIC["Card mạng / Raw Socket"] -->|"bytes thô"| Client["sniffer_client.py"]
        Client -->|"TLS + TCP :9999"| Net["Mạng LAN / Tailscale"]
        BrowserC["Trình duyệt Client"] -->|"HTTP :8080"| Proxy["Proxy cục bộ (start_dashboard_proxy)"]
        Proxy -->|"HTTP :8080"| Net
    end

    subgraph ServerHost["Máy Server (Docker / Python)"]
        Net -->|"TLS + TCP :9999"| Server["sniffer_server.py"]
        Net -->|"HTTP :8080"| Server
        Server --> Store["Store (Ring Buffer 5000 gói)"]
        Server --> Log["capture.jsonl"]
        Server --> Pcap["capture.pcap (PcapWriter)"]
        BrowserS["Trình duyệt Server"] -->|"HTTP :8080"| Store
    end
```

---

## 2. Cấu trúc các module mã nguồn

| Thành phần | File | Vai trò chính |
|---|---|---|
| **Bắt & gửi gói (Client)** | `sniffer_client.py` | Mở raw socket (`AF_PACKET` trên Linux, `AF_INET` + `SIO_RCVALL` trên Windows), tách luồng Producer–Consumer, lọc, ghép luồng TCP, giới hạn tốc độ (`RateGuard`), gửi lô qua `Uplink`, và chạy `start_dashboard_proxy` (tùy chọn). |
| **Giải mã gói TCP/IP** | `packet_parser.py` | Giải đóng gói thủ công bằng `struct.unpack` (big-endian `!`): Ethernet II / VLAN 802.1Q, ARP, IPv4, IPv6 (kèm tối đa 8 extension headers), ICMP/ICMPv6, TCP, UDP, DNS. |
| **Ghép luồng TCP** | `tcp_streams.py` | Lớp `TcpStreamTracker` ghép phần đầu mỗi luồng TCP (tối đa `8192` byte/luồng, tối đa `2000` luồng, `max_pending=32`) theo số `seq` 32-bit (xử lý wrap-around, đến sai thứ tự, truyền lại). |
| **Nhận diện tầng ứng dụng** | `app_layer.py` | Nhận diện `HTTP` (phương thức, dòng đầu, header `Host`) và `TLS` `ClientHello` (tên miền **SNI** trong extension `0`), làm sạch ký tự điều khiển (`clean`). |
| **Tiếp nhận & Web Server** | `sniffer_server.py` | Tiếp nhận tối đa `64` kết nối client (`State.slots`), xác thực HMAC-SHA256 (+ TLS tùy chọn), làm sạch dữ liệu (`sanitize`), lưu vào `Store`, ghi lô ra `.jsonl`/`.pcap` và phục vụ API/dashboard HTTP. |
| **Giao diện web** | `dashboard.html` | Dashboard SPA thuần HTML/CSS/JS, tự động poll `/api/stats` và `/api/packets` mỗi giây (tối đa `1000` gói/lần), vẽ biểu đồ lưu lượng 60 giây, lọc giao thức/từ khóa, xem JSON chi tiết và tải `/capture.pcap`. |
| **Xuất/đọc PCAP** | `pcap_writer.py` | `PcapWriter` ghi định dạng `.pcap` chuẩn Ethernet (`0xA1B2C3D4`, link-type `1`), hỗ trợ `fake_ethernet` cho gói raw IP trên Windows và `read_pcap` để đọc lại. |
| **Quản lý cấu hình** | `config_util.py` | Đọc cấu hình JSON theo thứ tự ưu tiên **CLI > file cấu hình > mặc định** (`load_config`, `opt`, `dig`) và xử lý `SIGTERM` (`install_sigterm_handler`) để đóng file gọn khi `docker stop`. |
| **Bảo mật TLS** | `make_cert.py` | Tạo chứng chỉ tự ký (`server.crt`, `server.key`) với Subject Alternative Name (SAN) cho `127.0.0.1`, `localhost`, IP và DNS của Server (dùng `cryptography` hoặc `openssl`). |
| **Đối chiếu & Kiểm thử** | `verify_pcap.py`, `demo_packets.py`, `test_sniffer.py` | Sinh 10 gói `--demo` và gói có IP/TCP Options; đối chiếu từng trường header `.pcap` với `tshark` (`verify_pcap.py`); chạy 27 kiểm thử tự động trong `test_sniffer.py`. |

---

## 3. Luồng xử lý dữ liệu và mô hình đa luồng (Producer – Consumer)

Để tránh mất gói khi lưu lượng mạng cao, cả Client và Server đều tách riêng tác vụ I/O mạng tốc độ cao khỏi tác vụ phân tích/ghi đĩa:

```mermaid
flowchart TD
    subgraph ClientThreads["Luồng bên trong sniffer_client.py"]
        P["Luồng chính (Producer): recvfrom() / --demo"] -->|"enqueue(raw, has_eth)"| CQ["cap_q (Queue tối đa 50 000)"]
        CQ -->|"worker()"| W["Consumer: parse_packet -> TcpStreamTracker -> app_layer -> Filter -> RateGuard"]
        W -->|"uplink.submit(json)"| UQ["Uplink.q (deque tối đa 20 000)"]
        UQ -->|"Uplink._pump(): gom tối đa 200 gói/lần"| S["sendall() qua TCP/TLS"]
        DP["Daemon HTTP Thread (tùy chọn): start_dashboard_proxy"]
    end

    subgraph ServerThreads["Luồng bên trong sniffer_server.py"]
        ACC["Luồng chính: srv.accept()"] -->|"BoundedSemaphore(64)"| HC["Thread handle_client() cho mỗi client"]
        HC -->|"sanitize()"| ST["Store (lock + deque maxlen=5000)"]
        HC -->|"ghi đệm"| IO["capture.jsonl & PcapWriter (autoflush=False)"]
        FL["Thread flusher(): flush mỗi 0.2s"] --> IO
        WEB["ThreadingHTTPServer (Daemon): API + dashboard.html"] --> ST
    end

    S -->|"JSON Lines (MAX_LINE = 512 KB)"| HC
```

### Các cơ chế chống rớt gói & chống vòng lặp
1. **Bộ đệm nhận của nhân OS (`enlarge_buffer`):** Nới `SO_RCVBUFFORCE` (Linux root) hoặc `SO_RCVBUF` theo bậc `64 MB -> 16 MB -> 8 MB -> 1 MB`; trên Linux đọc bộ đếm `PACKET_STATISTICS` (`kernel_drops`) khi thoát.
2. **Hàng đợi có giới hạn:** `cap_q` (`50 000` gói) ở khâu bắt và `Uplink.q` (`20 000` gói, tự kết nối lại với backoff tối đa `30s`) ở khâu gửi; khi thoát đợi tối đa `5s` cho worker và `8s` (`Uplink.stop`) để đẩy nốt gói còn lại.
3. **Chống vòng lặp đường hầm (khi chạy qua Tailscale/VPN):**
   - Bỏ qua các gói có `(server_ip, port)` thuộc chính kết nối client–server (và cổng dashboard khi bật `web_proxy`).
   - `exclude_wireguard` (mặc định bật): hàm `looks_like_tunnel` loại bỏ gói UDP WireGuard/Tailscale (`148/92/64/≥32` byte) và gói `disco` (`TS💬`).
   - `--tailscale-auto-exclude`: gọi `tailscale status --json` (`tailscale_peer_hosts`) để tự loại IP endpoint thực của server khi kết nối P2P, hoặc cảnh báo khi đi qua relay **DERP** (lúc này cần thêm IP DERP vào `--exclude-host`).
   - `RateGuard` (mặc định `3000` gói/giây): cắt lưu lượng vượt ngưỡng để tránh bão gói lặp.

---

## 4. Giao thức truyền tải, bảo mật và API

### 4.1. Bắt tay xác thực & gửi dữ liệu (Client ↔ Server)

```mermaid
sequenceDiagram
    participant C as sniffer_client.py
    participant S as sniffer_server.py

    C->>S: Kết nối TCP (+ TLSv1.2+ ghim chứng chỉ qua --ca)
    S->>C: {"challenge": "<16-byte-hex>", "version": 2}
    Note over C: Tính auth = HMAC-SHA256(SNIFFER_TOKEN, nonce)
    C->>S: {"hello": "<hostname>", "auth": "<hex>"}
    alt Token hợp lệ (hmac.compare_digest)
        S->>C: {"ok": true}
        loop Truyền gói tin (JSON Lines)
            C->>S: 1..200 dòng JSON gói tin (+ raw frame base64, wire_len)
            Note over C,S: Nếu im lặng > 10s, Client gửi {"ping": 1}; Server ngắt sau 45s im lặng
        end
    else Sai token
        S->>C: {"ok": false, "error": "sai token"}
        S--xC: Đóng kết nối
    end
```

### 4.2. Kiểm soát an toàn phía Server (`sniffer_server.py`)
- **Zero-trust với payload client:** `sanitize()` chỉ giữ các khóa trong `ALLOWED_KEYS` (`ethernet`, `ip`, `arp`, `tcp`, `udp`, `icmp`, `dns`, `error`), làm sạch ký tự điều khiển (`clean`), giới hạn kích thước chuỗi và độ dài dòng `MAX_LINE = 512 KB`, giới hạn `64` kết nối đồng thời.
- **Bảo vệ Dashboard:** Kiểm tra `Content-Security-Policy` (`default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'`), `X-Content-Type-Options: nosniff`; khi bind `127.0.0.1` chỉ chấp nhận `Host` là `127.0.0.1`, `localhost`, `::1`.
- **Hardening Docker (`docker-compose.yml`, `Dockerfile`):** Server chạy dưới user `sniffer` (UID `10001`), filesystem `read_only: true`, chỉ ghi vào volume `/data`, `tmpfs: /tmp`, `cap_drop: ALL`, `no-new-privileges: true`.

### 4.3. HTTP API của Dashboard
| Endpoint | Chức năng |
|---|---|
| `GET /` hoặc `/index.html` | Trả về giao diện `dashboard.html` |
| `GET /api/packets?after=ID&limit=300&proto=...&q=...` | Truy vấn danh sách gói mới hơn `ID` (tối đa `1000`/lần) |
| `GET /api/packet?id=ID` | Lấy toàn bộ chi tiết JSON các tầng của gói theo `id` |
| `GET /api/stats` | Trả về `total`, `bytes`, `uptime`, `pps`, `series` (60s), `by_proto`, `by_app`, `talkers` (top 8), `clients` |
| `GET /capture.pcap` | Tải snapshot file `.pcap` hiện tại về mở bằng Wireshark |

---

## 5. Kiến trúc cấu hình và triển khai

### Thứ tự ưu tiên cấu hình
`Tham số dòng lệnh (CLI)` **>** `Biến môi trường (SNIFFER_TOKEN)` **>** `config.json` / `config.tailscale.json` **>** `Giá trị mặc định`

### Các mô hình triển khai được hỗ trợ
1. **Chạy Python trực tiếp (`sniffer_server.py` + `sniffer_client.py`):** Phù hợp thử nhanh trên 1 máy (`--demo`) hoặc mạng LAN.
2. **Server trong Docker + Client Python (`docker-compose.yml`):**
   - Server chạy trong container (Windows/macOS/Linux); Client trên Windows/macOS phải chạy trực tiếp bằng Python để thấy card mạng thật (`Docker Desktop` chạy trong VM nên không thấy card mạng host).
   - Trên Linux, Client có thể chạy bằng Docker với `--profile client` (`network_mode: host`, `NET_RAW`, `NET_ADMIN`).
3. **Docker + Host Tailscale (`docker-compose.yml` + `docker-compose.host-tailscale.yml`):**
   - Khai báo `COMPOSE_FILE` trong `.env` để bind cổng `9999` (TLS) và `8080` **chỉ lên `127.0.0.1` và `TAILSCALE_IP`**, không lộ ra mạng LAN (`0.0.0.0`).
   - Client dùng `config.tailscale.json` (bật sẵn `tls`, `tailscale_auto_exclude`, và `web_proxy` tại `127.0.0.1:8080`).
4. **Tailscale chạy trong container (`docker-compose.tailscale.yml`):**
   - Container `server` dùng `network_mode: service:tailscale` (yêu cầu `TS_AUTHKEY`), không publish cổng nào ra máy chủ.

---

## 6. Kiểm thử và xác minh độ chính xác
- **Kiểm thử đơn vị & tích hợp (`test_sniffer.py`):** Kiểm tra bóc tách header có IP/TCP Options (`HeaderOptionTests`), từ chối IHL/Data Offset sai, ghép luồng TCP có wrap-around và gói đến sai thứ tự (`StreamTests`), ghi/đọc `.pcap` (`PcapTests`), pipeline xác thực token, TLS, proxy dashboard, SIGTERM và đối chiếu tùy chọn với `scapy`.
- **Đối chiếu Wireshark (`verify_pcap.py`):** So sánh trực tiếp các trường `ip.hdr_len`, `tcp.hdr_len`, `tcp.seq_raw`, `tcp.len`, cổng và địa chỉ nguồn/đích giữa `packet_parser.py` và `tshark` trên cùng file `.pcap`.
