# Hướng dẫn cài đặt và triển khai trên Ubuntu (VMware)

Tài liệu này tổng hợp toàn bộ lệnh cài đặt môi trường, kiểm thử và triển khai dự án **Network Sniffer** trên máy ảo **Ubuntu** (22.04 / 24.04) chạy trên **VMware**, sử dụng đồng thời **Docker** và **Tailscale**.

---

## 1. Cài đặt Python và công cụ mạng / kiểm thử

Mở Terminal trên Ubuntu và chạy:

```bash
sudo apt update && sudo apt upgrade -y
sudo apt install -y \
  python3 python3-pip python3-cryptography python3-scapy \
  openssl curl ca-certificates gnupg lsb-release \
  net-tools iproute2 tshark
```

> **Ghi chú:**
> - Chương trình chính chỉ dùng thư viện chuẩn của Python (`>= 3.8`).
> - `python3-cryptography` dùng cho `make_cert.py`; `python3-scapy` và `tshark` dùng cho bài kiểm thử đối chiếu (`test_sniffer.py`, `verify_pcap.py`).

---

## 2. Cài đặt Docker Engine & Docker Compose plugin

```bash
# Thêm GPG key và repository chính thức của Docker
sudo install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor --yes -o /etc/apt/keyrings/docker.gpg
sudo chmod a+r /etc/apt/keyrings/docker.gpg

echo \
  "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu \
  $(. /etc/os-release && echo "${UBUNTU_CODENAME:-$VERSION_CODENAME}") stable" | \
  sudo tee /etc/apt/sources.list.d/docker.list > /dev/null

# Bắt buộc cập nhật lại danh sách gói sau khi thêm repo rồi mới cài
sudo apt update
sudo apt install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin

# Cho phép user hiện tại chạy docker không cần sudo
sudo usermod -aG docker "$USER"
newgrp docker

# Kiểm tra phiên bản
docker --version && docker compose version
```

---

## 3. Cài đặt và đăng nhập Tailscale

```bash
curl -fsSL https://tailscale.com/install.sh | sh
sudo tailscale up
```

Mở đường dẫn đăng nhập hiện trên terminal để vào **cùng tài khoản / tailnet** với máy còn lại, sau đó kiểm tra:

```bash
tailscale ip -4
tailscale status
```

---

## 4. Đưa mã nguồn vào Ubuntu và chạy kiểm thử

Tạo thư mục dự án trên Ubuntu:

```bash
mkdir -p ~/network-sniffer && cd ~/network-sniffer
```

### Chép mã nguồn từ máy Windows sang Ubuntu (tùy chọn qua `scp`)
Trên Ubuntu (cài OpenSSH Server nếu chưa có):

```bash
sudo apt install -y openssh-server
```

Từ PowerShell trên máy Windows (trong thư mục dự án):

```powershell
scp -r * <USER_UBUNTU>@<IP_UBUNTU>:~/network-sniffer/
```

> **Lưu ý bảo mật:** Nếu máy Ubuntu chỉ đóng vai trò **Client**, **không** chép `certs/server.key` hay file `.env` của Server sang; chỉ chép chứng chỉ công khai `certs/server.crt`.

### Chạy bộ kiểm thử tự động

```bash
cd ~/network-sniffer
python3 -m unittest -v test_sniffer
```

---

## 5. Triển khai theo vai trò

### Kịch bản A: Ubuntu làm **Client** (gửi gói về Server qua Tailscale + TLS)

1. Xem tên card mạng thật của máy ảo Ubuntu (thường là `ens33` hoặc `eth0` trên VMware):

   ```bash
   ip -br a
   ```

   *(Trong VMware, đặt Network Adapter của VM ở chế độ **NAT** hoặc **Bridged**.)*

2. Kiểm tra kết nối tới cổng `9999` của Server qua Tailscale:

   ```bash
   nc -zv <TAILSCALE_IP_SERVER> 9999
   ```

3. Cập nhật `server` trong `config.tailscale.json` thành `<TAILSCALE_IP_SERVER>` (nếu khác), rồi chạy thử gói giả lập:

   ```bash
   cd ~/network-sniffer
   SNIFFER_TOKEN="<SNIFFER_TOKEN>" \
   python3 sniffer_client.py --config config.tailscale.json --server <TAILSCALE_IP_SERVER> --demo
   ```

4. Chạy bắt gói tin thật (bật `--promisc` và proxy dashboard cục bộ `http://127.0.0.1:8080`):

   ```bash
   cd ~/network-sniffer
   sudo SNIFFER_TOKEN="<SNIFFER_TOKEN>" \
   python3 sniffer_client.py --config config.tailscale.json --server <TAILSCALE_IP_SERVER> --iface ens33 --promisc
   ```

   - Thay `ens33` bằng tên card mạng thực tế từ lệnh `ip -br a`.
   - Có thể lọc bớt lưu lượng bằng `--proto tcp` hoặc `--filter-port 443`.
   - Khi đang chạy, mở trình duyệt tại `http://127.0.0.1:8080` hoặc `http://<TAILSCALE_IP_SERVER>:8080`.

5. *(Tùy chọn)* Chạy Client bằng Docker trên Linux (`network_mode: host`):

   ```bash
   cat > .env <<EOF
   SNIFFER_TOKEN=<SNIFFER_TOKEN>
   SNIFFER_SERVER=<TAILSCALE_IP_SERVER>
   SNIFFER_IFACE=ens33
   SNIFFER_PROTO=
   EOF

   docker compose --profile client up -d --build
   docker compose --profile client logs -f client
   ```

   *(Lưu ý: service `client` mặc định trong `docker-compose.yml` không bật `--tls` / `--tailscale-auto-exclude`; nếu Server bật TLS hãy dùng lệnh Python ở bước 4.)*

---

### Kịch bản B: Ubuntu làm **Server** (Docker + Tailscale + TLS)

```bash
cd ~/network-sniffer

# 1. Lấy IP Tailscale của máy Ubuntu
TS_IP=$(tailscale ip -4)
echo "Tailscale IP: $TS_IP"

# 2. Tạo chứng chỉ TLS cho IP Tailscale của Ubuntu
# Lưu ý: container chạy bằng user "sniffer" (UID 10001), nên cần cấp quyền đọc server.key cho UID 10001
mkdir -p certs
python3 make_cert.py --ip "$TS_IP" --dns "$(hostname)" --out-dir certs
sudo chown 10001:10001 certs/server.key
sudo chmod 0400 certs/server.key
chmod 0644 certs/server.crt

# 3. Sinh token ngẫu nhiên và tạo file .env
# Lưu ý: trên Linux dùng dấu ":" cho COMPOSE_PATH_SEPARATOR
TOKEN=$(python3 -c "import secrets; print(secrets.token_urlsafe(24))")
cat > .env <<EOF
SNIFFER_TOKEN=$TOKEN
SNIFFER_PORT=9999
SNIFFER_BIND=127.0.0.1
DASHBOARD_PORT=8080
DASHBOARD_BIND=127.0.0.1
TAILSCALE_IP=$TS_IP
COMPOSE_PATH_SEPARATOR=:
COMPOSE_FILE=docker-compose.yml:docker-compose.host-tailscale.yml
EOF

echo "SNIFFER_TOKEN=$TOKEN"

# 4. Build và khởi chạy Server
docker compose up -d --build
docker compose ps
docker compose logs -f server
```

> Nếu Ubuntu có bật tường lửa `ufw`, mở cổng trên interface `tailscale0`:
>
> ```bash
> sudo ufw allow in on tailscale0 to any port 9999 proto tcp
> sudo ufw allow in on tailscale0 to any port 8080 proto tcp
> ```

---

## 6. Kiểm tra và đối chiếu file `.pcap` với Wireshark (`tshark`)

```bash
# Lấy file capture.pcap từ container server ra ngoài
docker compose cp server:/data/capture.pcap .

# Đối chiếu từng trường header với tshark
python3 verify_pcap.py capture.pcap
```

---

## 7. Các lệnh quản lý Docker thường dùng

```bash
docker compose ps                  # Xem trạng thái container
docker compose logs -f server      # Xem log realtime
docker compose restart server      # Khởi động lại server (làm mới bộ nhớ đệm dashboard)
docker compose down                # Dừng container (giữ dữ liệu trong volume)
docker compose down -v             # Dừng và xóa luôn dữ liệu volume
```
