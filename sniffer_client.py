"""
sniffer_client.py - Máy CLIENT: bắt gói tin trên card mạng, phân tích rồi gửi về SERVER.

Tính năng: hàng đợi + tự kết nối lại, xác thực token (HMAC), TLS tùy chọn, ghép luồng TCP,
chống lặp gói tin khi đi qua Tailscale/VPN, giới hạn tốc độ gửi.

Cách chạy (cần quyền Administrator/root vì dùng raw socket):
    Linux  : sudo python3 sniffer_client.py --server 192.168.1.10 --iface eth0
    Windows: PowerShell "Run as administrator":
             python sniffer_client.py --server 192.168.1.10 --iface 192.168.1.20
Thử không cần quyền root (gói tin giả lập):
    python sniffer_client.py --server 127.0.0.1 --demo
Mọi thiết lập có thể đặt trong config.json (mục "client"); tham số dòng lệnh luôn ưu tiên hơn.
"""
import argparse
import base64
import collections
import hashlib
import hmac
import http.server
import json
import os
import shutil
import socket
import ssl
import struct
import queue
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

import app_layer
from config_util import dig, install_sigterm_handler, load_config, opt
from demo_packets import build_demo
from packet_parser import parse_packet
from pcap_writer import fake_ethernet
from tcp_streams import TcpStreamTracker

HERE = os.path.dirname(os.path.abspath(__file__))


class AuthError(Exception):
    pass


# --------------------------------------------------------------------------- bắt gói tin
def enlarge_buffer(s):
    """Tăng bộ đệm nhận của hệ điều hành để không rớt gói khi chương trình bận một lúc."""
    for size in (64 << 20, 16 << 20, 8 << 20, 1 << 20):
        if os.name != "nt":
            try:                                  # SO_RCVBUFFORCE (=33): vượt giới hạn rmem_max, cần root
                s.setsockopt(socket.SOL_SOCKET, 33, size)
                return
            except OSError:
                pass
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, size)
            return
        except OSError:
            continue


def kernel_drops(sock):
    """Linux: số gói nhân hệ điều hành đã bỏ vì bộ đệm đầy (PACKET_STATISTICS). Windows: None."""
    if os.name == "nt" or sock is None:
        return None
    try:
        packets, drops = struct.unpack("II", sock.getsockopt(263, 6, 8))   # SOL_PACKET, PACKET_STATISTICS
        return packets, drops
    except (OSError, struct.error):
        return None


def open_raw_socket(iface=None, promisc=False):
    """Mở raw socket. Trả về socket; Windows chỉ thấy IPv4 (không có header Ethernet)."""
    if os.name == "nt":
        host = iface or socket.gethostbyname(socket.gethostname())
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        s.bind((host, 0))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        enlarge_buffer(s)
        s.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
        print(f"[*] Windows: bắt gói trên card có IP {host}")
        return s
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))  # ETH_P_ALL
    enlarge_buffer(s)
    if iface:
        s.bind((iface, 0))
        if promisc:
            mreq = struct.pack("iHH8s", socket.if_nametoindex(iface), 1, 0, b"")  # PACKET_MR_PROMISC
            s.setsockopt(263, 1, mreq)                                          # SOL_PACKET, ADD_MEMBERSHIP
    return s


def looks_like_tunnel(payload):
    """UDP của WireGuard/Tailscale (kể cả gói 'disco'): cần loại để không bắt chính đường truyền."""
    n = len(payload)
    if n >= 4 and payload[1:4] == b"\x00\x00\x00":
        t = payload[0]
        if (t == 1 and n == 148) or (t == 2 and n == 92) or (t == 3 and n == 64) or (t == 4 and n >= 32):
            return True
    return payload.startswith(b"TS\xf0\x9f\x92\xac")


def tailscale_peer_hosts(server_ip):
    """Hỏi `tailscale status --json` để biết địa chỉ thật (endpoint) của máy server."""
    exe = shutil.which("tailscale")
    if not exe and os.name == "nt":
        guess = r"C:\Program Files\Tailscale\tailscale.exe"
        exe = guess if os.path.exists(guess) else None
    if not exe:
        return [], "không tìm thấy lệnh tailscale"
    try:
        out = subprocess.run([exe, "status", "--json"], capture_output=True, text=True,
                             timeout=10, check=True).stdout
        data = json.loads(out)
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        return [], f"không đọc được trạng thái Tailscale ({exc})"
    for peer in (data.get("Peer") or {}).values():
        if server_ip in (peer.get("TailscaleIPs") or []):
            cur = peer.get("CurAddr") or ""
            if cur:
                return [cur.rsplit(":", 1)[0].strip("[]")], f"kết nối trực tiếp tới {cur}"
            relay = peer.get("Relay") or "?"
            return [], (f"đang đi qua relay DERP '{relay}'; nếu thấy gói lặp, hãy thêm IP của "
                        f"relay vào exclude_hosts")
    return [], "server không nằm trong danh sách peer Tailscale"


class RateGuard:
    """Giới hạn số gói gửi/giây; cảnh báo khi bị vượt (dấu hiệu của vòng lặp bắt-gửi-bắt)."""

    def __init__(self, limit):
        self.limit = limit
        self.sec = int(time.time())
        self.count = 0
        self.dropped = 0
        self.total_dropped = 0
        self.last_warn = 0

    def allow(self):
        now = time.time()
        sec = int(now)
        if sec != self.sec:
            if self.dropped and now - self.last_warn > 10:
                print(f"[!] Vượt giới hạn {self.limit} gói/giây, đã bỏ {self.dropped} gói. "
                      f"Nếu đang dùng Tailscale/VPN, hãy lọc --proto tcp hoặc thêm exclude_hosts.")
                self.last_warn = now
            self.sec, self.count, self.dropped = sec, 0, 0
        self.count += 1
        if self.limit and self.count > self.limit:
            self.dropped += 1
            self.total_dropped += 1
            return False
        return True


# --------------------------------------------------------------------------- kết nối lên server
class Uplink(threading.Thread):
    """Luồng gửi: hàng đợi có giới hạn, tự kết nối lại (backoff), ping giữ kết nối."""

    def __init__(self, host, port, token, hostname, ssl_ctx=None, max_queue=20000, max_delay=30):
        super().__init__(daemon=True)
        self.host, self.port = host, port
        self.token = token.encode()
        self.hostname = hostname
        self.ssl_ctx = ssl_ctx
        self.max_queue, self.max_delay = max_queue, max_delay
        self.q = collections.deque()
        self.cv = threading.Condition()
        self.stop_flag = False
        self.deadline = 0.0
        self.connected = threading.Event()
        self.fatal = None
        self.sent = 0
        self.dropped = 0

    def submit(self, line):
        with self.cv:
            if len(self.q) >= self.max_queue:
                self.q.popleft()
                self.dropped += 1
            self.q.append(line)
            self.cv.notify()

    def stop(self, timeout=8.0):
        """Dừng và cố gửi nốt hàng đợi trong tối đa `timeout` giây (kể cả phải kết nối lại)."""
        with self.cv:
            self.deadline = time.time() + timeout
            self.stop_flag = True
            self.cv.notify_all()
        self.join(timeout + 1)

    def _should_exit(self):
        return self.stop_flag and (not self.q or time.time() > self.deadline)

    def _connect(self):
        sock = socket.create_connection((self.host, self.port), timeout=10)
        try:
            if self.ssl_ctx:
                sock = self.ssl_ctx.wrap_socket(sock, server_hostname=self.host)
            rfile = sock.makefile("rb")
            challenge = json.loads(rfile.readline(4096))
            nonce = bytes.fromhex(challenge["challenge"])
            auth = hmac.new(self.token, nonce, hashlib.sha256).hexdigest()
            hello = {"hello": self.hostname, "auth": auth, "version": 2}
            sock.sendall((json.dumps(hello) + "\n").encode())
            reply = json.loads(rfile.readline(4096))
            if not reply.get("ok"):
                raise AuthError(reply.get("error", "server từ chối kết nối"))
            sock.settimeout(30)
            return sock
        except Exception:
            sock.close()
            raise

    def _sleep(self, seconds):
        end = time.time() + seconds
        while not self._should_exit() and time.time() < end:
            time.sleep(0.1)

    def run(self):
        delay = 1
        while not self._should_exit():
            try:
                sock = self._connect()
            except AuthError as exc:
                self.fatal = f"Xác thực thất bại: {exc}"
                return
            except ssl.SSLCertVerificationError as exc:
                self.fatal = (f"Chứng chỉ server không khớp file --ca ({exc.verify_message}). "
                              f"Hãy chép lại server.crt từ máy Server.")
                return
            except (OSError, ValueError, KeyError, ssl.SSLError) as exc:
                print(f"[!] Chưa kết nối được {self.host}:{self.port} ({exc}); thử lại sau {delay}s")
                self._sleep(delay)
                delay = min(delay * 2, self.max_delay)
                continue
            delay = 1
            self.connected.set()
            print(f"[+] Đã kết nối tới server {self.host}:{self.port}"
                  f"{' (TLS)' if self.ssl_ctx else ''}")
            try:
                self._pump(sock)
            except OSError as exc:
                print(f"[!] Mất kết nối ({exc}); đang kết nối lại... "
                      f"({len(self.q)} gói đang chờ trong hàng đợi)")
            finally:
                self.connected.clear()
                try:
                    sock.close()
                except OSError:
                    pass

    def _pump(self, sock):
        last_send = time.time()
        while True:
            with self.cv:
                if not self.q and not self.stop_flag:
                    self.cv.wait(timeout=1.0)
                batch = []
                while self.q and len(batch) < 200:
                    batch.append(self.q.popleft())
                stopping = self.stop_flag
            if batch:
                try:
                    sock.sendall(("\n".join(batch) + "\n").encode())
                except OSError:
                    with self.cv:
                        self.q.extendleft(reversed(batch))
                    raise
                self.sent += len(batch)
                last_send = time.time()
            elif stopping:
                return
            elif time.time() - last_send > 10:
                sock.sendall(b'{"ping":1}\n')
                last_send = time.time()


def make_tls_context(ca, insecure):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = False          # ghim (pin) chứng chỉ qua file --ca thay vì kiểm tra tên
    if insecure:
        print("[!] CẢNH BÁO: --tls-insecure không kiểm tra chứng chỉ server, chỉ dùng để thử nghiệm.")
        ctx.verify_mode = ssl.CERT_NONE
    else:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=ca)
    return ctx


def start_dashboard_proxy(server_host, remote_port, local_port):
    """Mở proxy HTTP tại 127.0.0.1:local_port chuyển tiếp sang dashboard của server."""
    host_fmt = f"[{server_host}]" if ":" in server_host and not server_host.startswith("[") else server_host
    upstream = f"http://{host_fmt}:{remote_port}"
    allowed = {"127.0.0.1", "localhost", "::1"}

    class ProxyHandler(http.server.BaseHTTPRequestHandler):
        server_version = "SnifferDashboardProxy"

        def log_message(self, *args):
            pass

        def _reply(self, code, body, headers):
            self.send_response(code)
            for k in ("Content-Type", "Content-Disposition", "Cache-Control",
                      "X-Content-Type-Options", "Content-Security-Policy"):
                if k in headers:
                    self.send_header(k, headers[k])
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except OSError:
                pass

        def do_GET(self):
            host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]").lower()
            if host not in allowed:
                self._reply(403, "Host không được phép".encode("utf-8"),
                            {"Content-Type": "text/plain; charset=utf-8"})
                return
            try:
                with urllib.request.urlopen(upstream + self.path, timeout=5) as resp:
                    self._reply(resp.status, resp.read(), resp.headers)
            except urllib.error.HTTPError as exc:
                self._reply(exc.code, exc.read(), exc.headers)
            except (urllib.error.URLError, OSError) as exc:
                msg = f"Không kết nối được dashboard tại {upstream}: {exc}".encode("utf-8")
                self._reply(502, msg, {"Content-Type": "text/plain; charset=utf-8"})

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", local_port), ProxyHandler)
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


# --------------------------------------------------------------------------- chương trình chính
def build_parser():
    ap = argparse.ArgumentParser(description="Network Sniffer - Client")
    ap.add_argument("--config", help="Đường dẫn config.json (mặc định: config.json cạnh chương trình)")
    ap.add_argument("--server", help="Địa chỉ IP/tên máy Server (có thể là IP Tailscale 100.x.y.z)")
    ap.add_argument("--port", type=int, help="Cổng Server (mặc định 9999)")
    ap.add_argument("--iface", "--iface-ip", dest="iface",
                    help="Windows: IP của card mạng cần bắt; Linux: tên interface (eth0, wlan0...)")
    ap.add_argument("--promisc", action="store_true", default=None, help="Linux: bật chế độ promiscuous")
    ap.add_argument("--proto", help="Lọc: tcp, udp, icmp, arp, dns, http, tls...")
    ap.add_argument("--filter-port", type=int, help="Chỉ lấy gói có cổng nguồn/đích này")
    ap.add_argument("--filter-host", help="Chỉ lấy gói có IP nguồn/đích này")
    ap.add_argument("--count", type=int, default=0, help="Dừng sau N gói đã gửi (0 = không giới hạn)")
    ap.add_argument("--token", help="Mã xác thực chung với server (hoặc biến môi trường SNIFFER_TOKEN)")
    ap.add_argument("--tls", action="store_true", default=None, help="Mã hóa kênh Client->Server bằng TLS")
    ap.add_argument("--ca", help="File server.crt để xác minh server (dùng cùng --tls)")
    ap.add_argument("--tls-insecure", action="store_true", default=None,
                    help="Bỏ kiểm tra chứng chỉ (chỉ để thử)")
    ap.add_argument("--exclude-host", action="append", help="Bỏ qua gói liên quan IP này (lặp lại được)")
    ap.add_argument("--tailscale-auto-exclude", action="store_true", default=None,
                    help="Tự tìm endpoint thật của server qua `tailscale status` để loại khỏi gói bắt")
    ap.add_argument("--max-rate", type=int, help="Số gói tối đa gửi mỗi giây (0 = không giới hạn)")
    ap.add_argument("--no-raw", action="store_true", default=None,
                    help="Không gửi dữ liệu thô (server sẽ không xuất được pcap)")
    ap.add_argument("--web-proxy", type=int,
                    help="Mở dashboard cục bộ tại http://127.0.0.1:<cổng> chuyển tiếp tới server (0 = tắt)")
    ap.add_argument("--web-remote-port", type=int,
                    help="Cổng dashboard trên máy server (mặc định 8080)")
    ap.add_argument("--quiet", action="store_true", help="Không in từng gói ra màn hình")
    ap.add_argument("--demo", action="store_true", help="Gửi gói tin giả lập, không cần quyền root")
    return ap


def main():
    args = build_parser().parse_args()
    install_sigterm_handler()
    cfg_all, cfg_path = load_config(args.config, HERE)
    cfg = cfg_all.get("client", {}) if isinstance(cfg_all, dict) else {}
    if cfg_path:
        print(f"[*] Dùng cấu hình: {cfg_path}")

    server = opt(args.server, cfg, "server", "127.0.0.1")
    if not str(server).strip():
        sys.exit("[!] Chưa có địa chỉ server: đặt --server (hoặc SNIFFER_SERVER trong file .env của Docker).")
    port = int(opt(args.port, cfg, "port", 9999))
    iface = opt(args.iface, cfg, "iface", "") or None
    promisc = bool(opt(args.promisc, cfg, "promisc", False))
    proto = (opt(args.proto, cfg, "filter.proto", "") or "").lower()
    fport = int(opt(args.filter_port, cfg, "filter.port", 0) or 0)
    fhost = opt(args.filter_host, cfg, "filter.host", "") or ""
    token = args.token or os.environ.get("SNIFFER_TOKEN") or dig(cfg, "token", "") or ""
    use_tls = bool(opt(args.tls, cfg, "tls.enabled", False))
    ca = opt(args.ca, cfg, "tls.ca", "server.crt")
    insecure = bool(opt(args.tls_insecure, cfg, "tls.insecure", False))
    exclude = set(dig(cfg, "exclude_hosts", []) or []) | set(args.exclude_host or [])
    exclude_wg = bool(dig(cfg, "exclude_wireguard", True))
    ts_auto = bool(opt(args.tailscale_auto_exclude, cfg, "tailscale_auto_exclude", False))
    max_rate = int(opt(args.max_rate, cfg, "max_rate", 3000))
    send_raw = False if args.no_raw else bool(dig(cfg, "send_raw", True))
    snaplen = int(dig(cfg, "snaplen", 1600))
    max_queue = int(dig(cfg, "max_queue", 20000))
    max_delay = int(dig(cfg, "reconnect_max_delay", 30))
    web_proxy = int(opt(args.web_proxy, cfg, "web_proxy.port", 0) or 0)
    web_remote_port = int(opt(args.web_remote_port, cfg, "web_proxy.remote_port", 8080) or 8080)

    try:
        server_ip = socket.gethostbyname(server)
    except OSError:
        server_ip = server
    if ts_auto:
        hosts, note = tailscale_peer_hosts(server_ip)
        exclude.update(hosts)
        print(f"[*] Tailscale: {note}")
    if exclude:
        print(f"[*] Bỏ qua gói liên quan: {', '.join(sorted(exclude))}")
    if not token:
        print("[!] Chưa đặt token: server có token sẽ từ chối kết nối này.")

    ssl_ctx = None
    if use_tls:
        try:
            ssl_ctx = make_tls_context(ca, insecure)
        except (OSError, ssl.SSLError) as exc:
            sys.exit(f"[!] Không đọc được chứng chỉ '{ca}': {exc}")

    hostname = socket.gethostname()
    uplink = Uplink(server, port, token, hostname, ssl_ctx, max_queue, max_delay)
    uplink.start()
    uplink.connected.wait(5)
    if uplink.fatal:
        sys.exit(f"[!] {uplink.fatal}")

    proxy_httpd = None
    if web_proxy > 0:
        try:
            proxy_httpd = start_dashboard_proxy(server, web_remote_port, web_proxy)
            print(f"[*] Dashboard cục bộ: http://127.0.0.1:{web_proxy} -> http://{server}:{web_remote_port}")
        except OSError as exc:
            print(f"[*] Bỏ qua proxy dashboard tại 127.0.0.1:{web_proxy} ({exc})")

    tracker = TcpStreamTracker()
    guard = RateGuard(max_rate)
    sent = 0

    def process(raw, has_eth):
        nonlocal sent
        pkt = parse_packet(raw, has_eth)
        payload = pkt.pop("_payload", b"")
        ip, tcp, udp = pkt.get("ip"), pkt.get("tcp"), pkt.get("udp")

        # 1) Loại gói thuộc chính đường truyền của chương trình (tránh vòng lặp vô hạn)
        if ip:
            pair = (ip["src_ip"], ip["dst_ip"])
            l4 = tcp or udp
            if l4 and server_ip in pair and port in (l4["src_port"], l4["dst_port"]):
                return
            if l4 and web_proxy > 0 and (server_ip in pair or "127.0.0.1" in pair) and web_remote_port in (l4["src_port"], l4["dst_port"]):
                return
            if exclude and (pair[0] in exclude or pair[1] in exclude):
                return
            if udp and exclude_wg and looks_like_tunnel(payload):
                return

        # 2) Ghép luồng TCP để nhận diện HTTP/TLS bị chia nhiều segment
        if tcp and ip:
            key = (ip["src_ip"], tcp["src_port"], ip["dst_ip"], tcp["dst_port"])
            if "app" in pkt:
                tracker.finish(key)
            else:
                buf = tracker.feed(key, tcp["seq"], tcp["flags"], payload)
                if buf is not None:
                    if not app_layer.could_be_app(buf):
                        tracker.finish(key)
                    else:
                        res = app_layer.detect(buf)
                        if res:
                            pkt["app"] = res
                            pkt["summary"] += f" | {res['proto']} (ghép luồng): {res['info']}"
                            tracker.finish(key)

        # 3) Bộ lọc người dùng
        if proto and proto != pkt["proto"].lower() and proto != pkt.get("app", {}).get("proto", "").lower():
            return
        l4 = tcp or udp
        if fport and not (l4 and fport in (l4["src_port"], l4["dst_port"])):
            return
        if fhost and not (ip and fhost in (ip["src_ip"], ip["dst_ip"])):
            return
        if not guard.allow():
            return

        pkt["ts"] = time.time()
        if send_raw:
            frame = raw if has_eth else fake_ethernet(raw)
            pkt["raw"] = base64.b64encode(frame[:snaplen]).decode()
            pkt["wire_len"] = len(frame)
        uplink.submit(json.dumps(pkt, ensure_ascii=False, separators=(",", ":")))
        sent += 1
        if not args.quiet:
            print(f"[{sent}] {pkt['summary']}")

    # ---- Producer - Consumer ------------------------------------------------------------
    # Luồng chính (producer) CHỈ làm một việc: recvfrom() rồi nhét gói thô vào hàng đợi,
    # để quay lại đọc ngay, không bị chậm bởi việc bóc header/ghép luồng/gửi mạng.
    # Luồng xử lý (consumer) lấy gói ra bóc tách, lọc rồi đẩy sang luồng gửi (Uplink).
    cap_q = queue.Queue(maxsize=int(dig(cfg, "capture_queue", 50000)))
    cap_dropped = 0
    worker_errors = 0
    stop_worker = threading.Event()

    def worker():
        nonlocal worker_errors
        while True:
            try:
                raw, has_eth = cap_q.get(timeout=0.2)
            except queue.Empty:
                if stop_worker.is_set():
                    return
                continue
            try:
                process(raw, has_eth)
            except Exception as exc:        # một gói lỗi không được làm chết luồng xử lý
                worker_errors += 1
                if worker_errors <= 3:
                    print(f"[!] Lỗi khi xử lý một gói: {exc!r}")
            finally:
                cap_q.task_done()

    def enqueue(raw, has_eth):
        nonlocal cap_dropped
        try:
            cap_q.put_nowait((raw, has_eth))
        except queue.Full:
            cap_dropped += 1

    threading.Thread(target=worker, daemon=True).start()

    sock = None
    try:
        if args.demo:
            for frame in build_demo():
                enqueue(frame, True)
                time.sleep(0.1)
        else:
            sock = open_raw_socket(iface, promisc)
            print("[*] Đang bắt gói tin... (Ctrl+C để dừng)")
            while not args.count or sent < args.count:
                if uplink.fatal:
                    break
                raw, addr = sock.recvfrom(65535)
                if os.name == "nt":
                    has_eth = False
                else:
                    has_eth = addr[3] in (1, 772)        # ARPHRD_ETHER, ARPHRD_LOOPBACK
                    if not has_eth and raw[:1] and raw[0] >> 4 not in (4, 6):
                        continue                         # interface lạ (không phải Ethernet/IP)
                enqueue(raw, has_eth)
    except PermissionError:
        print("[!] Cần quyền Administrator/root để dùng raw socket.", file=sys.stderr)
    except (OSError, ValueError) as exc:
        print(f"[!] Lỗi khi bắt gói: {exc}", file=sys.stderr)
    except KeyboardInterrupt:
        pass
    finally:
        if sock is not None and os.name == "nt":
            try:
                sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
            except OSError:
                pass
        wait_until = time.time() + 5            # chờ luồng xử lý làm nốt các gói còn trong hàng đợi
        try:
            while cap_q.unfinished_tasks and time.time() < wait_until:
                time.sleep(0.05)
        except KeyboardInterrupt:               # bấm Ctrl+C lần hai: bỏ chờ, thoát gọn
            pass
        stop_worker.set()
        if proxy_httpd:
            proxy_httpd.shutdown()
            proxy_httpd.server_close()
        kd = kernel_drops(sock)
        uplink.stop()
        print(f"[+] Kết thúc. Đã gửi {uplink.sent}/{sent} gói; hàng đợi gửi đầy bỏ {uplink.dropped}; "
              f"hàng đợi bắt gói đầy bỏ {cap_dropped}; vượt tốc độ bỏ {guard.total_dropped}.")
        if kd:
            print(f"[*] Nhân hệ điều hành: nhận {kd[0]} gói, bỏ {kd[1]} gói do bộ đệm đầy.")
            if kd[1]:
                print("[!] Có gói bị rớt ở mức hệ điều hành: hãy thêm bộ lọc (--proto, --filter-port) "
                      "để giảm tải.")
        if uplink.fatal:
            print(f"[!] {uplink.fatal}", file=sys.stderr)
            sys.exit(2)


if __name__ == "__main__":
    main()
