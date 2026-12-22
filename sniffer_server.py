"""
sniffer_server.py - Máy SERVER: nhận gói tin từ các Client, xác thực, hiển thị, ghi log,
xuất file .pcap và phục vụ dashboard web.

    python sniffer_server.py                       # dùng config.json
    python sniffer_server.py --token MATKHAU --web-port 8080
    python sniffer_server.py --tls-cert server.crt --tls-key server.key

Dashboard: http://127.0.0.1:8080  (mặc định chỉ mở cho máy server; đổi bằng --web-host)
"""
import argparse
import base64
import binascii
import collections
import hashlib
import hmac
import http.server
import json
import os
import socket
import ssl
import sys
import threading
import time
from collections import Counter
from urllib.parse import parse_qs, urlparse

from config_util import dig, install_sigterm_handler, load_config, opt
from pcap_writer import PcapWriter

HERE = os.path.dirname(os.path.abspath(__file__))
MAX_LINE = 512 * 1024          # độ dài tối đa một dòng JSON từ client
MAX_CONNECTIONS = 64
IDLE_TIMEOUT = 45              # client im lặng quá lâu (kể cả ping) thì ngắt
ALLOWED_KEYS = ("ethernet", "ip", "arp", "tcp", "udp", "icmp", "dns", "error")


# --------------------------------------------------------------------------- kho dữ liệu
class Store:
    def __init__(self, size):
        self.lock = threading.Lock()
        self.packets = collections.deque(maxlen=size)
        self.next_id = 1
        self.total = 0
        self.bytes = 0
        self.by_proto = Counter()
        self.by_app = Counter()
        self.by_client = Counter()
        self.talkers = Counter()
        self.sec_counts = Counter()
        self.clients = {}
        self.started = time.time()

    def add(self, pkt):
        with self.lock:
            pkt["id"] = self.next_id
            self.next_id += 1
            self.packets.append(pkt)
            self.total += 1
            self.bytes += pkt["size"]
            self.by_proto[pkt["proto"]] += 1
            if "app" in pkt:
                self.by_app[pkt["app"]["proto"]] += 1
            self.by_client[pkt["client"]] += 1
            src = pkt["src"].rsplit(":", 1)[0] if pkt["proto"] in ("TCP", "UDP") else pkt["src"]
            if src in self.talkers or len(self.talkers) < 5000:
                self.talkers[src] += 1
            now = int(time.time())
            self.sec_counts[now] += 1
            if len(self.sec_counts) > 200:
                for k in [k for k in self.sec_counts if k < now - 120]:
                    del self.sec_counts[k]
            return pkt["id"]

    def register(self, cid, info):
        with self.lock:
            self.clients[cid] = info

    def unregister(self, cid):
        with self.lock:
            self.clients.pop(cid, None)

    @staticmethod
    def lite(p):
        return {"id": p["id"], "time": p["time"], "client": p["client"], "proto": p["proto"],
                "app": p.get("app", {}).get("proto", ""), "src": p["src"], "dst": p["dst"],
                "size": p["size"], "summary": p["summary"]}

    def query(self, after, limit, proto, text):
        proto, text = proto.lower(), text.lower()
        with self.lock:
            items = [p for p in self.packets if p["id"] > after]
            latest = self.next_id - 1
        out, last, truncated = [], after, False
        for p in items:
            ok = True
            if proto and proto != p["proto"].lower() and proto != p.get("app", {}).get("proto", "").lower():
                ok = False
            if ok and text and text not in p["summary"].lower():
                ok = False
            last = p["id"]
            if ok:
                out.append(self.lite(p))
                if len(out) >= limit:
                    truncated = True
                    break
        if not truncated:
            last = latest
        return {"packets": out, "last_id": last}

    def get(self, pid):
        with self.lock:
            if not self.packets:
                return None
            index = pid - self.packets[0]["id"]
            if 0 <= index < len(self.packets):
                return self.packets[index]
        return None

    def stats(self):
        with self.lock:
            now = int(time.time())
            series = [self.sec_counts.get(now - 59 + i, 0) for i in range(60)]
            return {
                "total": self.total, "bytes": self.bytes,
                "uptime": int(time.time() - self.started),
                "pps": series[-2] if len(series) > 1 else 0,
                "series": series,
                "by_proto": dict(self.by_proto.most_common()),
                "by_app": dict(self.by_app.most_common()),
                "talkers": [{"ip": k, "count": v} for k, v in self.talkers.most_common(8)],
                "clients": [dict(c, last_seen=int(time.time() - c["last_seen"]))
                            for c in self.clients.values()],
            }


def clean(text, limit=200):
    """Giữ chữ in được (kể cả tiếng Việt), thay ký tự điều khiển/ESC/đảo chiều chữ bằng dấu chấm."""
    return "".join(c if c.isprintable() else "." for c in str(text))[:limit]


def sanitize(raw, client):
    """Chỉ giữ các khóa cho phép, làm sạch chuỗi: không tin dữ liệu từ client."""
    out = {k: raw[k] for k in ALLOWED_KEYS if k in raw}
    out["proto"] = clean(raw.get("proto", "Other"), 16)
    out["src"] = clean(raw.get("src", ""), 64)
    out["dst"] = clean(raw.get("dst", ""), 64)
    out["summary"] = clean(raw.get("summary", ""), 400)
    size = raw.get("size")
    out["size"] = size if isinstance(size, int) and 0 <= size < 10 ** 7 else 0
    app = raw.get("app")
    if isinstance(app, dict):
        out["app"] = {"proto": clean(app.get("proto", ""), 16), "info": clean(app.get("info", ""), 300)}
    ts = raw.get("ts")
    now = time.time()
    out["ts"] = float(ts) if isinstance(ts, (int, float)) and abs(ts - now) < 86400 * 365 else now
    out["time"] = time.strftime("%H:%M:%S", time.localtime(out["ts"]))
    out["client"] = client
    return out


# --------------------------------------------------------------------------- xử lý client
class State:
    def __init__(self, args):
        self.token = args["token"].encode()
        self.store = args["store"]
        self.pcap = args["pcap"]
        self.logfile = args["logfile"]
        self.log_lock = threading.Lock()
        self.ssl_ctx = args["ssl_ctx"]
        self.verbose = args["verbose"]
        self.quiet = args["quiet"]
        self.finished = 0
        self.fin_lock = threading.Lock()
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self.next_cid = 0


def send_json(conn, obj):
    conn.sendall((json.dumps(obj) + "\n").encode())


def read_json(rfile, limit=4096):
    line = rfile.readline(limit)
    if not line.endswith(b"\n"):
        return None
    try:
        return json.loads(line)
    except json.JSONDecodeError:
        return None


def handle_client(conn, addr, state):
    store = state.store
    peer = f"{addr[0]}:{addr[1]}"
    cid = None
    name = peer
    try:
        conn.settimeout(10)
        if state.ssl_ctx:
            conn = state.ssl_ctx.wrap_socket(conn, server_side=True)
        rfile = conn.makefile("rb")
        nonce = os.urandom(16)
        send_json(conn, {"challenge": nonce.hex(), "version": 2})
        hello = read_json(rfile)
        if not isinstance(hello, dict):
            print(f"[-] {peer}: bắt tay không hợp lệ")
            return
        if state.token:
            expected = hmac.new(state.token, nonce, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(str(hello.get("auth", "")), expected):
                send_json(conn, {"ok": False, "error": "sai token"})
                print(f"[-] {peer}: bị từ chối (sai token)")
                return
        send_json(conn, {"ok": True})
        name = f"{clean(hello.get('hello', '?'), 40)} ({addr[0]})"
        conn.settimeout(IDLE_TIMEOUT)
        with state.fin_lock:
            state.next_cid += 1
            cid = state.next_cid
        info = {"name": name, "addr": peer, "since": time.strftime("%H:%M:%S"),
                "packets": 0, "last_seen": time.time()}
        store.register(cid, info)
        print(f"[+] Client kết nối: {name}")

        while True:
            line = rfile.readline(MAX_LINE)
            if not line:
                break
            if not line.endswith(b"\n"):
                print(f"[-] {name}: dòng dữ liệu quá dài, ngắt kết nối")
                break
            info["last_seen"] = time.time()
            try:
                raw = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(raw, dict) or "summary" not in raw:
                continue                      # ping hoặc dữ liệu lạ
            pkt = sanitize(raw, name)
            frame = None
            b64 = raw.get("raw")
            if state.pcap and isinstance(b64, str) and len(b64) < 400000:
                try:
                    frame = base64.b64decode(b64, validate=True)
                except (binascii.Error, ValueError):
                    frame = None
            if frame:
                wl = raw.get("wire_len")
                state.pcap.write(pkt["ts"], frame, wl if isinstance(wl, int) else None)
            store.add(pkt)
            info["packets"] += 1
            if state.logfile:
                with state.log_lock:
                    state.logfile.write(json.dumps(pkt, ensure_ascii=False) + "\n")   # flush theo lô ở luồng nền
            if not state.quiet:
                print(f"{pkt['time']} [{name}] {pkt['summary']}")
                if state.verbose:
                    detail = {k: v for k, v in pkt.items()
                              if k in ALLOWED_KEYS or k == "app"}
                    print(json.dumps(detail, indent=2, ensure_ascii=False))
    except socket.timeout:
        print(f"[-] {name}: quá {IDLE_TIMEOUT}s không có tín hiệu, ngắt kết nối")
    except ssl.SSLError as exc:
        print(f"[-] {peer}: lỗi TLS ({exc.reason or exc})")
    except OSError:
        pass
    finally:
        if cid is not None:
            store.unregister(cid)
            print(f"[-] Client ngắt kết nối: {name}")
        try:
            conn.close()
        except OSError:
            pass
        state.slots.release()
        with state.fin_lock:
            state.finished += 1


# --------------------------------------------------------------------------- web dashboard
def make_web_handler(store, pcap, html, allowed_hosts):
    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = "SnifferWeb"

        def log_message(self, *args):
            pass

        def _send(self, code, body, ctype, extra=None):
            if isinstance(body, str):
                body = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; style-src 'unsafe-inline'; "
                             "script-src 'unsafe-inline'; connect-src 'self'")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, obj, code=200):
            self._send(code, json.dumps(obj, ensure_ascii=False), "application/json; charset=utf-8")

        def do_GET(self):
            if allowed_hosts is not None:
                host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]").lower()
                if host not in allowed_hosts:
                    self._send(403, "Host không được phép", "text/plain; charset=utf-8")
                    return
            url = urlparse(self.path)
            qs = parse_qs(url.query)

            def num(name, default, lo, hi):
                try:
                    return max(lo, min(hi, int(qs.get(name, [default])[0])))
                except ValueError:
                    return default

            if url.path in ("/", "/index.html"):
                self._send(200, html, "text/html; charset=utf-8")
            elif url.path == "/api/packets":
                self._json(store.query(num("after", 0, 0, 10 ** 12), num("limit", 300, 1, 1000),
                                       qs.get("proto", [""])[0][:16], qs.get("q", [""])[0][:100]))
            elif url.path == "/api/packet":
                pkt = store.get(num("id", 0, 0, 10 ** 12))
                if pkt:
                    self._json(pkt)
                else:
                    self._json({"error": "không tìm thấy (có thể đã bị đẩy khỏi bộ nhớ đệm)"}, 404)
            elif url.path == "/api/stats":
                self._json(store.stats())
            elif url.path == "/capture.pcap" and pcap:
                self._send(200, pcap.snapshot(), "application/vnd.tcpdump.pcap",
                           {"Content-Disposition": 'attachment; filename="capture.pcap"'})
            else:
                self._send(404, "Không tìm thấy", "text/plain; charset=utf-8")

    return Handler


def start_web(store, pcap, host, port):
    with open(os.path.join(HERE, "dashboard.html"), encoding="utf-8") as f:
        html = f.read()
    loopback = host in ("127.0.0.1", "localhost", "::1")
    allowed = {"127.0.0.1", "localhost", "::1"} if loopback else None
    httpd = http.server.ThreadingHTTPServer((host, port), make_web_handler(store, pcap, html, allowed))
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


# --------------------------------------------------------------------------- chương trình chính
def main():
    ap = argparse.ArgumentParser(description="Network Sniffer - Server")
    ap.add_argument("--config", help="Đường dẫn config.json")
    ap.add_argument("--host")
    ap.add_argument("--port", type=int)
    ap.add_argument("--token", help="Mã xác thực chung với client (hoặc biến môi trường SNIFFER_TOKEN)")
    ap.add_argument("--log", help="File JSON Lines ghi toàn bộ gói tin ('' để tắt)")
    ap.add_argument("--pcap", help="File .pcap xuất ra, mở bằng Wireshark ('' để tắt; bị ghi đè mỗi lần chạy)")
    ap.add_argument("--tls-cert", help="Bật TLS: file chứng chỉ (tạo bằng make_cert.py)")
    ap.add_argument("--tls-key", help="Bật TLS: file khóa riêng")
    ap.add_argument("--web-port", type=int, help="Cổng dashboard web (0 = tắt)")
    ap.add_argument("--web-host", help="Địa chỉ mở dashboard (mặc định 127.0.0.1)")
    ap.add_argument("--buffer", type=int, help="Số gói giữ trong bộ nhớ cho dashboard")
    ap.add_argument("--verbose", action="store_true", help="In chi tiết từng tầng giao thức")
    ap.add_argument("--quiet", action="store_true", help="Không in từng gói ra màn hình")
    ap.add_argument("--exit-after", type=int, default=0, help="Tự thoát sau N kết nối (dùng để kiểm thử)")
    args = ap.parse_args()
    install_sigterm_handler()

    cfg_all, cfg_path = load_config(args.config, HERE)
    cfg = cfg_all.get("server", {}) if isinstance(cfg_all, dict) else {}
    if cfg_path:
        print(f"[*] Dùng cấu hình: {cfg_path}")

    host = opt(args.host, cfg, "host", "0.0.0.0")
    port = int(opt(args.port, cfg, "port", 9999))
    token = args.token or os.environ.get("SNIFFER_TOKEN") or dig(cfg, "token", "") or ""
    log_path = opt(args.log, cfg, "log", "capture.jsonl")
    pcap_path = opt(args.pcap, cfg, "pcap", "capture.pcap")
    cert = args.tls_cert or (dig(cfg, "tls.cert") if dig(cfg, "tls.enabled", False) else None)
    key = args.tls_key or (dig(cfg, "tls.key") if dig(cfg, "tls.enabled", False) else None)
    web_port = int(opt(args.web_port, cfg, "web.port", 8080))
    web_host = opt(args.web_host, cfg, "web.host", "127.0.0.1")
    buffer_size = int(opt(args.buffer, cfg, "buffer_size", 5000))

    ssl_ctx = None
    if cert or key:
        if not (cert and key):
            sys.exit("[!] Cần cả --tls-cert và --tls-key.")
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        try:
            ssl_ctx.load_cert_chain(cert, key)
        except (OSError, ssl.SSLError) as exc:
            sys.exit(f"[!] Không nạp được chứng chỉ/khóa TLS: {exc}")

    store = Store(buffer_size)
    logfile = open(log_path, "a", encoding="utf-8") if log_path else None
    pcap = PcapWriter(pcap_path, autoflush=False) if pcap_path else None
    state = State({"token": token, "store": store, "pcap": pcap, "logfile": logfile,
                   "ssl_ctx": ssl_ctx, "verbose": args.verbose, "quiet": args.quiet})

    # Ghi file theo lô: thay vì flush sau MỖI gói (rất chậm khi hàng nghìn gói/giây),
    # một luồng nền flush log và pcap mỗi 0.2 giây.
    stop_flush = threading.Event()

    def flusher():
        while not stop_flush.wait(0.2):
            try:
                with state.log_lock:
                    if logfile:
                        logfile.flush()
                if pcap:
                    pcap.flush()
            except (ValueError, OSError):
                return

    threading.Thread(target=flusher, daemon=True).start()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind((host, port))
    except OSError as exc:
        sys.exit(f"[!] Không mở được cổng {port}: {exc}")
    srv.listen(16)
    srv.settimeout(1.0)
    print(f"[*] Server lắng nghe tại {host}:{port}{' (TLS)' if ssl_ctx else ''} (Ctrl+C để dừng)")
    if not token:
        print("[!] CẢNH BÁO: chưa đặt token, bất kỳ ai tới được cổng này đều gửi được dữ liệu. "
              "Đặt --token hoặc biến môi trường SNIFFER_TOKEN.")
    if pcap:
        print(f"[*] Xuất pcap: {pcap_path}")
    httpd = None
    if web_port:
        try:
            httpd = start_web(store, pcap, web_host, web_port)
            print(f"[*] Dashboard: http://{web_host}:{web_port}")
            if web_host not in ("127.0.0.1", "localhost", "::1"):
                print("[!] Dashboard không có mật khẩu: chỉ mở ra mạng tin cậy (ví dụ Tailscale).")
        except OSError as exc:
            print(f"[!] Không mở được dashboard ở cổng {web_port}: {exc}")

    accepted = 0
    try:
        while True:
            if args.exit_after and state.finished >= args.exit_after:
                break
            try:
                conn, addr = srv.accept()
            except socket.timeout:
                continue
            if not state.slots.acquire(blocking=False):
                conn.close()
                continue
            accepted += 1
            threading.Thread(target=handle_client, args=(conn, addr, state), daemon=True).start()
    except KeyboardInterrupt:
        pass
    finally:
        srv.close()
        stop_flush.set()
        if httpd:
            httpd.shutdown()
        if logfile:
            with state.log_lock:
                logfile.close()
        if pcap:
            pcap.close()
        print("\n===== THỐNG KÊ =====")
        print(f"{'total':>8}: {store.total}")
        for k, v in store.by_proto.most_common():
            print(f"{k:>8}: {v}")
        for k, v in store.by_app.most_common():
            print(f"{k:>8}: {v} (tầng ứng dụng)")


if __name__ == "__main__":
    main()
