"""
test_sniffer.py - Kiểm thử tự động (không cần quyền root, không cần mạng thật).

    python -m unittest -v test_sniffer
"""
import json
import os
import shlex
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

import demo_packets as dp
from packet_parser import parse_packet
from pcap_writer import PcapWriter, fake_ethernet
from tcp_streams import TcpStreamTracker
import app_layer

HERE = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class ParserTests(unittest.TestCase):
    def test_demo_frames(self):
        pkts = [parse_packet(f) for f in dp.build_demo()]
        self.assertTrue(all("error" not in p for p in pkts), [p["summary"] for p in pkts])
        protos = [p["proto"] for p in pkts]
        self.assertEqual(protos, ["TCP", "TCP", "TCP", "TCP", "TCP", "TCP", "UDP", "ICMP", "ARP", "TCP"])
        self.assertEqual(pkts[1]["app"]["proto"], "HTTP")
        self.assertIn("Host: example.com", pkts[1]["app"]["info"])
        self.assertEqual(pkts[6]["dns"]["queries"][0]["name"], "www.example.com")
        self.assertEqual(pkts[7]["icmp"]["type_name"], "Echo Request")
        self.assertIn("Who has 192.168.1.1", pkts[8]["summary"])
        self.assertEqual(pkts[9]["ip"]["version"], 6)
        self.assertEqual(pkts[9]["tcp"]["flags"], ["SYN"])

    def test_split_http_not_detected_in_single_segment(self):
        segs = [p for p in (parse_packet(f) for f in dp.build_demo()) if p.get("tcp", {}).get("src_port") == 51001]
        self.assertEqual(len(segs), 2)
        self.assertTrue(all("app" not in p for p in segs))

    def test_tls_sni_single_packet(self):
        info = app_layer.detect(dp.tls_client_hello("login.example.net"))
        self.assertEqual(info, {"proto": "TLS", "info": "ClientHello SNI: login.example.net"})

    def test_garbage_does_not_crash(self):
        for blob in (b"", b"\x00" * 5, os.urandom(60), b"\x45" + b"\x00" * 19):
            for eth in (True, False):
                self.assertIn("summary", parse_packet(blob, eth))

    def test_control_chars_are_cleaned(self):
        name = b"\x03a\x1b[31\x03com\x00"          # có ký tự ESC trong tên miền
        dns = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + name + struct.pack("!HH", 1, 1)
        frame = dp.eth(dp.ipv4(17, dp.udp(1000, 53, dns), "10.0.0.1", "10.0.0.2"))
        p = parse_packet(frame)
        self.assertNotIn("\x1b", p["summary"])


class StreamTests(unittest.TestCase):
    def feed_all(self, segments):
        tr = TcpStreamTracker()
        key, result = ("a", 1, "b", 2), None
        for seg in segments:
            seq, data = seg[0], seg[1]
            flags = seg[2] if len(seg) > 2 else ["ACK"]
            buf = tr.feed(key, seq, flags, data)
            if buf:
                result = app_layer.detect(buf) or result
        return result

    def test_in_order(self):
        hello = dp.tls_client_hello("a.example.org")
        res = self.feed_all([(100, hello[:30]), (130, hello[30:])])
        self.assertEqual(res["info"], "ClientHello SNI: a.example.org")

    def test_out_of_order_and_retransmit(self):
        hello = dp.tls_client_hello("b.example.org")
        # có SYN nên biết điểm bắt đầu luồng; segment sau đến trước, segment đầu bị gửi lại
        res = self.feed_all([(99, b"", ["SYN"]), (130, hello[30:]), (100, hello[:30]), (100, hello[:30])])
        self.assertEqual(res["info"], "ClientHello SNI: b.example.org")

    def test_http_split_header(self):
        req = b"GET /x HTTP/1.1\r\nHost: h.test\r\n\r\n"
        res = self.feed_all([(1, req[:10]), (11, req[10:])])
        self.assertEqual(res["info"], "GET /x HTTP/1.1 | Host: h.test")

    def test_sequence_wraparound(self):
        req = b"GET / HTTP/1.1\r\nHost: w.test\r\n\r\n"
        res = self.feed_all([(0xFFFFFFF0, req[:16]), (0, req[16:])])
        self.assertEqual(res["info"], "GET / HTTP/1.1 | Host: w.test")


class PcapTests(unittest.TestCase):
    def test_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "t.pcap")
            frame = dp.build_demo()[0]
            w = PcapWriter(path)
            w.write(1700000000.5, frame, wire_len=len(frame) + 10)
            data = w.snapshot()
            w.close()
            magic, vmaj, vmin, _, _, _, link = struct.unpack("<IHHiIII", data[:24])
            self.assertEqual((magic, vmaj, vmin, link), (0xA1B2C3D4, 2, 4, 1))
            sec, usec, cap, orig = struct.unpack("<IIII", data[24:40])
            self.assertEqual((sec, usec, cap, orig), (1700000000, 500000, len(frame), len(frame) + 10))
            self.assertEqual(data[40:], frame)

    def test_fake_ethernet(self):
        ip = dp.ipv4(6, dp.tcp(1, 2, 2), "1.1.1.1", "2.2.2.2")
        self.assertEqual(parse_packet(fake_ethernet(ip))["proto"], "TCP")


class EndToEnd(unittest.TestCase):
    def start_server(self, *extra, env=None, port=None):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.port, self.web = port or free_port(), free_port()
        cmd = [PY, os.path.join(HERE, "sniffer_server.py"),
               "--host", "127.0.0.1", "--port", str(self.port),
               "--web-port", str(self.web),
               "--log", os.path.join(self.tmp, "c.jsonl"),
               "--pcap", os.path.join(self.tmp, "c.pcap"), *extra]
        self.srv = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                    env=dict(os.environ, **(env or {})))
        self.addCleanup(self.stop_server)
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=0.5).close()
                return
            except OSError:
                time.sleep(0.2)
        self.fail("server không khởi động được")

    def stop_server(self):
        if self.srv.poll() is None:
            self.srv.terminate()
            try:
                self.srv.wait(5)
            except subprocess.TimeoutExpired:
                self.srv.kill()
        if self.srv.stdout:
            self.srv.stdout.close()

    def run_client(self, *extra, timeout=40):
        return subprocess.run([PY, os.path.join(HERE, "sniffer_client.py"), "--server", "127.0.0.1",
                               "--port", str(self.port), "--demo", "--quiet", *extra],
                              capture_output=True, text=True, timeout=timeout)

    def api(self, path):
        with urllib.request.urlopen(f"http://127.0.0.1:{self.web}{path}", timeout=5) as r:
            return json.loads(r.read())

    def wait_total(self, n):
        deadline = time.time() + 10
        while time.time() < deadline:
            if self.api("/api/stats")["total"] >= n:
                return
            time.sleep(0.2)
        self.fail(f"server chưa nhận đủ {n} gói")

    def test_full_pipeline_with_token(self):
        self.start_server("--token", "bi-mat")
        res = self.run_client("--token", "bi-mat")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.wait_total(10)
        stats = self.api("/api/stats")
        self.assertEqual(stats["by_proto"]["TCP"], 7)
        self.assertEqual(stats["by_app"]["TLS"], 1)
        self.assertEqual(stats["by_app"]["HTTP"], 2)
        pk = self.api("/api/packets?after=0&q=tls")["packets"]
        self.assertEqual(len(pk), 1)
        self.assertIn("SNI: www.example.com", pk[0]["summary"])
        self.assertIn("ghép luồng", pk[0]["summary"])
        self.assertEqual(len(self.api("/api/packets?after=0&proto=arp")["packets"]), 1)
        with urllib.request.urlopen(f"http://127.0.0.1:{self.web}/capture.pcap", timeout=5) as r:
            pcap = r.read()
        self.assertEqual(struct.unpack("<I", pcap[:4])[0], 0xA1B2C3D4)
        self.assertGreater(len(pcap), 24 + 10 * 40)
        # file pcap server xuất ra đọc lại được và đúng thứ tự giao thức
        out = os.path.join(self.tmp, "downloaded.pcap")
        with open(out, "wb") as f:
            f.write(pcap)
        from pcap_writer import read_pcap
        frames = read_pcap(out)
        self.assertEqual([parse_packet(fr)["proto"] for _, fr in frames],
                         ["TCP", "TCP", "TCP", "TCP", "TCP", "TCP", "UDP", "ICMP", "ARP", "TCP"])
        # ghi theo lô: luồng nền phải flush log ra đĩa trong ~0.2 giây dù server vẫn đang chạy
        time.sleep(0.8)
        with open(os.path.join(self.tmp, "c.jsonl"), encoding="utf-8") as f:
            self.assertEqual(len(f.readlines()), 10)
        with urllib.request.urlopen(f"http://127.0.0.1:{self.web}/", timeout=5) as r:
            self.assertIn("Network Sniffer", r.read().decode())

    @unittest.skipIf(os.name == "nt", "SIGTERM chỉ có ý nghĩa trên Linux/macOS (docker stop)")
    def test_sigterm_shuts_down_cleanly(self):
        """docker stop gửi SIGTERM: server phải đóng file, in thống kê và thoát mã 0."""
        self.start_server()
        res = self.run_client()
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.wait_total(10)
        self.srv.terminate()                                  # SIGTERM
        out = self.srv.communicate(timeout=10)[0]
        self.assertEqual(self.srv.returncode, 0, out)
        self.assertIn("THỐNG KÊ", out)
        pcap = os.path.join(self.tmp, "c.pcap")
        from pcap_writer import read_pcap
        self.assertEqual(len(read_pcap(pcap)), 10)            # pcap đã được ghi xuống đĩa đủ
        with open(os.path.join(self.tmp, "c.jsonl"), encoding="utf-8") as f:
            self.assertEqual(len(f.readlines()), 10)

    def test_wrong_token_rejected(self):
        self.start_server("--token", "dung")
        res = self.run_client("--token", "sai")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("Xác thực thất bại", res.stdout + res.stderr)
        self.assertEqual(self.api("/api/stats")["total"], 0)

    def test_web_rejects_foreign_host_header(self):
        self.start_server()
        req = urllib.request.Request(f"http://127.0.0.1:{self.web}/api/stats", headers={"Host": "evil.example"})
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(req, timeout=5)
        self.assertEqual(cm.exception.code, 403)

    def test_client_queues_until_server_appears(self):
        """Client chạy trước, server mở sau vài giây: gói tin trong hàng đợi vẫn tới đủ."""
        port = free_port()
        client = subprocess.Popen([PY, os.path.join(HERE, "sniffer_client.py"), "--server", "127.0.0.1",
                                   "--port", str(port), "--quiet", "--demo"],
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.addCleanup(lambda: client.poll() is None and client.kill())
        time.sleep(1.5)
        self.start_server(port=port)
        out, _ = client.communicate(timeout=40)
        self.assertEqual(client.returncode, 0, out)
        self.assertIn("Chưa kết nối được", out)
        self.assertIn("Đã gửi 10/10", out)
        self.wait_total(10)

    @unittest.skipUnless(shutil.which("openssl") or __import__("importlib").util.find_spec("cryptography"),
                         "không có openssl/cryptography để tạo chứng chỉ")
    def test_tls(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        subprocess.run([PY, os.path.join(HERE, "make_cert.py"), "--ip", "127.0.0.1", "--out-dir", tmp],
                       check=True, capture_output=True)
        crt, key = os.path.join(tmp, "server.crt"), os.path.join(tmp, "server.key")
        self.start_server("--token", "t", "--tls-cert", crt, "--tls-key", key)
        res = self.run_client("--token", "t", "--tls", "--ca", crt)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("(TLS)", res.stdout)
        self.wait_total(10)
        # chứng chỉ lạ phải bị từ chối
        other = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, other, True)
        subprocess.run([PY, os.path.join(HERE, "make_cert.py"), "--ip", "127.0.0.1", "--out-dir", other],
                       check=True, capture_output=True)
        bad = self.run_client("--token", "t", "--tls", "--ca", os.path.join(other, "server.crt"))
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("Chứng chỉ server không khớp", bad.stdout + bad.stderr)

    def test_web_proxy(self):
        from sniffer_client import start_dashboard_proxy
        self.start_server("--token", "t")
        res = self.run_client("--token", "t")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.wait_total(10)
        proxy_port = free_port()
        proxy = start_dashboard_proxy("127.0.0.1", self.web, proxy_port)
        self.addCleanup(proxy.server_close)
        self.addCleanup(proxy.shutdown)
        with urllib.request.urlopen(f"http://127.0.0.1:{proxy_port}/", timeout=5) as r:
            self.assertIn("Network Sniffer", r.read().decode())
        with urllib.request.urlopen(f"http://127.0.0.1:{proxy_port}/api/stats", timeout=5) as r:
            self.assertEqual(json.loads(r.read())["total"], 10)
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(f"http://127.0.0.1:{proxy_port}/api/packet?id=999", timeout=5)
        self.assertEqual(cm.exception.code, 404)
        req = urllib.request.Request(f"http://127.0.0.1:{proxy_port}/api/stats", headers={"Host": "evil.example"})
        with self.assertRaises(urllib.error.HTTPError) as cm2:
            urllib.request.urlopen(req, timeout=5)
        self.assertEqual(cm2.exception.code, 403)


class HeaderOptionTests(unittest.TestCase):
    """Bẫy kinh điển: IHL và TCP Data Offset tính theo từ 32 bit (phải nhân 4) và đổi khi có Options."""

    def test_headers_with_options(self):
        for frame, exp in dp.build_option_frames():
            p = parse_packet(frame)
            self.assertNotIn("error", p, p["summary"])
            self.assertEqual(p["proto"], exp["proto"])
            self.assertEqual(p["ip"]["header_len"], exp["ip_hdr"])
            l4 = p.get("tcp") or p["udp"]
            self.assertEqual((l4["src_port"], l4["dst_port"]), (exp["sport"], exp["dport"]))
            self.assertEqual(len(p["_payload"]), exp["payload"])
            if "tcp" in p:
                self.assertEqual(p["tcp"]["header_len"], exp["tcp_hdr"])
                self.assertEqual(p["tcp"]["seq"], exp["seq"])
                self.assertEqual(p["tcp"]["ack"], exp["ack"])
            if "http_host" in exp:      # nếu lệch 1 byte ở header thì HTTP phía sau bị đọc sai
                self.assertIn("Host: " + exp["http_host"], p["summary"])
            if exp["proto"] == "UDP":
                self.assertIn("opt.example.com", p["summary"])

    def test_invalid_header_lengths_are_rejected(self):
        bad_ihl = bytearray(dp.ipv4(6, dp.tcp(1, 2, 2), "1.1.1.1", "2.2.2.2"))
        bad_ihl[0] = 0x44                                    # IHL = 4 (16 byte) là không hợp lệ
        self.assertIn("error", parse_packet(bytes(bad_ihl), has_ethernet=False))
        seg = bytearray(dp.tcp(1, 2, 2))
        seg[12] = 0x30                                       # Data Offset = 3 (12 byte) là không hợp lệ
        pkt = parse_packet(dp.ipv4(6, bytes(seg), "1.1.1.1", "2.2.2.2"), has_ethernet=False)
        self.assertIn("error", pkt)

    def test_against_scapy(self):
        """Đối chiếu với thư viện Scapy (bên thứ ba, độc lập) trên cùng từng gói."""
        try:
            from scapy.layers.l2 import Ether
            from scapy.layers.inet import IP, TCP, UDP
        except ImportError:
            self.skipTest("chưa cài scapy (pip install scapy)")
        frames = [f for f, _ in dp.build_option_frames()] + dp.build_demo()
        compared = 0
        for frame in frames:
            p = parse_packet(frame)
            if "ip" not in p or p["ip"]["version"] != 4:
                continue
            sc = Ether(frame)
            self.assertEqual(p["ip"]["header_len"], sc[IP].ihl * 4)
            if "tcp" in p:
                t = sc[TCP]
                self.assertEqual((p["tcp"]["src_port"], p["tcp"]["dst_port"]), (t.sport, t.dport))
                self.assertEqual((p["tcp"]["seq"], p["tcp"]["ack"]), (t.seq, t.ack))
                self.assertEqual(p["tcp"]["header_len"], t.dataofs * 4)
                self.assertEqual(len(p["_payload"]), len(bytes(t.payload)))
            elif "udp" in p:
                u = sc[UDP]
                self.assertEqual((p["udp"]["src_port"], p["udp"]["dst_port"]), (u.sport, u.dport))
            compared += 1
        self.assertGreaterEqual(compared, 8)


@unittest.skipIf(os.name == "nt", "dùng tshark giả dạng script, chỉ chạy trên Linux/macOS")
class VerifyPcapTests(unittest.TestCase):
    """Kiểm tra công cụ verify_pcap.py: đọc pcap, so với tshark (ở đây là tshark giả có giá trị tính tay)."""

    def setUp(self):
        import verify_pcap
        self.vp = verify_pcap
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.pcap = os.path.join(self.tmp, "o.pcap")
        w = PcapWriter(self.pcap)
        for i, (frame, _) in enumerate(dp.build_option_frames()):
            w.write(1700000000 + i, frame)
        w.close()
        self.fake = os.path.join(self.tmp, "fake_tshark.py")
        with open(self.fake, "w") as f:
            f.write("import os, sys\nsys.stdout.write(open(os.environ['FAKE_OUT']).read())\n")
        self.cmd = f"{shlex.quote(sys.executable)} {shlex.quote(self.fake)}"

    def rows(self, tcp_hdr_first="32"):
        # thứ tự cột = verify_pcap.FIELDS; giá trị đúng như Wireshark sẽ hiển thị (tính tay)
        return [
            ["1", "10.0.0.5", "", "10.0.0.9", "", "24", "40000", "80", "4294967000", tcp_hdr_first, "37", "", ""],
            ["2", "10.0.0.5", "", "10.0.0.9", "", "20", "40001", "443", "123456", "32", "0", "", ""],
            ["3", "10.0.0.5", "", "10.0.0.53", "", "28", "", "", "", "", "", "53001", "53"],
        ]

    def run_verify(self, rows, *extra):
        import contextlib
        import io
        out = os.path.join(self.tmp, "fake_out.txt")
        with open(out, "w") as f:
            f.write("\n".join("\t".join(r) for r in rows) + "\n")
        buf = io.StringIO()
        with mock.patch.dict(os.environ, {"FAKE_OUT": out}), contextlib.redirect_stdout(buf), \
                contextlib.redirect_stderr(io.StringIO()):
            code = self.vp.main([self.pcap, "--tshark", self.cmd, "--quiet", *extra])
        return code, buf.getvalue()

    def test_field_count_matches(self):
        self.assertEqual(len(self.vp.FIELDS), 13)
        self.assertTrue(all(len(r) == len(self.vp.FIELDS) for r in self.rows()))

    def test_match(self):
        code, out = self.run_verify(self.rows())
        self.assertEqual(code, 0, out)
        self.assertIn("Khớp hoàn toàn", out)

    def test_detects_missing_tcp_options_bug(self):
        """Lỗi kinh điển: quên Options nên coi TCP header là 20 byte thay vì 32."""
        code, out = self.run_verify(self.rows(tcp_hdr_first="20"))
        self.assertEqual(code, 1)
        self.assertIn("tcp_hdr", out)

    def test_table_mode_and_pcapng_rejected(self):
        self.assertEqual(self.vp.main([self.pcap, "--table", "--quiet"]), 0)
        ng = os.path.join(self.tmp, "x.pcapng")
        with open(ng, "wb") as f:
            f.write(b"\x0a\x0d\x0d\x0a" + b"\x00" * 40)
        import contextlib
        import io
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(self.vp.main([ng, "--table", "--quiet"]), 2)


class ClientArgsTests(unittest.TestCase):
    def test_empty_server_gives_clear_error(self):
        res = subprocess.run([PY, os.path.join(HERE, "sniffer_client.py"), "--server", "", "--demo"],
                             capture_output=True, text=True, timeout=20)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("Chưa có địa chỉ server", res.stdout + res.stderr)


class TunnelFilterTests(unittest.TestCase):
    def test_wireguard_patterns(self):
        from sniffer_client import looks_like_tunnel
        self.assertTrue(looks_like_tunnel(b"\x04\x00\x00\x00" + b"x" * 60))
        self.assertTrue(looks_like_tunnel(b"\x01\x00\x00\x00" + b"x" * 144))
        self.assertTrue(looks_like_tunnel(b"TS\xf0\x9f\x92\xac" + b"x" * 40))
        self.assertFalse(looks_like_tunnel(b"\x04\x00\x00\x00"))
        self.assertFalse(looks_like_tunnel(dp.dns_query("a.com")))


if __name__ == "__main__":
    unittest.main()
