"""
verify_pcap.py - Đối chiếu kết quả bóc tách header của chương trình với Wireshark (tshark)
trên CÙNG một file .pcap, từng gói một.

Các trường kiểm tra (những chỗ dễ lệch nhất khi tự bóc byte thô):
    IP Header Length (IHL x 4), TCP Header Length (Data Offset x 4), cổng, số Sequence,
    độ dài dữ liệu TCP, địa chỉ nguồn/đích.

Cách dùng:
    python verify_pcap.py capture.pcap                     # tự tìm tshark, in bảng + đối chiếu
    python verify_pcap.py capture.pcap --table             # chỉ in bảng để tự so mắt với Wireshark
    python verify_pcap.py capture.pcap --tshark "C:\\Program Files\\Wireshark\\tshark.exe"

Khi không có tshark: mở cùng file trong Wireshark và so các cột của bảng với
    Internet Protocol > Header Length   (cột IP-hdr)
    Transmission Control Protocol > Header Length   (cột TCP-hdr)
    Transmission Control Protocol > Sequence Number (raw)  (cột Seq)
Mã thoát: 0 = khớp hoàn toàn, 1 = có gói lệch, 2 = lỗi (không đọc được file, tshark lỗi).
"""
import argparse
import ipaddress
import os
import shlex
import shutil
import subprocess
import sys

from packet_parser import parse_packet
from pcap_writer import read_pcap

FIELDS = ["frame.number", "ip.src", "ipv6.src", "ip.dst", "ipv6.dst", "ip.hdr_len",
          "tcp.srcport", "tcp.dstport", "tcp.seq_raw", "tcp.hdr_len", "tcp.len",
          "udp.srcport", "udp.dstport"]

# Khóa so sánh (tên chung cho cả hai phía)
KEYS = ["src", "dst", "ip_hdr", "sport", "dport", "seq", "tcp_hdr", "payload"]


def ours(frame):
    """Giá trị do chương trình tự bóc tách (chuỗi, hoặc None nếu gói không có trường đó)."""
    p = parse_packet(frame)
    r = {k: None for k in KEYS}
    r["proto"] = p.get("proto", "?")
    ip = p.get("ip")
    if ip:
        r["src"], r["dst"] = ip["src_ip"], ip["dst_ip"]
        if ip["version"] == 4:
            r["ip_hdr"] = ip["header_len"]
    if "tcp" in p:
        t = p["tcp"]
        r.update(sport=t["src_port"], dport=t["dst_port"], seq=t["seq"],
                 tcp_hdr=t["header_len"], payload=len(p.get("_payload", b"")))
    elif "udp" in p:
        r.update(sport=p["udp"]["src_port"], dport=p["udp"]["dst_port"])
    return r


def find_tshark(explicit):
    if explicit:
        return [explicit] if os.path.isfile(explicit) else shlex.split(explicit, posix=(os.name != "nt"))
    exe = shutil.which("tshark")
    if not exe and os.name == "nt":
        for base in (os.environ.get("ProgramFiles", r"C:\Program Files"),
                     os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")):
            guess = os.path.join(base, "Wireshark", "tshark.exe")
            if os.path.isfile(guess):
                return [guess]
    return [exe] if exe else None


def run_tshark(cmd, path):
    """Chạy tshark, trả về list dict (mỗi gói một dict theo tên chung KEYS)."""
    args = cmd + ["-r", path, "-n", "-T", "fields", "-E", "separator=/t", "-E", "occurrence=f"]
    for f in FIELDS:
        args += ["-e", f]
    try:
        res = subprocess.run(args, capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"không chạy được tshark: {exc}")
    if res.returncode != 0:
        raise RuntimeError(f"tshark báo lỗi: {res.stderr.strip()[:300] or res.returncode}")
    rows = []
    for line in res.stdout.splitlines():
        cols = line.split("\t")
        cols += [""] * (len(FIELDS) - len(cols))
        d = dict(zip(FIELDS, cols))
        rows.append({
            "src": d["ip.src"] or d["ipv6.src"], "dst": d["ip.dst"] or d["ipv6.dst"],
            "ip_hdr": d["ip.hdr_len"], "sport": d["tcp.srcport"] or d["udp.srcport"],
            "dport": d["tcp.dstport"] or d["udp.dstport"], "seq": d["tcp.seq_raw"],
            "tcp_hdr": d["tcp.hdr_len"], "payload": d["tcp.len"],
        })
    return rows


def same(key, mine, theirs):
    if key in ("src", "dst"):
        try:
            return ipaddress.ip_address(mine) == ipaddress.ip_address(theirs)
        except ValueError:
            return str(mine) == str(theirs)
    try:
        return int(mine) == int(theirs)
    except ValueError:
        return str(mine) == str(theirs)


def compare(mine_rows, theirs_rows):
    """Trả về (số trường đã so, danh sách lệch). Chỉ so khi CẢ HAI phía có giá trị."""
    checked, bad = 0, []
    for i, (m, t) in enumerate(zip(mine_rows, theirs_rows), 1):
        for k in KEYS:
            if m[k] is None or t.get(k, "") == "":
                continue
            checked += 1
            if not same(k, m[k], t[k]):
                bad.append((i, k, m[k], t[k]))
    return checked, bad


def print_table(rows):
    print(f"{'#':>4} {'Proto':<5} {'IP-hdr':>6} {'TCP-hdr':>7} {'Sport':>6} {'Dport':>6} "
          f"{'Seq':>11} {'Data':>5}  Nguồn -> Đích")
    for i, r in enumerate(rows, 1):
        def v(x):
            return "-" if x is None else str(x)
        print(f"{i:>4} {r['proto']:<5} {v(r['ip_hdr']):>6} {v(r['tcp_hdr']):>7} {v(r['sport']):>6} "
              f"{v(r['dport']):>6} {v(r['seq']):>11} {v(r['payload']):>5}  {v(r['src'])} -> {v(r['dst'])}")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Đối chiếu bóc tách header với Wireshark/tshark")
    ap.add_argument("pcap")
    ap.add_argument("--tshark", help="Đường dẫn tshark (mặc định tự tìm)")
    ap.add_argument("--table", action="store_true", help="Chỉ in bảng, không chạy tshark")
    ap.add_argument("--quiet", action="store_true", help="Không in bảng, chỉ in kết luận")
    args = ap.parse_args(argv)

    try:
        frames = read_pcap(args.pcap)
    except (OSError, ValueError) as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 2
    mine = [ours(f) for _, f in frames]
    if not args.quiet:
        print_table(mine)
    print(f"\nĐã bóc tách {len(mine)} gói từ {args.pcap}")

    if args.table:
        return 0
    cmd = find_tshark(args.tshark)
    if not cmd:
        print("[*] Không tìm thấy tshark (cài kèm Wireshark). Hãy mở file này trong Wireshark và so "
              "các cột IP-hdr, TCP-hdr, Seq ở bảng trên, hoặc chạy lại với --tshark <đường dẫn>.")
        return 0
    try:
        theirs = run_tshark(cmd, args.pcap)
    except RuntimeError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 2
    if len(theirs) != len(mine):
        print(f"[!] Số gói khác nhau: chương trình {len(mine)}, Wireshark {len(theirs)}", file=sys.stderr)
        return 1
    checked, bad = compare(mine, theirs)
    if bad:
        print(f"[X] LỆCH {len(bad)}/{checked} trường so với Wireshark:")
        for i, k, a, b in bad[:30]:
            print(f"    gói #{i}: {k}: chương trình = {a}, Wireshark = {b}")
        return 1
    print(f"[OK] Khớp hoàn toàn với Wireshark: {checked} trường trên {len(mine)} gói.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
