"""demo_packets.py - Tạo gói tin giả lập (dùng cho --demo và kiểm thử, không cần quyền root)."""
import socket
import struct


def eth(payload, ethertype=0x0800, src="112233445566", dst="aabbccddeeff"):
    return bytes.fromhex(dst) + bytes.fromhex(src) + struct.pack("!H", ethertype) + payload


def ipv4(proto, payload, src, dst, ident=1, options=b""):
    """Có thể kèm IP Options: IHL (đơn vị từ 32 bit) = 5 + len(options)/4."""
    options += b"\x00" * (-len(options) % 4)
    ihl = 5 + len(options) // 4
    header = struct.pack("!BBHHHBBH4s4s", (4 << 4) | ihl, 0, 4 * ihl + len(payload), ident, 0x4000, 64,
                         proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return header + options + payload


def ipv6(next_header, payload, src, dst):
    header = struct.pack("!IHBB16s16s", 6 << 28, len(payload), next_header, 64,
                         socket.inet_pton(socket.AF_INET6, src),
                         socket.inet_pton(socket.AF_INET6, dst))
    return header + payload


def tcp(sport, dport, flags, data=b"", seq=1000, ack=0, options=b""):
    """Có thể kèm TCP Options: Data Offset (đơn vị từ 32 bit) = 5 + len(options)/4."""
    options += b"\x00" * (-len(options) % 4)
    offset = 5 + len(options) // 4
    return struct.pack("!HHLLHHHH", sport, dport, seq, ack, (offset << 12) | flags,
                       8192, 0, 0) + options + data


def udp(sport, dport, data):
    return struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data


def dns_query(name, qtype=1):
    qname = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    return struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", qtype, 1)


def tls_client_hello(sni):
    name = sni.encode()
    sn_ext = struct.pack("!HBH", len(name) + 3, 0, len(name)) + name
    ext = struct.pack("!HH", 0, len(sn_ext)) + sn_ext
    body = (b"\x03\x03" + b"\x00" * 32 + b"\x00" + struct.pack("!H", 2) + b"\x13\x01"
            + b"\x01\x00" + struct.pack("!H", len(ext)) + ext)
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def arp_request(sender_ip, target_ip, sender_mac="112233445566"):
    return struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, bytes.fromhex(sender_mac),
                       socket.inet_aton(sender_ip), b"\x00" * 6, socket.inet_aton(target_ip))


def build_option_frames():
    """Gói có IP Options (IHL > 5) và TCP Options (Data Offset > 5): bẫy kinh điển khi tự bóc header.

    Trả về danh sách (frame, kỳ vọng); kỳ vọng được tính tay từ cách dựng gói, độc lập với parser.
    """
    body = b"GET /opt HTTP/1.1\r\nHost: opt.test\r\n\r\n"
    tcp_opts = bytes([2, 4, 0x05, 0xB4,      # MSS = 1460
                      4, 2,                  # SACK permitted
                      1, 1,                  # NOP, NOP
                      3, 3, 7,               # Window scale = 7
                      1])                    # NOP  -> tổng 12 byte => Data Offset = 8 (32 byte)
    out = []

    seg = tcp(40000, 80, 0x18, body, seq=4294967000, ack=77, options=tcp_opts)
    out.append((eth(ipv4(6, seg, "10.0.0.5", "10.0.0.9", options=b"\x01\x01\x01\x01")),
                {"proto": "TCP", "ip_hdr": 24, "tcp_hdr": 32, "sport": 40000, "dport": 80,
                 "seq": 4294967000, "ack": 77, "payload": len(body), "http_host": "opt.test"}))

    syn = tcp(40001, 443, 0x02, b"", seq=123456, options=tcp_opts)
    out.append((eth(ipv4(6, syn, "10.0.0.5", "10.0.0.9")),
                {"proto": "TCP", "ip_hdr": 20, "tcp_hdr": 32, "sport": 40001, "dport": 443,
                 "seq": 123456, "ack": 0, "payload": 0}))

    q = dns_query("opt.example.com")
    out.append((eth(ipv4(17, udp(53001, 53, q), "10.0.0.5", "10.0.0.53", options=b"\x01" * 8)),
                {"proto": "UDP", "ip_hdr": 28, "sport": 53001, "dport": 53, "payload": len(q)}))
    return out


def build_demo():
    """Danh sách frame Ethernet minh họa nhiều giao thức, gồm cả yêu cầu bị chia thành 2 segment."""
    c, s = "192.168.1.20", "93.184.216.34"
    frames = []

    def add_tcp(sport, dport, flags, data=b"", seq=1000, src=c, dst=s):
        seg = tcp(sport, dport, flags, data, seq)
        frames.append(eth(ipv4(6, seg, src, dst)))

    add_tcp(51000, 80, 0x02)                                              # SYN
    http = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"
    add_tcp(51000, 80, 0x18, http, seq=1001)                              # HTTP trong 1 segment
    part1, part2 = b"GET /split HTTP/1.1\r\nHo", b"st: example.org\r\n\r\n"
    add_tcp(51001, 80, 0x18, part1, seq=5000)                             # HTTP bị chia đôi
    add_tcp(51001, 80, 0x18, part2, seq=5000 + len(part1))
    hello = tls_client_hello("www.example.com")
    add_tcp(51002, 443, 0x18, hello[:40], seq=9000)                       # TLS bị chia đôi, đến sai thứ tự
    add_tcp(51002, 443, 0x18, hello[40:], seq=9000 + 40)
    frames.append(eth(ipv4(17, udp(53000, 53, dns_query("www.example.com")), c, "8.8.8.8")))
    icmp = struct.pack("!BBHHH", 8, 0, 0, 1, 1) + b"ping"
    frames.append(eth(ipv4(1, icmp, c, "8.8.4.4")))
    frames.append(eth(arp_request(c, "192.168.1.1"), ethertype=0x0806))
    v6 = ipv6(6, tcp(52000, 443, 0x02), "fe80::1", "2001:4860:4860::8888")
    frames.append(eth(v6, ethertype=0x86DD))
    return frames
