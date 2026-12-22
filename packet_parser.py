"""
packet_parser.py - Phân tích gói tin theo mô hình TCP/IP (không phụ thuộc thư viện ngoài).

Các tầng được hỗ trợ:
  - Liên kết dữ liệu : Ethernet II (kèm VLAN 802.1Q), ARP
  - Internet         : IPv4, IPv6 (có header mở rộng), ICMP, ICMPv6
  - Giao vận         : TCP, UDP
  - Ứng dụng         : DNS (truy vấn), HTTP, TLS ClientHello (SNI)

Kết quả là dict có thể chuyển thành JSON. Khóa bắt đầu bằng "_" (ví dụ "_payload")
chỉ dùng nội bộ, client sẽ bỏ trước khi gửi.
"""
import socket
import struct

import app_layer
from app_layer import clean

PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}
TCP_FLAGS = [(0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"),
             (0x08, "PSH"), (0x10, "ACK"), (0x20, "URG")]
ETHER_TYPES = {0x0800: "IPv4", 0x0806: "ARP", 0x86DD: "IPv6", 0x8100: "VLAN"}
ICMP_TYPES = {0: "Echo Reply", 3: "Destination Unreachable",
              8: "Echo Request", 11: "Time Exceeded"}
ICMPV6_TYPES = {1: "Destination Unreachable", 3: "Time Exceeded",
                128: "Echo Request", 129: "Echo Reply",
                133: "Router Solicitation", 134: "Router Advertisement",
                135: "Neighbor Solicitation", 136: "Neighbor Advertisement"}
DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 15: "MX", 16: "TXT", 28: "AAAA"}
IPV6_SKIPPABLE = (0, 43, 60)   # hop-by-hop, routing, destination options


def _mac(raw):
    return ":".join(f"{b:02x}" for b in raw)


def _endpoint(ip, port):
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def parse_ethernet(data):
    if len(data) < 14:
        raise ValueError("Frame Ethernet quá ngắn")
    dst, src, etype = struct.unpack("!6s6sH", data[:14])
    return {"dst_mac": _mac(dst), "src_mac": _mac(src),
            "ether_type": ETHER_TYPES.get(etype, hex(etype)),
            "_raw_type": etype}, data[14:]


def parse_arp(data):
    if len(data) < 28:
        raise ValueError("Gói ARP quá ngắn")
    _ht, _pt, _hl, _pl, op, sha, spa, tha, tpa = struct.unpack("!HHBBH6s4s6s4s", data[:28])
    return {"operation": {1: "Request", 2: "Reply"}.get(op, str(op)),
            "sender_mac": _mac(sha), "sender_ip": socket.inet_ntoa(spa),
            "target_mac": _mac(tha), "target_ip": socket.inet_ntoa(tpa)}


def parse_ipv4(data):
    if len(data) < 20:
        raise ValueError("Gói IPv4 quá ngắn")
    (ver_ihl, tos, total_len, ident, flags_frag, ttl,
     proto, checksum, src, dst) = struct.unpack("!BBHHHBBH4s4s", data[:20])
    version = ver_ihl >> 4
    ihl = (ver_ihl & 0x0F) * 4
    if version != 4 or ihl < 20:
        raise ValueError("Không phải IPv4 hợp lệ")
    # total_len = 0 xảy ra khi card mạng bật TSO/offload: lấy hết phần còn lại
    payload = data[ihl:total_len] if total_len >= ihl else data[ihl:]
    return {
        "version": 4,
        "header_len": ihl,
        "tos": tos,
        "total_len": total_len,
        "id": ident,
        "flags": {"DF": bool(flags_frag & 0x4000), "MF": bool(flags_frag & 0x2000)},
        "frag_offset": (flags_frag & 0x1FFF) * 8,
        "ttl": ttl,
        "protocol": PROTOCOLS.get(proto, str(proto)),
        "_proto_num": proto,
        "checksum": hex(checksum),
        "src_ip": socket.inet_ntoa(src),
        "dst_ip": socket.inet_ntoa(dst),
    }, payload


def parse_ipv6(data):
    if len(data) < 40:
        raise ValueError("Gói IPv6 quá ngắn")
    vtf, plen, nh, hop, src, dst = struct.unpack("!IHBB16s16s", data[:40])
    if vtf >> 28 != 6:
        raise ValueError("Không phải IPv6 hợp lệ")
    payload = data[40:40 + plen] if plen else data[40:]
    frag_off = 0
    for _ in range(8):                      # tối đa 8 header mở rộng
        if nh == 44:                        # fragment header
            if len(payload) < 8:
                raise ValueError("Header phân mảnh IPv6 bị cắt")
            nh = payload[0]
            frag_off = (struct.unpack("!H", payload[2:4])[0] >> 3) * 8
            payload = payload[8:]
        elif nh in IPV6_SKIPPABLE:
            if len(payload) < 8:
                raise ValueError("Header mở rộng IPv6 bị cắt")
            hlen = (payload[1] + 1) * 8
            if len(payload) < hlen:
                raise ValueError("Header mở rộng IPv6 bị cắt")
            nh = payload[0]
            payload = payload[hlen:]
        else:
            break
    return {
        "version": 6,
        "traffic_class": (vtf >> 20) & 0xFF,
        "flow_label": vtf & 0xFFFFF,
        "payload_len": plen,
        "ttl": hop,
        "protocol": PROTOCOLS.get(nh, str(nh)),
        "_proto_num": nh,
        "frag_offset": frag_off,
        "src_ip": socket.inet_ntop(socket.AF_INET6, src),
        "dst_ip": socket.inet_ntop(socket.AF_INET6, dst),
    }, payload


def parse_tcp(data):
    if len(data) < 20:
        raise ValueError("Segment TCP quá ngắn")
    (sport, dport, seq, ack, off_flags, window,
     checksum, _urg) = struct.unpack("!HHLLHHHH", data[:20])
    offset = (off_flags >> 12) * 4
    if offset < 20:
        raise ValueError("Header TCP không hợp lệ")
    flags = [name for bit, name in TCP_FLAGS if off_flags & bit]
    return {"src_port": sport, "dst_port": dport, "seq": seq, "ack": ack,
            "header_len": offset, "flags": flags, "window": window,
            "checksum": hex(checksum)}, data[offset:]


def parse_udp(data):
    if len(data) < 8:
        raise ValueError("Datagram UDP quá ngắn")
    sport, dport, length, checksum = struct.unpack("!HHHH", data[:8])
    return {"src_port": sport, "dst_port": dport, "length": length,
            "checksum": hex(checksum)}, data[8:]


def parse_icmp(data, v6=False):
    if len(data) < 4:
        raise ValueError("Gói ICMP quá ngắn")
    t, code, checksum = struct.unpack("!BBH", data[:4])
    names = ICMPV6_TYPES if v6 else ICMP_TYPES
    return {"type": t, "type_name": names.get(t, "Other"),
            "code": code, "checksum": hex(checksum)}, data[4:]


def _dns_name(data, pos):
    """Đọc tên miền DNS (có hỗ trợ nén con trỏ)."""
    labels, jumped, end, hops = [], False, pos, 0
    while hops < 20:
        if pos >= len(data):
            break
        length = data[pos]
        if length == 0:
            pos += 1
            break
        if length & 0xC0 == 0xC0:
            if pos + 1 >= len(data):
                break
            ptr = ((length & 0x3F) << 8) | data[pos + 1]
            if not jumped:
                end = pos + 2
            pos, jumped = ptr, True
            hops += 1
            continue
        labels.append(data[pos + 1:pos + 1 + length].decode("ascii", "replace"))
        pos += 1 + length
    if not jumped:
        end = pos
    return clean(".".join(labels), 253), end


def parse_dns(data):
    if len(data) < 12:
        raise ValueError("Gói DNS quá ngắn")
    tid, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", data[:12])
    info = {"id": tid, "is_response": bool(flags & 0x8000),
            "questions": qd, "answers": an, "queries": []}
    pos = 12
    for _ in range(min(qd, 5)):
        name, pos = _dns_name(data, pos)
        if pos + 4 > len(data):
            break
        qtype, _qclass = struct.unpack("!HH", data[pos:pos + 4])
        pos += 4
        info["queries"].append({"name": name, "type": DNS_TYPES.get(qtype, str(qtype))})
    return info


def _parse_l4(pkt, proto_num, payload, src, dst):
    """Phân tích tầng giao vận; cập nhật pkt (proto, src, dst, summary...)."""
    proto = PROTOCOLS.get(proto_num, str(proto_num))
    pkt["proto"] = proto
    pkt["src"], pkt["dst"] = src, dst
    pkt["summary"] = f"{proto} {src} -> {dst}"

    if proto_num == 6:
        tcp, app = parse_tcp(payload)
        pkt["tcp"] = tcp
        pkt["_payload"] = app
        s, d = _endpoint(src, tcp["src_port"]), _endpoint(dst, tcp["dst_port"])
        pkt["src"], pkt["dst"] = s, d
        pkt["summary"] = f"TCP {s} -> {d} [{','.join(tcp['flags'])}] len={len(app)}"
        res = app_layer.detect(app)
        if res:
            pkt["app"] = res
            pkt["summary"] += f" | {res['proto']}: {res['info']}"
    elif proto_num == 17:
        udp, app = parse_udp(payload)
        pkt["udp"] = udp
        pkt["_payload"] = app
        s, d = _endpoint(src, udp["src_port"]), _endpoint(dst, udp["dst_port"])
        pkt["src"], pkt["dst"] = s, d
        pkt["summary"] = f"UDP {s} -> {d} len={udp['length']}"
        if 53 in (udp["src_port"], udp["dst_port"]):
            try:
                dns = parse_dns(app)
            except ValueError:
                dns = None
            if dns:
                pkt["dns"] = dns
                q = ", ".join(f"{x['name']} ({x['type']})" for x in dns["queries"])
                kind = "Response" if dns["is_response"] else "Query"
                pkt["app"] = {"proto": "DNS", "info": f"{kind}: {q}"}
                pkt["summary"] += f" | DNS {kind}: {q}"
    elif proto_num in (1, 58):
        icmp, _ = parse_icmp(payload, v6=(proto_num == 58))
        pkt["icmp"] = icmp
        pkt["summary"] = f"{proto} {src} -> {dst} {icmp['type_name']}"


def parse_packet(data, has_ethernet=True):
    """Phân tích một gói tin thô. Không bao giờ ném lỗi: gói hỏng trả về pkt có khóa 'error'."""
    pkt = {"size": len(data), "proto": "Other"}
    try:
        if has_ethernet:
            eth, data = parse_ethernet(data)
            ethertype = eth.pop("_raw_type")
            pkt["ethernet"] = eth
            if ethertype == 0x8100:
                if len(data) < 4:
                    raise ValueError("Frame VLAN quá ngắn")
                eth["vlan"] = struct.unpack("!H", data[:2])[0] & 0x0FFF
                ethertype = struct.unpack("!H", data[2:4])[0]
                eth["ether_type"] = ETHER_TYPES.get(ethertype, hex(ethertype))
                data = data[4:]
        else:
            if not data:
                raise ValueError("Gói rỗng")
            ethertype = 0x86DD if data[0] >> 4 == 6 else 0x0800

        if ethertype == 0x0806:
            arp = parse_arp(data)
            pkt["arp"] = arp
            pkt["proto"] = "ARP"
            pkt["src"], pkt["dst"] = arp["sender_ip"], arp["target_ip"]
            if arp["operation"] == "Request":
                pkt["summary"] = f"ARP Who has {arp['target_ip']}? Tell {arp['sender_ip']}"
            else:
                pkt["summary"] = f"ARP {arp['sender_ip']} is at {arp['sender_mac']}"
        elif ethertype in (0x0800, 0x86DD):
            if ethertype == 0x0800:
                ip, payload = parse_ipv4(data)
            else:
                ip, payload = parse_ipv6(data)
            pkt["ip"] = {k: v for k, v in ip.items() if not k.startswith("_")}
            src, dst = ip["src_ip"], ip["dst_ip"]
            if ip["frag_offset"]:
                pkt["proto"] = ip["protocol"]
                pkt["src"], pkt["dst"] = src, dst
                pkt["summary"] = (f"{ip['protocol']} fragment {src} -> {dst} "
                                  f"offset={ip['frag_offset']}")
            else:
                _parse_l4(pkt, ip["_proto_num"], payload, src, dst)
        else:
            name = ETHER_TYPES.get(ethertype, hex(ethertype))
            pkt["proto"] = name
            if "ethernet" in pkt:
                e = pkt["ethernet"]
                pkt["src"], pkt["dst"] = e["src_mac"], e["dst_mac"]
            pkt["summary"] = f"{name} {pkt.get('src', '')} -> {pkt.get('dst', '')}"
    except (ValueError, struct.error) as exc:
        pkt["error"] = str(exc)
        pkt["summary"] = f"(gói tin không phân tích được: {exc})"
    return pkt
