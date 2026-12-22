"""
app_layer.py - Nhận diện giao thức tầng ứng dụng từ dữ liệu TCP (đã ghép lại).

Hỗ trợ: HTTP (dòng yêu cầu/phản hồi + header Host) và TLS ClientHello (lấy tên miền SNI).
"""
import struct

HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ",
                b"OPTIONS ", b"PATCH ", b"CONNECT ")


def clean(text, limit=200):
    """Thay ký tự điều khiển/không in được bằng dấu chấm (chống chèn mã escape vào terminal)."""
    out = "".join(c if 32 <= ord(c) < 127 else "." for c in str(text))
    return out[:limit]


def could_be_app(buf):
    """Còn khả năng là HTTP/TLS không? (dùng để bỏ theo dõi luồng sớm)"""
    if len(buf) < 8:
        return True
    return (buf.startswith(HTTP_METHODS) or buf.startswith(b"HTTP/1.")
            or buf[:2] == b"\x16\x03")


def parse_http(buf):
    if not (buf.startswith(HTTP_METHODS) or buf.startswith(b"HTTP/1.")):
        return None
    head, sep, _ = buf.partition(b"\r\n\r\n")
    # Chờ đủ phần header (hoặc đủ dài) để lấy được Host
    if not sep and len(buf) < 2048:
        return None
    lines = head.split(b"\r\n")
    info = clean(lines[0].decode("latin-1"))
    host = None
    header_lines = lines[1:] if sep else lines[1:-1]
    for line in header_lines:
        if line[:5].lower() == b"host:":
            host = clean(line[5:].decode("latin-1").strip(), 100)
            break
    if host:
        info += " | Host: " + host
    return {"proto": "HTTP", "info": info}


def parse_tls_client_hello(buf):
    """Trả về dict nếu buf chứa đủ một ClientHello, ngược lại None (chưa đủ/không phải)."""
    if len(buf) < 5 or buf[0] != 0x16 or buf[1] != 3:
        return None
    rec_len = struct.unpack("!H", buf[3:5])[0]
    body = buf[5:5 + rec_len]
    if len(body) < rec_len or len(body) < 4 or body[0] != 1:
        return None
    hs_len = int.from_bytes(body[1:4], "big")
    hello = body[4:4 + hs_len]
    if len(hello) < hs_len:
        return None
    sni = None
    try:
        pos = 2 + 32                      # version + random
        pos += 1 + hello[pos]             # session id
        pos += 2 + struct.unpack("!H", hello[pos:pos + 2])[0]   # cipher suites
        pos += 1 + hello[pos]             # compression methods
        ext_total = struct.unpack("!H", hello[pos:pos + 2])[0]
        pos += 2
        end = min(len(hello), pos + ext_total)
        while pos + 4 <= end:
            ext_type, ext_len = struct.unpack("!HH", hello[pos:pos + 4])
            pos += 4
            data = hello[pos:pos + ext_len]
            pos += ext_len
            if ext_type == 0 and len(data) >= 5:      # server_name
                name_len = struct.unpack("!H", data[3:5])[0]
                sni = data[5:5 + name_len].decode("ascii", "replace")
                break
    except (IndexError, struct.error):
        return None
    info = "ClientHello"
    if sni:
        info += " SNI: " + clean(sni, 100)
    return {"proto": "TLS", "info": info}


def detect(buf):
    """Nhận diện giao thức ứng dụng trong buf. Trả về {"proto","info"} hoặc None."""
    if not buf:
        return None
    return parse_tls_client_hello(buf) or parse_http(buf)
