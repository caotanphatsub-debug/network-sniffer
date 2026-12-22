"""pcap_writer.py - Ghi file .pcap (mở được bằng Wireshark). Link-type: Ethernet."""
import struct
import threading


class PcapWriter:
    def __init__(self, path, snaplen=65535, autoflush=True):
        """autoflush=False: ghi theo lô, người dùng gọi flush() định kỳ (nhanh hơn nhiều khi tải cao)."""
        self.path = path
        self.autoflush = autoflush
        self._lock = threading.Lock()
        self._f = open(path, "wb")
        self._f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, snaplen, 1))
        self._f.flush()

    def write(self, ts, frame, wire_len=None):
        sec = int(ts)
        usec = int((ts - sec) * 1_000_000)
        orig = max(wire_len or 0, len(frame))
        with self._lock:
            self._f.write(struct.pack("<IIII", sec, usec, len(frame), orig))
            self._f.write(frame)
            if self.autoflush:
                self._f.flush()

    def flush(self):
        with self._lock:
            if not self._f.closed:
                self._f.flush()

    def snapshot(self):
        """Nội dung hiện tại của file (để tải về qua web)."""
        with self._lock:
            self._f.flush()
            with open(self.path, "rb") as r:
                return r.read()

    def close(self):
        with self._lock:
            self._f.close()


def read_pcap(path):
    """Đọc file .pcap (Ethernet). Trả về danh sách (thời_gian, frame). pcapng chưa hỗ trợ."""
    kinds = {b"\xd4\xc3\xb2\xa1": ("<", 1e-6), b"\xa1\xb2\xc3\xd4": (">", 1e-6),
             b"\x4d\x3c\xb2\xa1": ("<", 1e-9), b"\xa1\xb2\x3c\x4d": (">", 1e-9)}
    with open(path, "rb") as f:
        head = f.read(24)
        if head[:4] == b"\x0a\x0d\x0d\x0a":
            raise ValueError("File này là pcapng. Hãy dùng định dạng pcap "
                             "(Wireshark: File > Save As > Wireshark/tcpdump - pcap).")
        if len(head) < 24 or head[:4] not in kinds:
            raise ValueError("Không phải file pcap hợp lệ")
        end, res = kinds[head[:4]]
        link = struct.unpack(end + "I", head[20:24])[0]
        if link != 1:
            raise ValueError(f"Chỉ hỗ trợ link-type Ethernet (1), file này là {link}")
        packets = []
        while True:
            rec = f.read(16)
            if len(rec) < 16:
                break
            sec, frac, incl, _orig = struct.unpack(end + "IIII", rec)
            data = f.read(incl)
            if len(data) < incl:
                break
            packets.append((sec + frac * res, data))
    return packets


def fake_ethernet(packet):
    """Thêm header Ethernet giả (MAC toàn 0) vào gói IP thô để ghi được vào pcap Ethernet."""
    ethertype = 0x86DD if packet and packet[0] >> 4 == 6 else 0x0800
    return b"\x00" * 12 + struct.pack("!H", ethertype) + packet
