"""
tcp_streams.py - Ghép lại (reassembly) phần đầu của luồng TCP theo số thứ tự (sequence number).

Mục đích: nhận diện HTTP/TLS khi dòng yêu cầu hoặc ClientHello bị chia thành nhiều segment,
hoặc các segment đến không đúng thứ tự. Mỗi luồng chỉ giữ tối đa `max_bytes` byte đầu tiên.
"""
import time

MASK = 0xFFFFFFFF
HALF = 0x80000000


class _Flow:
    __slots__ = ("next_seq", "buf", "pending", "done", "last")

    def __init__(self):
        self.next_seq = None
        self.buf = bytearray()
        self.pending = {}
        self.done = False
        self.last = time.time()


class TcpStreamTracker:
    def __init__(self, max_flows=2000, max_bytes=8192, max_pending=32):
        self.flows = {}
        self.max_flows = max_flows
        self.max_bytes = max_bytes
        self.max_pending = max_pending

    def _append(self, flow, data):
        room = self.max_bytes - len(flow.buf)
        flow.buf += data[:room]
        flow.next_seq = (flow.next_seq + len(data)) & MASK
        if len(flow.buf) >= self.max_bytes:
            flow.done = True

    def _gc(self):
        if len(self.flows) <= self.max_flows:
            return
        oldest = sorted(self.flows, key=lambda k: self.flows[k].last)
        for key in oldest[:len(oldest) // 4 + 1]:
            del self.flows[key]

    def feed(self, key, seq, flags, payload):
        """Nạp một segment. Trả về bytes đã ghép của luồng, hoặc None nếu luồng đã xong/không theo dõi."""
        flow = self.flows.get(key)
        if "SYN" in flags:
            flow = _Flow()
            flow.next_seq = (seq + 1) & MASK
            self.flows[key] = flow
            self._gc()
        if flow is None and payload:
            flow = _Flow()
            self.flows[key] = flow
            self._gc()
        if flow is None:
            return None
        flow.last = time.time()
        result = None
        if not flow.done and payload:
            self._add(flow, seq, payload)
            result = bytes(flow.buf) if not flow.done or flow.buf else None
        elif not flow.done:
            result = bytes(flow.buf) if flow.buf else None
        if "FIN" in flags or "RST" in flags:
            self.flows.pop(key, None)
        return result

    def _add(self, flow, seq, payload):
        if flow.next_seq is None:
            flow.next_seq = seq
        diff = (seq - flow.next_seq) & MASK
        if diff == 0:
            self._append(flow, payload)
        elif diff < HALF:                       # đến sớm hơn dự kiến: giữ lại chờ
            if diff < 262144 and len(flow.pending) < self.max_pending:
                flow.pending[seq] = payload
            return
        else:                                   # gửi lại hoặc chồng lấn
            overlap = (flow.next_seq - seq) & MASK
            if overlap >= len(payload):
                return
            self._append(flow, payload[overlap:])
        progress = True
        while progress and not flow.done:
            progress = False
            for s in list(flow.pending):
                d = (s - flow.next_seq) & MASK
                if d == 0:
                    self._append(flow, flow.pending.pop(s))
                    progress = True
                elif d >= HALF:
                    data = flow.pending.pop(s)
                    overlap = (flow.next_seq - s) & MASK
                    if overlap < len(data):
                        self._append(flow, data[overlap:])
                    progress = True

    def finish(self, key):
        """Đánh dấu luồng đã nhận diện xong, giải phóng bộ nhớ nhưng vẫn nhớ để không theo dõi lại."""
        flow = self.flows.get(key)
        if flow is None:
            flow = _Flow()
            self.flows[key] = flow
            self._gc()
        flow.done = True
        flow.buf = bytearray()
        flow.pending = {}
