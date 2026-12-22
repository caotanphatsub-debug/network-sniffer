# Network Sniffer - một image dùng cho cả server và client (chọn bằng lệnh chạy).
# Chỉ dùng thư viện chuẩn của Python nên không cần cài thêm gói nào.
FROM python:3.12-slim

# PYTHONUNBUFFERED: log hiện ngay trong `docker logs`, không bị giữ trong bộ đệm.
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# Chạy bằng người dùng thường; thư mục /data là nơi duy nhất server được ghi (log, pcap).
RUN useradd --system --create-home --uid 10001 sniffer \
    && mkdir /data && chown sniffer:sniffer /data

WORKDIR /app
COPY *.py dashboard.html config.json ./

USER sniffer
VOLUME /data
EXPOSE 9999 8080

# Kiểm tra dashboard còn trả lời (áp dụng cho server; service client tắt healthcheck trong compose).
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/stats', timeout=3)"]

ENTRYPOINT ["python"]
# Mặc định chạy server. Token lấy từ biến môi trường SNIFFER_TOKEN.
CMD ["sniffer_server.py", "--host", "0.0.0.0", "--web-host", "0.0.0.0", \
     "--log", "/data/capture.jsonl", "--pcap", "/data/capture.pcap"]
