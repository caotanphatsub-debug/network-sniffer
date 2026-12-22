"""config_util.py - Đọc config.json. Thứ tự ưu tiên: tham số dòng lệnh > config.json > mặc định."""
import json
import os
import signal


def _raise_interrupt(signum, frame):
    raise KeyboardInterrupt


def install_sigterm_handler():
    """Biến SIGTERM (docker stop, systemctl stop) thành KeyboardInterrupt để chương trình thoát gọn:
    đóng file log/pcap, in thống kê. Tiến trình số 1 trong container sẽ bỏ qua SIGTERM nếu thiếu hàm này."""
    try:
        signal.signal(signal.SIGTERM, _raise_interrupt)
    except (ValueError, OSError):       # không phải luồng chính hoặc hệ điều hành không hỗ trợ
        pass


def load_config(path=None, base_dir=None):
    """Trả về (dict cấu hình, đường dẫn đã đọc hoặc None)."""
    candidate = path or os.path.join(base_dir or os.getcwd(), "config.json")
    if os.path.isfile(candidate):
        try:
            with open(candidate, encoding="utf-8-sig") as f:
                return json.load(f), candidate
        except json.JSONDecodeError as exc:
            raise SystemExit(f"File cấu hình {candidate} sai cú pháp JSON: {exc}")
    if path:
        raise SystemExit(f"Không tìm thấy file cấu hình: {path}")
    return {}, None


def dig(cfg, dotted, default=None):
    """dig(cfg, "tls.enabled", False) -> cfg["tls"]["enabled"] nếu có."""
    cur = cfg
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return default
        cur = cur[part]
    return cur


def opt(cli_value, cfg, dotted, default=None):
    """Giá trị dòng lệnh (nếu có) thắng giá trị trong file cấu hình."""
    return cli_value if cli_value is not None else dig(cfg, dotted, default)
