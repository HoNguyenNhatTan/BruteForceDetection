"""Tiện ích thời gian. Toàn bộ dữ liệu trong DB lưu theo giờ UTC (datetime không kèm tzinfo).

Mọi module gọi ``timeutil.utcnow()`` (không import trực tiếp hàm) để bộ test có thể
"tua thời gian" bằng monkeypatch khi kiểm tra cơ chế tự hết hạn khoá.
"""

from datetime import datetime, timedelta, timezone


def utcnow():
    """Thời điểm hiện tại theo UTC, dạng naive datetime (tương thích cột DATETIME của MySQL)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def to_local(value, offset_hours):
    """Đổi datetime UTC sang giờ hiển thị (ví dụ +7 cho Việt Nam)."""
    if value is None:
        return None
    return value + timedelta(hours=offset_hours)


def local_date_to_utc(day, offset_hours):
    """00:00 của ngày ``day`` theo giờ địa phương -> datetime UTC."""
    return datetime(day.year, day.month, day.day) - timedelta(hours=offset_hours)
