"""Security Logging - ghi nhận mọi lần đăng nhập và sự kiện bảo mật.

(Đặt tên ``audit_log`` thay vì ``logging`` để không trùng module chuẩn ``logging`` của Python.)

Nguyên tắc:
* KHÔNG BAO GIỜ ghi mật khẩu (kể cả mật khẩu sai) hay dữ liệu nhạy cảm vào log.
* Làm sạch dữ liệu do người dùng gửi lên (username, User-Agent): bỏ ký tự điều khiển
  (\\r \\n ...) để chống Log Injection, cắt đúng độ dài cột.
* Hàm ở đây chỉ ``db.session.add`` - việc commit do lớp gọi quyết định (1 giao dịch / thao tác).
* Song song ghi ra file logs/security.log để có thể đưa vào SIEM.
"""

import logging
import re
from datetime import timedelta

from flask import has_request_context, request
from sqlalchemy import func, select

from app import timeutil
from app.extensions import db
from app.models import EventType, LoginAttempt, SecurityLog, Severity
from app.security.network import get_client_ip

security_logger = logging.getLogger("bruteforce.security")

_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]+")
_SEVERITY_TO_LEVEL = {
    Severity.INFO: logging.INFO,
    Severity.LOW: logging.INFO,
    Severity.MEDIUM: logging.WARNING,
    Severity.HIGH: logging.WARNING,
    Severity.CRITICAL: logging.CRITICAL,
}


def clean(value, max_length):
    """Chuẩn hoá chuỗi trước khi lưu log: bỏ ký tự điều khiển, cắt theo độ dài cột."""
    if value is None:
        return None
    text = _CONTROL_CHARS.sub(" ", str(value)).strip()
    return text[:max_length]


def current_user_agent():
    if not has_request_context():
        return None
    return clean(request.headers.get("User-Agent", ""), 255) or None


def record_attempt(username, status, *, failure_reason=None, user=None, risk_score=0, ip=None):
    """Thêm một dòng vào login_attempts (chưa commit)."""
    attempt = LoginAttempt(
        user_id=user.id if user is not None else None,
        username=clean(username, 64) or "(trống)",
        source_ip=ip or get_client_ip(),
        user_agent=current_user_agent(),
        status=status,
        failure_reason=failure_reason,
        risk_score=max(0, min(100, int(risk_score))),
        attempted_at=timeutil.utcnow(),
    )
    db.session.add(attempt)
    return attempt


def log_event(event_type, *, severity=Severity.INFO, description="", ip=None, username=None,
              user=None, risk_score=0, attack_type=None, action_taken=None):
    """Thêm một sự kiện vào security_logs (chưa commit) và ghi ra file log."""
    entry = SecurityLog(
        event_type=event_type,
        severity=severity,
        source_ip=ip or (get_client_ip() if has_request_context() else None),
        username=clean(username if username is not None else getattr(user, "username", None), 64),
        user_id=user.id if user is not None else None,
        user_agent=current_user_agent(),
        risk_score=max(0, min(100, int(risk_score))),
        attack_type=attack_type,
        description=clean(description, 500) or "",
        action_taken=clean(action_taken, 255),
        created_at=timeutil.utcnow(),
    )
    db.session.add(entry)
    security_logger.log(
        _SEVERITY_TO_LEVEL.get(severity, logging.INFO),
        "event=%s severity=%s ip=%s user=%s risk=%s attack=%s action=%s desc=%s",
        event_type, severity, entry.source_ip, entry.username, entry.risk_score,
        attack_type, entry.action_taken, entry.description,
    )
    return entry


def recently_logged(event_type, ip, minutes, *, username=None):
    """Đã có sự kiện cùng loại từ IP (và username) này trong N phút gần đây chưa?

    Dùng để tránh "bão log": một đợt tấn công chỉ sinh MỘT cảnh báo cho mỗi cửa sổ thời gian.
    """
    since = timeutil.utcnow() - timedelta(minutes=minutes)
    query = select(func.count(SecurityLog.id)).where(
        SecurityLog.event_type == event_type,
        SecurityLog.source_ip == ip,
        SecurityLog.created_at >= since,
    )
    if username is not None:
        query = query.where(SecurityLog.username == username)
    return (db.session.scalar(query) or 0) > 0


__all__ = ["EventType", "Severity", "clean", "log_event", "record_attempt", "recently_logged"]
