"""Chống Session Hijacking: gắn phiên đăng nhập với IP + User-Agent lúc đăng nhập.

Flask-Login có chế độ session_protection="strong", nhưng chế độ này KHÔNG áp dụng cho phiên
"permanent" (phiên có thời hạn PERMANENT_SESSION_LIFETIME mà dự án dùng). Vì vậy ứng dụng tự
lưu một "dấu vân tay" (SHA-256 của IP|User-Agent) vào phiên khi đăng nhập và kiểm tra ở mọi
request: cookie phiên bị đánh cắp đem sang máy khác -> dấu vân tay khác -> huỷ phiên + ghi log.
"""

import hashlib
import hmac

from flask import current_app, flash, redirect, request, session, url_for
from flask_login import current_user, logout_user, user_loaded_from_cookie

from app.extensions import db
from app.models import EventType, Severity
from app.security import audit_log
from app.security.network import get_client_ip

SESSION_KEY = "_bfd_fp"


def fingerprint():
    raw = f"{get_client_ip()}|{request.headers.get('User-Agent', '')}"
    key = current_app.config["SECRET_KEY"].encode("utf-8")
    return hmac.new(key, raw.encode("utf-8"), hashlib.sha256).hexdigest()


def bind_session():
    """Gọi ngay sau login_user()."""
    session[SESSION_KEY] = fingerprint()


def verify_session():
    """before_request: phiên đã đăng nhập phải khớp dấu vân tay."""
    if request.endpoint == "static" or not current_user.is_authenticated:
        return None
    expected = session.get(SESSION_KEY)
    if expected and hmac.compare_digest(expected, fingerprint()):
        return None
    audit_log.log_event(
        EventType.SESSION_ANOMALY, severity=Severity.HIGH, user=current_user,
        description="Cookie phiên được dùng từ IP/trình duyệt khác với lúc đăng nhập (nghi Session Hijacking)",
        action_taken="Huỷ phiên, yêu cầu đăng nhập lại",
    )
    db.session.commit()
    logout_user()
    session.clear()
    flash("Phiên đăng nhập không hợp lệ hoặc đã thay đổi thiết bị. Vui lòng đăng nhập lại.", "warning")
    return redirect(url_for("auth.login"))


def init_session_guard(app):
    app.before_request(verify_session)

    @user_loaded_from_cookie.connect_via(app)
    def _bind_after_remember_cookie(sender, user):
        # Đăng nhập lại từ cookie "Ghi nhớ đăng nhập" -> gắn dấu vân tay cho phiên mới
        bind_session()
