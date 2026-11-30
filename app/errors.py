"""Trang lỗi thống nhất + ghi log các lỗi liên quan bảo mật (CSRF, 429)."""

from flask import render_template, request
from flask_wtf.csrf import CSRFError

from app.extensions import db
from app.models import AttemptStatus, EventType, FailureReason, Severity
from app.security import audit_log
from app.security.network import get_client_ip

MESSAGES = {
    400: ("Yêu cầu không hợp lệ", "Dữ liệu gửi lên không hợp lệ."),
    403: ("Truy cập bị từ chối", "Bạn không có quyền truy cập trang này."),
    404: ("Không tìm thấy", "Trang bạn yêu cầu không tồn tại."),
    405: ("Phương thức không được phép", "Phương thức HTTP này không được hỗ trợ."),
    413: ("Dữ liệu quá lớn", "Kích thước yêu cầu vượt quá giới hạn cho phép."),
    429: ("Quá nhiều yêu cầu", "Bạn gửi quá nhiều yêu cầu trong thời gian ngắn. Vui lòng thử lại sau."),
    500: ("Lỗi máy chủ", "Đã có lỗi xảy ra. Vui lòng thử lại sau."),
}


def _render(code, detail=None):
    title, message = MESSAGES[code]
    return render_template("errors/error.html", code=code, title=title, message=detail or message), code


def register_error_handlers(app):
    @app.errorhandler(CSRFError)
    def handle_csrf(error):
        db.session.rollback()
        audit_log.log_event(
            EventType.CSRF_VIOLATION, severity=Severity.MEDIUM,
            description=f"CSRF token không hợp lệ tại {request.path}: {error.description}",
            action_taken="Từ chối request (400)",
        )
        db.session.commit()
        return _render(400, "Phiên làm việc đã hết hạn hoặc yêu cầu không hợp lệ (CSRF). "
                            "Hãy tải lại trang và thử lại.")

    @app.errorhandler(429)
    def handle_rate_limit(error):
        db.session.rollback()
        ip = get_client_ip()
        if request.endpoint == "auth.login" and request.method == "POST":
            audit_log.record_attempt((request.form.get("username") or "").strip().lower(),
                                     AttemptStatus.BLOCKED, failure_reason=FailureReason.RATE_LIMITED, ip=ip)
        if not audit_log.recently_logged(EventType.RATE_LIMITED, ip, 5):
            audit_log.log_event(
                EventType.RATE_LIMITED, severity=Severity.MEDIUM, ip=ip,
                description=f"Vượt giới hạn tần suất tại {request.path} ({error.description})",
                action_taken="Trả về 429 Too Many Requests",
            )
        db.session.commit()
        return _render(429)

    for code in (400, 403, 404, 405, 413):
        app.register_error_handler(code, lambda error, code=code: _render(code))

    @app.errorhandler(500)
    def handle_server_error(error):
        db.session.rollback()
        app.logger.exception("Lỗi 500 tại %s", request.path)
        return _render(500)
