"""Flask Application Factory."""

import logging
from logging.handlers import RotatingFileHandler

from flask import Flask
from werkzeug.middleware.proxy_fix import ProxyFix

from config import get_config


def create_app(config_name=None, overrides=None):
    """Tạo ứng dụng Flask.

    config_name: development | testing | production (mặc định lấy từ APP_ENV)
    overrides  : dict ghi đè cấu hình (dùng trong test, ví dụ bật lại rate limit)
    """
    config = get_config(config_name)
    app = Flask(__name__)
    app.config.from_object(config)
    if overrides:
        app.config.update(overrides)

    # Chỉ tin X-Forwarded-For khi THỰC SỰ có reverse proxy đáng tin phía trước (chống IP Spoofing)
    proxies = app.config["TRUSTED_PROXY_COUNT"]
    if proxies:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=proxies, x_proto=proxies)

    _init_extensions(app)
    _register_blueprints(app)

    from app.cli import register_cli
    from app.errors import register_error_handlers
    from app.security.headers import apply_security_headers
    from app.security.session_guard import init_session_guard
    from app.template_helpers import register_template_helpers

    init_session_guard(app)
    register_error_handlers(app)
    register_template_helpers(app)
    register_cli(app)
    app.after_request(apply_security_headers)
    _configure_logging(app)
    return app


def _init_extensions(app):
    from app.extensions import bcrypt, csrf, db, limiter, login_manager

    db.init_app(app)
    bcrypt.init_app(app)
    csrf.init_app(app)                    # CSRF cho MỌI request POST/PUT/PATCH/DELETE
    limiter.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = "auth.login"
    login_manager.login_message = "Vui lòng đăng nhập để tiếp tục."
    login_manager.login_message_category = "warning"
    # Lớp bảo vệ của Flask-Login; với phiên "permanent" nó chỉ đánh dấu phiên "không còn mới".
    # Việc huỷ phiên khi IP/User-Agent đổi do app/security/session_guard.py đảm nhận.
    login_manager.session_protection = "strong"

    from app import models

    @login_manager.user_loader
    def load_user(user_id):
        try:
            raw_id, raw_version = str(user_id).split(".", 1)
            uid, version = int(raw_id), int(raw_version)
        except ValueError:
            return None
        user = db.session.get(models.User, uid)
        if user is None or user.session_version != version or not user.is_active:
            return None
        return user


def _register_blueprints(app):
    from app.admin import bp as admin_bp
    from app.auth import bp as auth_bp
    from app.main import bp as main_bp

    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(admin_bp)


def _configure_logging(app):
    level = getattr(logging, app.config["LOG_LEVEL"], logging.INFO)
    app.logger.setLevel(level)
    security_logger = logging.getLogger("bruteforce.security")
    security_logger.setLevel(level)
    if app.testing or any(getattr(h, "_bfd_handler", False) for h in security_logger.handlers):
        return
    log_dir = app.config["LOG_DIR"]
    log_dir.mkdir(parents=True, exist_ok=True)
    handler = RotatingFileHandler(log_dir / "security.log", maxBytes=5 * 1024 * 1024,
                                  backupCount=5, encoding="utf-8", delay=True)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    handler._bfd_handler = True
    security_logger.addHandler(handler)
