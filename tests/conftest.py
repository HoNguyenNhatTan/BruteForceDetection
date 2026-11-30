"""Fixture dùng chung cho bộ test."""

import os
from dataclasses import replace
from datetime import timedelta

import pytest

# Biến môi trường mà config.py / scripts đọc. Mỗi test xoá hết để bắt đầu từ trạng thái sạch,
# không phụ thuộc file .env trên máy người chạy test.
_MANAGED_KEYS = {
    "APP_ENV", "APP_HOST", "APP_PORT", "APP_DEBUG", "SECRET_KEY",
    "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD",
    "SESSION_LIFETIME_MINUTES", "SESSION_COOKIE_SECURE", "BCRYPT_LOG_ROUNDS",
    "TRUSTED_PROXY_COUNT", "IP_ALLOWLIST", "RATELIMIT_STORAGE_URI", "LOGIN_RATE_LIMIT",
    "REGISTER_RATE_LIMIT", "DISPLAY_UTC_OFFSET_HOURS", "LOG_LEVEL", "MYSQL_ROOT_PASSWORD",
}

VALID_SECRET = "0123456789abcdef" * 4        # 64 ký tự - chỉ dùng trong test
VALID_DB_PASSWORD = "Test-Only-Passw0rd"
USER_PASSWORD = "Correct-Horse-92"
ATTACKER_IP = "192.168.56.101"
USER_IP = "192.168.56.1"
CAPTCHA_TEXT = "ABCDE"


@pytest.fixture
def env(monkeypatch):
    """Môi trường tối thiểu hợp lệ cho test cấu hình."""
    for key in list(os.environ):
        if key in _MANAGED_KEYS or key.startswith("BF_"):
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("SECRET_KEY", VALID_SECRET)
    monkeypatch.setenv("DB_USER", "bf_app")
    monkeypatch.setenv("DB_PASSWORD", VALID_DB_PASSWORD)
    return monkeypatch


def _build_app(monkeypatch, overrides=None):
    for key in list(os.environ):
        if key in _MANAGED_KEYS or key.startswith("BF_"):
            monkeypatch.delenv(key, raising=False)
    from app import create_app
    from app.extensions import db
    from app.security import captcha

    application = create_app("testing", overrides=overrides)
    with application.app_context():
        db.create_all()
    captcha.reset_store()
    # CAPTCHA cố định để test giải được
    monkeypatch.setattr(captcha, "_random_text", lambda: CAPTCHA_TEXT)
    return application


@pytest.fixture
def app(monkeypatch):
    application = _build_app(monkeypatch)
    yield application
    from app.extensions import db
    with application.app_context():
        db.session.remove()
        db.drop_all()


@pytest.fixture
def app_factory(monkeypatch):
    """Tạo app với cấu hình ghi đè (ví dụ bật CSRF / rate limit)."""
    created = []

    def factory(**overrides):
        application = _build_app(monkeypatch, overrides)
        created.append(application)
        return application

    yield factory
    from app.extensions import db
    for application in created:
        with application.app_context():
            db.session.remove()
            db.drop_all()


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def set_policy(app):
    """Đổi chính sách Brute Force cho riêng một test."""
    def apply(**changes):
        app.config["SECURITY_POLICY"] = replace(app.config["SECURITY_POLICY"], **changes).validate()
        return app.config["SECURITY_POLICY"]
    return apply


@pytest.fixture
def make_user(app):
    from app.extensions import db
    from app.models import User
    from app.security.passwords import hash_password

    def create(username="alice", password=USER_PASSWORD, role="user", active=True):
        with app.app_context():
            user = User(username=username, email=f"{username}@example.com",
                        password_hash=hash_password(password), role=role, active=active)
            db.session.add(user)
            db.session.commit()
            return user.id
    return create


class Clock:
    """Điều khiển thời gian của ứng dụng (app.timeutil.utcnow) trong test."""

    def __init__(self, monkeypatch):
        from app import timeutil
        self._real = timeutil.utcnow
        self.offset = timedelta()
        monkeypatch.setattr(timeutil, "utcnow", lambda: self._real() + self.offset)

    def advance(self, **kwargs):
        self.offset += timedelta(**kwargs)


@pytest.fixture
def clock(monkeypatch):
    return Clock(monkeypatch)


def post_login(client, username, password, *, ip=ATTACKER_IP, solve_captcha=False, captcha=None,
               remember=False, next_url=None, headers=None):
    """Gửi form đăng nhập từ một IP giả lập (REMOTE_ADDR)."""
    environ = {"REMOTE_ADDR": ip}
    if solve_captcha:
        client.get("/captcha.png", environ_base=environ)
        captcha = CAPTCHA_TEXT
    data = {"username": username, "password": password, "captcha": captcha or ""}
    if remember:
        data["remember"] = "y"
    url = "/login" + (f"?next={next_url}" if next_url else "")
    return client.post(url, data=data, environ_base=environ, headers=headers or {})


def login_as(client, username, password=USER_PASSWORD, ip=USER_IP):
    response = post_login(client, username, password, ip=ip)
    assert response.status_code == 302, response.get_data(as_text=True)[:500]
    return response
