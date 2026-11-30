"""Kiểm thử Authentication & Authorization, chống Enumeration / SQLi / XSS / CSRF / Session Hijacking."""

from sqlalchemy import func, select

from app.extensions import db
from app.models import AttemptStatus, EventType, FailureReason, LoginAttempt, SecurityLog, User
from tests.conftest import USER_IP, USER_PASSWORD, login_as, post_login


def _register(client, username="bob", email="bob@example.com", password="Strong-Pass-123", confirm=None):
    return client.post("/register", data={
        "username": username, "email": email, "password": password, "confirm": confirm or password,
    }, environ_base={"REMOTE_ADDR": USER_IP})


# ---------------------------------------------------------------- đăng ký
def test_register_creates_user_with_bcrypt_hash(app, client):
    response = _register(client)
    assert response.status_code == 302
    with app.app_context():
        user = db.session.scalar(select(User).where(User.username == "bob"))
        assert user is not None and user.role == "user"
        assert user.password_hash.startswith("$2b$")            # bcrypt
        assert "Strong-Pass-123" not in user.password_hash       # không lưu plaintext
        assert db.session.scalar(select(func.count()).select_from(SecurityLog)
                                 .where(SecurityLog.event_type == EventType.USER_REGISTERED)) == 1


def test_register_duplicate_returns_generic_message(app, client, make_user):
    make_user("bob")
    response = _register(client, username="bob", email="other@example.com")
    assert response.status_code == 400
    assert "không khả dụng" in response.get_data(as_text=True)


def test_register_rejects_weak_password(client):
    response = _register(client, password="password1")
    assert response.status_code == 400
    assert "quá phổ biến" in response.get_data(as_text=True)


def test_register_rejects_script_in_username(app, client):
    response = _register(client, username="<script>alert(1)</script>")
    assert response.status_code == 400
    with app.app_context():
        assert db.session.scalar(select(func.count()).select_from(User)) == 0


# ---------------------------------------------------------------- đăng nhập
def test_login_success_redirects_and_logs(app, client, make_user):
    make_user("alice")
    response = login_as(client, "alice")
    assert response.headers["Location"].endswith("/dashboard")
    assert client.get("/dashboard", environ_base={"REMOTE_ADDR": USER_IP}).status_code == 200
    with app.app_context():
        attempt = db.session.scalar(select(LoginAttempt))
        assert attempt.status == AttemptStatus.SUCCESS and attempt.source_ip == USER_IP
        assert db.session.scalar(select(func.count()).select_from(SecurityLog)
                                 .where(SecurityLog.event_type == EventType.LOGIN_SUCCESS)) == 1


def test_wrong_password_and_unknown_user_look_identical(app, client, make_user):
    """Chống Account Enumeration: cùng mã trạng thái, cùng thông báo."""
    make_user("alice")
    wrong_password = post_login(client, "alice", "Wrong-Pass-1", ip="10.0.0.1")
    unknown_user = post_login(client, "nobody", "Wrong-Pass-1", ip="10.0.0.2")
    assert wrong_password.status_code == unknown_user.status_code == 401
    message = "Tên đăng nhập hoặc mật khẩu không đúng"
    assert message in wrong_password.get_data(as_text=True)
    assert message in unknown_user.get_data(as_text=True)


def test_passwords_are_never_written_to_logs(app, client, make_user):
    make_user("alice")
    secret_attempt = "MySecretGuess-777"
    post_login(client, "alice", secret_attempt)
    login_as(client, "alice")
    with app.app_context():
        for row in db.session.scalars(select(SecurityLog)):
            assert secret_attempt not in f"{row.description}{row.action_taken}"
            assert USER_PASSWORD not in f"{row.description}{row.action_taken}"


def test_sql_injection_payload_is_treated_as_plain_text(app, client, make_user):
    make_user("alice")
    response = post_login(client, "alice' OR '1'='1' -- ", "' OR '1'='1")
    assert response.status_code == 401
    response = post_login(client, "admin'; DROP TABLE users; --", "x", ip="10.0.0.3")
    assert response.status_code == 401
    with app.app_context():
        assert db.session.scalar(select(func.count()).select_from(User)) == 1   # bảng users còn nguyên


def test_overlong_password_is_rejected_without_error(client, make_user):
    make_user("alice")
    response = post_login(client, "alice", "A1" * 60)          # 120 byte > giới hạn bcrypt 72 byte
    assert response.status_code in (400, 401)


def test_open_redirect_is_blocked(client, make_user):
    make_user("alice")
    response = post_login(client, "alice", USER_PASSWORD, ip=USER_IP, next_url="//evil.example.com")
    assert response.status_code == 302
    assert "evil.example.com" not in response.headers["Location"]


def test_internal_next_url_is_followed(client, make_user):
    make_user("alice")
    response = post_login(client, "alice", USER_PASSWORD, ip=USER_IP, next_url="/profile")
    assert response.headers["Location"].endswith("/profile")


# ---------------------------------------------------------------- phiên & phân quyền
def test_protected_pages_require_login(client):
    response = client.get("/dashboard")
    assert response.status_code == 302 and "/login" in response.headers["Location"]


def test_logout_requires_post(client, make_user):
    make_user("alice")
    login_as(client, "alice")
    assert client.get("/logout", environ_base={"REMOTE_ADDR": USER_IP}).status_code == 405
    response = client.post("/logout", environ_base={"REMOTE_ADDR": USER_IP})
    assert response.status_code == 302
    assert client.get("/dashboard", environ_base={"REMOTE_ADDR": USER_IP}).status_code == 302


def test_password_change_revokes_other_sessions(app, make_user):
    make_user("alice")
    device_a, device_b = app.test_client(), app.test_client()
    login_as(device_a, "alice")
    login_as(device_b, "alice")
    response = device_a.post("/profile", data={
        "current_password": USER_PASSWORD, "new_password": "Brand-New-Pass-5", "confirm": "Brand-New-Pass-5",
    }, environ_base={"REMOTE_ADDR": USER_IP})
    assert response.status_code == 302
    assert device_a.get("/dashboard", environ_base={"REMOTE_ADDR": USER_IP}).status_code == 200
    assert device_b.get("/dashboard", environ_base={"REMOTE_ADDR": USER_IP}).status_code == 302   # bị đăng xuất


def test_session_protection_strong_drops_stolen_cookie(app, make_user):
    """Cookie bị đánh cắp dùng từ IP/trình duyệt khác -> phiên bị huỷ."""
    make_user("alice")
    client = app.test_client()
    login_as(client, "alice")
    response = client.get("/dashboard", environ_base={"REMOTE_ADDR": "203.0.113.50"},
                          headers={"User-Agent": "attacker-browser"})
    assert response.status_code == 302 and "/login" in response.headers["Location"]
    with app.app_context():
        assert db.session.scalar(select(func.count()).select_from(SecurityLog)
                                 .where(SecurityLog.event_type == EventType.SESSION_ANOMALY)) == 1
    # Chủ thật của phiên (cùng IP + trình duyệt) cũng phải đăng nhập lại vì phiên đã bị huỷ
    assert client.get("/dashboard", environ_base={"REMOTE_ADDR": USER_IP}).status_code == 302


def test_security_headers_and_cookie_flags(client, make_user):
    make_user("alice")
    page = client.get("/login")
    assert "default-src 'self'" in page.headers["Content-Security-Policy"]
    assert page.headers["X-Frame-Options"] == "DENY"
    assert page.headers["X-Content-Type-Options"] == "nosniff"
    assert page.headers["Cache-Control"] == "no-store"
    response = login_as(client, "alice")
    cookie = response.headers.get("Set-Cookie", "")
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie


def test_csrf_token_is_required_when_enabled(app_factory):
    app = app_factory(WTF_CSRF_ENABLED=True)
    client = app.test_client()
    response = client.post("/login", data={"username": "alice", "password": "x"})
    assert response.status_code == 400
    with app.app_context():
        assert db.session.scalar(select(func.count()).select_from(SecurityLog)
                                 .where(SecurityLog.event_type == EventType.CSRF_VIOLATION)) == 1


def test_disabled_account_cannot_login(client, make_user):
    make_user("carol", active=False)
    response = post_login(client, "carol", USER_PASSWORD, ip=USER_IP)
    assert response.status_code == 403
    assert "vô hiệu hoá" in response.get_data(as_text=True)


def test_failed_login_recorded_with_reason(app, client):
    post_login(client, "ghost", "Whatever-1")
    with app.app_context():
        attempt = db.session.scalar(select(LoginAttempt))
        assert attempt.status == AttemptStatus.FAILED
        assert attempt.failure_reason == FailureReason.INVALID_CREDENTIALS
        assert attempt.user_id is None
