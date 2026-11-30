"""Kiểm thử Prevention Engine: delay lũy tiến, CAPTCHA, khoá tài khoản, chặn IP, rate limit,
tự hết hạn, chống DoS khoá tài khoản, chống giả mạo IP, race condition."""

import threading
from datetime import timedelta

import pytest
from sqlalchemy import func, select

from app.extensions import db
from app.models import (
    AttemptStatus, BlockedIP, BlockStatus, EventType, FailureReason, LoginAttempt, SecurityLog, User,
)
from app.security import captcha, prevention
from config import SecurityPolicy
from tests.conftest import ATTACKER_IP, CAPTCHA_TEXT, USER_IP, USER_PASSWORD, login_as, post_login


def _count_events(app, event_type):
    with app.app_context():
        return db.session.scalar(select(func.count()).select_from(SecurityLog)
                                 .where(SecurityLog.event_type == event_type))


def _user(app, username):
    with app.app_context():
        return db.session.scalar(select(User).where(User.username == username))


def _fail(client, username, times, ip=ATTACKER_IP):
    return [post_login(client, username, "Wrong-Pass-1", ip=ip, solve_captcha=True) for _ in range(times)]


# ---------------------------------------------------------------- progressive delay
def test_progressive_delay_grows_exponentially_and_is_capped():
    policy = SecurityPolicy()
    delays = [prevention.progressive_delay(n, policy) for n in range(0, 6)]
    assert delays == [0.0, 0.0, 1.0, 2.0, 4.0, 8.0]
    assert prevention.progressive_delay(50, policy) == policy.delay_max_seconds


def test_fast_retry_is_throttled_with_retry_after(app, client, make_user, clock):
    make_user("alice")
    _fail(client, "alice", 2)
    response = post_login(client, "alice", USER_PASSWORD, solve_captcha=True)   # gửi lại ngay
    assert response.status_code == 429
    assert response.headers["Retry-After"] == "1"
    with app.app_context():
        last = db.session.scalar(select(LoginAttempt).order_by(LoginAttempt.id.desc()))
        assert last.failure_reason == FailureReason.THROTTLED
    clock.advance(seconds=2)
    assert post_login(client, "alice", USER_PASSWORD, solve_captcha=True).status_code == 302


# ---------------------------------------------------------------- CAPTCHA
def test_captcha_required_after_three_failures(app, client, make_user, clock):
    make_user("alice")
    for _ in range(3):
        post_login(client, "alice", "Wrong-Pass-1")
        clock.advance(seconds=10)
    assert b"captcha-img" in client.get("/login", environ_base={"REMOTE_ADDR": ATTACKER_IP}).data

    missing = post_login(client, "alice", USER_PASSWORD)                         # không giải CAPTCHA
    assert missing.status_code == 400
    clock.advance(seconds=10)
    client.get("/captcha.png", environ_base={"REMOTE_ADDR": ATTACKER_IP})
    wrong = post_login(client, "alice", USER_PASSWORD, captcha="ZZZZZ")
    assert wrong.status_code == 400
    assert _count_events(app, EventType.CAPTCHA_FAILED) == 1
    clock.advance(seconds=10)
    assert post_login(client, "alice", USER_PASSWORD, solve_captcha=True).status_code == 302


def test_captcha_is_single_use(app):
    with app.test_request_context():
        captcha.new_challenge_png()
        assert captcha.verify(CAPTCHA_TEXT.lower()) == captcha.OK   # không phân biệt hoa thường
        assert captcha.verify(CAPTCHA_TEXT) == captcha.MISSING      # dùng lại -> vô hiệu


def test_captcha_answer_is_not_stored_in_cookie(app, client):
    response = client.get("/captcha.png")
    assert response.mimetype == "image/png" and response.data[:4] == b"\x89PNG"
    assert CAPTCHA_TEXT not in response.headers.get("Set-Cookie", "")
    with client.session_transaction() as session:
        assert CAPTCHA_TEXT not in str(dict(session))


# ---------------------------------------------------------------- khoá tài khoản
def test_account_locks_after_five_wrong_passwords(app, client, make_user, set_policy):
    set_policy(delay_after_failures=100)
    make_user("alice")
    _fail(client, "alice", 5)
    user = _user(app, "alice")
    assert user.locked_until is not None and user.lock_count == 1 and user.failed_attempts == 5
    assert _count_events(app, EventType.ACCOUNT_LOCKED) == 1
    assert _count_events(app, EventType.BRUTE_FORCE_DETECTED) == 1

    # Mật khẩu ĐÚNG từ IP kẻ tấn công vẫn bị từ chối trong thời gian khoá
    response = post_login(client, "alice", USER_PASSWORD, solve_captcha=True)
    assert response.status_code == 401
    with app.app_context():
        last = db.session.scalar(select(LoginAttempt).order_by(LoginAttempt.id.desc()))
        assert last.failure_reason == FailureReason.ACCOUNT_LOCKED


def test_lock_expires_automatically(app, client, make_user, set_policy, clock):
    set_policy(delay_after_failures=100)
    make_user("alice")
    _fail(client, "alice", 5)
    clock.advance(minutes=6)
    assert post_login(client, "alice", USER_PASSWORD, solve_captcha=True).status_code == 302
    user = _user(app, "alice")
    assert user.locked_until is None and user.failed_attempts == 0


def test_lockout_is_progressive(app, client, make_user, set_policy, clock):
    set_policy(delay_after_failures=100)
    make_user("alice")
    _fail(client, "alice", 5)
    clock.advance(minutes=6)
    _fail(client, "alice", 5)
    user = _user(app, "alice")
    from app import timeutil
    remaining = user.locked_until - timeutil.utcnow()
    assert user.lock_count == 2
    assert timedelta(minutes=9) < remaining <= timedelta(minutes=10)      # lần 2: 5 x 2 = 10 phút


def test_attempts_while_locked_do_not_extend_lock(app, client, make_user, set_policy):
    set_policy(delay_after_failures=100)
    make_user("alice")
    _fail(client, "alice", 5)
    locked_until = _user(app, "alice").locked_until
    _fail(client, "alice", 3)
    assert _user(app, "alice").locked_until == locked_until


def test_trusted_ip_can_still_login_while_account_is_locked(app, make_user, set_policy):
    """Chống DoS: kẻ tấn công khoá tài khoản nạn nhân nhưng nạn nhân vẫn đăng nhập được từ IP quen."""
    set_policy(delay_after_failures=100)
    make_user("alice")
    victim, attacker = app.test_client(), app.test_client()
    login_as(victim, "alice", ip=USER_IP)
    victim.post("/logout", environ_base={"REMOTE_ADDR": USER_IP})

    _fail(attacker, "alice", 5, ip=ATTACKER_IP)
    assert _user(app, "alice").locked_until is not None
    assert post_login(attacker, "alice", USER_PASSWORD, ip=ATTACKER_IP, solve_captcha=True).status_code == 401
    assert post_login(victim, "alice", USER_PASSWORD, ip=USER_IP, solve_captcha=True).status_code == 302


def test_unknown_username_gets_same_lock_response(app, client, make_user, set_policy):
    """Khoá ảo cho username không tồn tại -> không đoán được tài khoản nào có thật."""
    set_policy(delay_after_failures=100)
    make_user("alice")
    _fail(client, "alice", 5, ip="10.1.1.1")
    _fail(client, "ghost", 5, ip="10.2.2.2")
    real = post_login(client, "alice", "Anything-1", ip="10.1.1.1", solve_captcha=True)
    fake = post_login(client, "ghost", "Anything-1", ip="10.2.2.2", solve_captcha=True)
    assert real.status_code == fake.status_code == 401
    with app.app_context():
        reasons = db.session.scalars(select(LoginAttempt.failure_reason)
                                     .order_by(LoginAttempt.id.desc()).limit(2)).all()
    assert reasons == [FailureReason.ACCOUNT_LOCKED, FailureReason.ACCOUNT_LOCKED]


# ---------------------------------------------------------------- chặn IP
def _strict_ip_policy(set_policy):
    set_policy(delay_after_failures=100, ip_suspicious_threshold=3, ip_watch_threshold=4,
               ip_block_threshold=6, captcha_after_failures=3)


def test_ip_is_blocked_after_threshold_and_spraying_detected(app, client, set_policy):
    _strict_ip_policy(set_policy)
    for i in range(6):
        post_login(client, f"user{i}", "Spray-Pass-1", solve_captcha=True)
    with app.app_context():
        block = db.session.scalar(select(BlockedIP).where(BlockedIP.ip_address == ATTACKER_IP))
        assert block is not None and block.status == BlockStatus.ACTIVE and block.expires_at is not None
    assert _count_events(app, EventType.IP_BLOCKED) == 1
    assert _count_events(app, EventType.PASSWORD_SPRAYING_DETECTED) == 1

    blocked_page = client.get("/login", environ_base={"REMOTE_ADDR": ATTACKER_IP})
    assert blocked_page.status_code == 403
    assert post_login(client, "user0", "x").status_code == 403
    with app.app_context():
        last = db.session.scalar(select(LoginAttempt).order_by(LoginAttempt.id.desc()))
        assert last.failure_reason == FailureReason.IP_BLOCKED
    # IP khác không bị ảnh hưởng
    assert client.get("/login", environ_base={"REMOTE_ADDR": USER_IP}).status_code == 200


def test_ip_block_expires_automatically(app, client, set_policy, clock):
    _strict_ip_policy(set_policy)
    for i in range(6):
        post_login(client, f"user{i}", "Spray-Pass-1", solve_captcha=True)
    clock.advance(minutes=31)
    assert client.get("/login", environ_base={"REMOTE_ADDR": ATTACKER_IP}).status_code == 200
    with app.app_context():
        assert db.session.scalar(select(BlockedIP.status)) == BlockStatus.EXPIRED
    assert _count_events(app, EventType.IP_BLOCK_EXPIRED) == 1


def test_allowlisted_ip_is_never_auto_blocked(app, client, set_policy):
    _strict_ip_policy(set_policy)
    app.config["IP_ALLOWLIST"] = ("192.168.56.0/24",)
    for i in range(8):
        post_login(client, f"user{i}", "Spray-Pass-1", solve_captcha=True)
    with app.app_context():
        assert db.session.scalar(select(func.count()).select_from(BlockedIP)) == 0


def test_successful_login_after_many_failures_is_flagged(app, client, make_user, set_policy):
    set_policy(delay_after_failures=100)
    make_user("alice")
    _fail(client, "nobody", 5, ip=USER_IP)
    assert post_login(client, "alice", USER_PASSWORD, ip=USER_IP, solve_captcha=True).status_code == 302
    with app.app_context():
        event = db.session.scalar(select(SecurityLog).where(SecurityLog.event_type == EventType.SUSPICIOUS_LOGIN)
                                  .where(SecurityLog.username == "alice"))
        assert event is not None and event.severity == "HIGH"


# ---------------------------------------------------------------- IP spoofing & rate limit
def test_spoofed_x_forwarded_for_header_is_ignored(app, client):
    post_login(client, "alice", "x-Pass-123", ip="10.9.9.9", headers={"X-Forwarded-For": "1.2.3.4"})
    with app.app_context():
        assert db.session.scalar(select(LoginAttempt.source_ip)) == "10.9.9.9"


def test_rate_limit_rejects_burst(app_factory):
    app = app_factory(RATELIMIT_ENABLED=True, LOGIN_RATE_LIMIT="3 per minute")
    client = app.test_client()
    codes = [post_login(client, f"u{i}", "Wrong-Pass-1", solve_captcha=True).status_code for i in range(4)]
    assert codes[-1] == 429
    with app.app_context():
        assert db.session.scalar(select(func.count()).select_from(LoginAttempt)
                                 .where(LoginAttempt.failure_reason == FailureReason.RATE_LIMITED)) == 1
        assert db.session.scalar(select(func.count()).select_from(SecurityLog)
                                 .where(SecurityLog.event_type == EventType.RATE_LIMITED)) == 1


# ---------------------------------------------------------------- race condition (cần MySQL)
def test_concurrent_failures_are_counted_exactly(app, make_user, set_policy):
    """10 request sai mật khẩu gửi ĐỒNG THỜI -> failed_attempts phải đúng bằng 10 (không mất cập nhật)."""
    if app.config["SQLALCHEMY_DATABASE_URI"].startswith("sqlite"):
        pytest.skip("Cần MySQL (đặt TEST_DATABASE_URL) để kiểm tra khoá dòng SELECT ... FOR UPDATE")
    set_policy(delay_after_failures=100, account_fail_threshold=50, captcha_after_failures=50,
               ip_suspicious_threshold=100, ip_watch_threshold=100, ip_block_threshold=100)
    make_user("alice")
    barrier = threading.Barrier(10)

    def worker(index):
        client = app.test_client()
        barrier.wait()
        post_login(client, "alice", "Wrong-Pass-1", ip=f"10.0.0.{index + 1}")

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert _user(app, "alice").failed_attempts == 10
    with app.app_context():
        assert db.session.scalar(select(func.count()).select_from(LoginAttempt)
                                 .where(LoginAttempt.status == AttemptStatus.FAILED)) == 10
