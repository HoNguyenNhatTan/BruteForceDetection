"""Nghiệp vụ đăng nhập / đăng ký - nơi Detection Engine và Prevention Engine được gọi.

Luồng xử lý một lần đăng nhập (sau khi đã qua Rate Limit, kiểm tra IP bị chặn và CSRF):

    1. Progressive delay  : IP vừa sai nhiều lần mà gửi lại quá sớm -> 429 (không kiểm tra mật khẩu)
    2. Khoá tài khoản?    : tài khoản thật bị khoá, hoặc "khoá ảo" với username không tồn tại
    3. CAPTCHA            : bắt buộc khi IP/tài khoản có rủi ro hoặc tài khoản đang khoá
    4. Ngoại lệ IP quen   : tài khoản bị khoá nhưng IP từng đăng nhập thành công + đã giải CAPTCHA
    5. Kiểm tra mật khẩu  : bcrypt, thời gian xử lý như nhau dù username có tồn tại hay không
    6. Ghi login_attempts, chạy Detection Engine, ghi security_logs, áp dụng biện pháp

Mọi thất bại trả về CÙNG MỘT thông báo -> không lộ tài khoản có tồn tại / đang bị khoá hay không.
"""

import math
from dataclasses import dataclass

from flask import current_app
from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError

from app import timeutil
from app.extensions import db
from app.models import AttemptStatus, EventType, FailureReason, Role, Severity, User
from app.security import audit_log, captcha, detection, prevention
from app.security.passwords import hash_password, verify_password

GENERIC_FAILURE = ("Tên đăng nhập hoặc mật khẩu không đúng, hoặc tài khoản đang tạm khoá "
                   "do đăng nhập sai nhiều lần.")
CAPTCHA_MISSING = "Vui lòng nhập mã xác minh (CAPTCHA) hiển thị trong ảnh."
CAPTCHA_WRONG = "Mã xác minh không đúng. Vui lòng thử lại với mã mới."
ACCOUNT_DISABLED = "Tài khoản đã bị vô hiệu hoá. Vui lòng liên hệ quản trị viên."
REGISTER_CONFLICT = "Tên đăng nhập hoặc email không khả dụng. Vui lòng chọn thông tin khác."


@dataclass
class LoginResult:
    ok: bool
    user: User = None
    message: str = None
    status_code: int = 200
    show_captcha: bool = False
    retry_after: int = None


def normalize_username(value):
    return (value or "").strip().lower()[:64]


def _detect_and_respond(ip, username, now, extra_actions=()):
    assessment = detection.assess(ip, username, now)
    prevention.respond(assessment, ip=ip, username=username, now=now, extra_actions=extra_actions)
    return assessment


def _reject(ip, username, now, *, status, reason, message, code, user=None, show_captcha=True,
            event=None, severity=Severity.LOW, retry_after=None):
    """Ghi nhận một lần đăng nhập bị từ chối, chạy phát hiện tấn công và trả kết quả."""
    audit_log.record_attempt(username, status, failure_reason=reason, user=user, ip=ip)
    if event:
        audit_log.log_event(event, severity=severity, ip=ip, username=username, user=user,
                            description=message, action_taken=reason)
    db.session.commit()
    _detect_and_respond(ip, username, now)
    return LoginResult(False, message=message, status_code=code, show_captcha=show_captcha,
                       retry_after=retry_after)


def process_login(username_raw, password, captcha_answer, ip, now=None):
    now = now or timeutil.utcnow()
    policy = current_app.config["SECURITY_POLICY"]
    username = normalize_username(username_raw)
    password = password or ""

    # 1) Progressive delay theo IP
    remaining = prevention.throttle_remaining(ip, now, policy)
    if remaining > 0:
        wait = math.ceil(remaining)
        return _reject(ip, username, now, status=AttemptStatus.BLOCKED, reason=FailureReason.THROTTLED,
                       message=f"Bạn đăng nhập sai liên tiếp. Vui lòng đợi {wait} giây rồi thử lại.",
                       code=429, retry_after=wait,
                       show_captcha=prevention.captcha_required(ip, username, now, policy))

    # 2) Trạng thái khoá (tài khoản thật hoặc "khoá ảo")
    user = db.session.scalar(select(User).where(User.username == username)) if username else None
    locked = prevention.is_username_locked(username, user, now, policy)

    # 3) CAPTCHA
    need_captcha = locked or prevention.captcha_required(ip, username, now, policy)
    if need_captcha:
        verdict = captcha.verify(captcha_answer)
        if verdict == captcha.MISSING:
            return _reject(ip, username, now, status=AttemptStatus.BLOCKED,
                           reason=FailureReason.CAPTCHA_REQUIRED, message=CAPTCHA_MISSING, code=400)
        if verdict == captcha.WRONG:
            return _reject(ip, username, now, status=AttemptStatus.FAILED,
                           reason=FailureReason.CAPTCHA_FAILED, message=CAPTCHA_WRONG, code=400,
                           event=EventType.CAPTCHA_FAILED)

    # 4) Tài khoản đang khoá: chỉ IP "quen" (đã giải CAPTCHA ở trên) mới được thử mật khẩu
    if locked and not prevention.is_trusted_ip(user, ip, now, policy):
        return _reject(ip, username, now, status=AttemptStatus.BLOCKED,
                       reason=FailureReason.ACCOUNT_LOCKED, message=GENERIC_FAILURE, code=401,
                       user=user)

    # 5) Kiểm tra mật khẩu
    if verify_password(user, password):
        if not user.is_active:
            return _reject(ip, username, now, status=AttemptStatus.BLOCKED,
                           reason=FailureReason.ACCOUNT_DISABLED, message=ACCOUNT_DISABLED, code=403,
                           user=user, show_captcha=False)
        return _login_success(user, ip, now, policy)
    return _login_failure(user, username, ip, now, policy)


def _login_success(user, ip, now, policy):
    # Đánh giá TRƯỚC khi reset: nếu IP này vừa sai nhiều lần thì lần đúng này đáng ngờ.
    assessment = detection.assess(ip, user.username, now)
    user.failed_attempts = 0
    user.lock_count = 0
    user.locked_until = None
    user.last_login_at = now
    user.last_login_ip = ip
    audit_log.record_attempt(user.username, AttemptStatus.SUCCESS, user=user, ip=ip,
                             risk_score=assessment.risk_score)
    audit_log.log_event(EventType.LOGIN_SUCCESS, severity=Severity.INFO, ip=ip, user=user,
                        risk_score=assessment.risk_score, description="Đăng nhập thành công",
                        action_taken="Cấp phiên đăng nhập")
    if assessment.is_suspicious:
        audit_log.log_event(
            EventType.SUSPICIOUS_LOGIN, severity=Severity.HIGH, ip=ip, user=user,
            risk_score=assessment.risk_score, attack_type=assessment.primary_attack,
            description=(f"Đăng nhập THÀNH CÔNG sau {assessment.stats.ip_failures_watch} lần thất bại "
                         f"từ cùng IP - có thể mật khẩu đã bị đoán trúng"),
            action_taken="Cảnh báo quản trị viên",
        )
    db.session.commit()
    return LoginResult(True, user=user)


def _login_failure(user, username, ip, now, policy):
    if user is not None:
        # SELECT ... FOR UPDATE: khoá dòng user đến khi commit. Các request song song cho cùng
        # tài khoản phải xếp hàng -> bộ đếm không bị "mất cập nhật" (Race Condition).
        user = db.session.execute(
            select(User).where(User.id == user.id).with_for_update()
            .execution_options(populate_existing=True)
        ).scalar_one()
        user.failed_attempts += 1

    attempt = audit_log.record_attempt(username, AttemptStatus.FAILED,
                                       failure_reason=FailureReason.INVALID_CREDENTIALS, user=user, ip=ip)
    db.session.flush()                       # để Detection Engine đếm cả lần thử này
    assessment = detection.assess(ip, username, now)
    attempt.risk_score = assessment.risk_score
    audit_log.log_event(
        EventType.LOGIN_FAILED,
        severity=Severity.LOW if assessment.level == Severity.LOW else Severity.MEDIUM,
        ip=ip, username=username, user=user, risk_score=assessment.risk_score,
        description="Sai tên đăng nhập hoặc mật khẩu" + ("" if user else " (tài khoản không tồn tại)"),
        action_taken="Từ chối đăng nhập",
    )

    extra_actions = []
    if user is not None and assessment.should_lock_account and not user.is_locked(now):
        minutes = prevention.lock_account(user, now, policy)
        extra_actions.append(f"Khoá tài khoản {minutes} phút")
        audit_log.log_event(
            EventType.ACCOUNT_LOCKED, severity=Severity.HIGH, ip=ip, user=user,
            risk_score=assessment.risk_score, attack_type=assessment.primary_attack,
            description=(f"Tài khoản {user.username} bị khoá tạm thời sau "
                         f"{assessment.stats.username_failures} lần sai mật khẩu"),
            action_taken=f"Khoá tài khoản {minutes} phút (lần khoá thứ {user.lock_count})",
        )
    db.session.commit()                      # giải phóng khoá dòng user
    prevention.respond(assessment, ip=ip, username=username, now=now, extra_actions=extra_actions)
    return LoginResult(False, message=GENERIC_FAILURE, status_code=401,
                       show_captcha=prevention.captcha_required(ip, username, now, policy) or bool(extra_actions))


def register_user(username, email, password):
    """Tạo tài khoản mới (role user). Trả về (user, None) hoặc (None, thông báo lỗi)."""
    username = normalize_username(username)
    email = (email or "").strip().lower()
    exists = db.session.scalar(select(User.id).where(or_(User.username == username, User.email == email)))
    if exists:
        return None, REGISTER_CONFLICT
    user = User(username=username, email=email, password_hash=hash_password(password), role=Role.USER)
    db.session.add(user)
    try:
        db.session.flush()
        audit_log.log_event(EventType.USER_REGISTERED, severity=Severity.INFO, user=user,
                            description=f"Tài khoản mới: {username}", action_taken="Tạo tài khoản")
        db.session.commit()
    except IntegrityError:                   # 2 request đăng ký cùng lúc cùng username/email
        db.session.rollback()
        return None, REGISTER_CONFLICT
    return user, None
