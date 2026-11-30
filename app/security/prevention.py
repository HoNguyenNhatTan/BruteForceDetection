"""Brute Force Prevention Engine.

Các lớp phòng thủ (từ nhẹ đến nặng):
    1. Rate Limiting theo IP (Flask-Limiter, gắn trên route)
    2. Progressive Delay theo IP: sau N lần sai, mỗi lần sai tiếp theo phải đợi 1s, 2s, 4s...
       Thực hiện bằng cách TỪ CHỐI request đến sớm (HTTP 429 + Retry-After) chứ KHÔNG
       sleep() trên server -> kẻ tấn công không thể giữ chiếm worker gây DoS.
    3. CAPTCHA khi IP hoặc tài khoản có dấu hiệu rủi ro
    4. Khoá tài khoản tạm thời, lũy tiến (5 -> 10 -> 20... phút), tự hết hạn
    5. Chặn IP tạm thời, tự hết hạn; admin có thể gỡ chặn / chặn thủ công

Chống DoS người dùng hợp lệ (kẻ tấn công cố tình nhập sai để khoá tài khoản nạn nhân):
    * Khoá chỉ là TẠM THỜI và tự hết hạn.
    * Lần thử trong lúc đang bị khoá KHÔNG kéo dài thời gian khoá.
    * IP "quen" của user (đã đăng nhập thành công trong N ngày) vẫn được đăng nhập khi tài
      khoản bị khoá, chỉ cần giải CAPTCHA. Kẻ tấn công ở IP khác không hưởng ngoại lệ này.
    * Delay lũy tiến tính theo IP của kẻ tấn công, không theo tài khoản nạn nhân.
"""

from datetime import timedelta

from flask import current_app
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError

from app import timeutil
from app.extensions import db
from app.models import (
    AttemptStatus, BlockedIP, BlockStatus, EventType, FailureReason, LoginAttempt, Severity,
)
from app.security import audit_log
from app.security.detection import AttackType
from app.security.network import ip_in_networks

ATTACK_EVENTS = {
    AttackType.BRUTE_FORCE: EventType.BRUTE_FORCE_DETECTED,
    AttackType.PASSWORD_SPRAYING: EventType.PASSWORD_SPRAYING_DETECTED,
    AttackType.DISTRIBUTED_BRUTE_FORCE: EventType.DISTRIBUTED_ATTACK_DETECTED,
    AttackType.AUTOMATED: EventType.AUTOMATED_ATTACK_DETECTED,
}


def current_policy():
    return current_app.config["SECURITY_POLICY"]


def is_allowlisted(ip):
    return ip_in_networks(ip, current_app.config.get("IP_ALLOWLIST", ()))


# ---------------------------------------------------------------------------
# Chặn IP
# ---------------------------------------------------------------------------
def get_active_block(ip, now=None):
    """Trả về bản ghi chặn còn hiệu lực của IP, hoặc None. Tự đánh dấu EXPIRED khi hết hạn."""
    now = now or timeutil.utcnow()
    entry = db.session.scalar(select(BlockedIP).where(BlockedIP.ip_address == ip))
    if entry is None or entry.status != BlockStatus.ACTIVE:
        return None
    if entry.expires_at is not None and entry.expires_at <= now:
        entry.status = BlockStatus.EXPIRED
        audit_log.log_event(
            EventType.IP_BLOCK_EXPIRED, severity=Severity.INFO, ip=ip,
            description=f"Lệnh chặn IP {ip} đã hết hạn", action_taken="Tự động gỡ chặn",
        )
        db.session.commit()
        return None
    return entry


def block_ip(ip, *, reason, minutes=None, admin=None, risk_score=0, now=None):
    """Chặn IP trong ``minutes`` phút (None = vĩnh viễn, chỉ dành cho admin). Có commit."""
    now = now or timeutil.utcnow()
    for _ in range(2):   # thử lại 1 lần nếu 2 request cùng chèn IP này (UNIQUE ip_address)
        entry = db.session.scalar(select(BlockedIP).where(BlockedIP.ip_address == ip))
        if entry is None:
            entry = BlockedIP(ip_address=ip, block_count=0)
            db.session.add(entry)
        entry.status = BlockStatus.ACTIVE
        entry.reason = audit_log.clean(reason, 255) or ""
        entry.blocked_at = now
        entry.expires_at = now + timedelta(minutes=minutes) if minutes else None
        entry.block_count = (entry.block_count or 0) + 1
        entry.blocked_by_id = admin.id if admin is not None else None
        entry.unblocked_at = None
        entry.unblocked_by_id = None
        duration = f"{minutes} phút" if minutes else "vĩnh viễn"
        actor = f"Admin {admin.username}" if admin is not None else "Hệ thống"
        audit_log.log_event(
            EventType.IP_BLOCKED,
            severity=Severity.MEDIUM if admin is not None else Severity.HIGH,
            ip=ip, risk_score=risk_score,
            description=f"{actor} chặn IP {ip}: {reason}",
            action_taken=f"Chặn IP {duration}",
        )
        try:
            db.session.commit()
            return entry
        except IntegrityError:
            db.session.rollback()
    return db.session.scalar(select(BlockedIP).where(BlockedIP.ip_address == ip))


def unblock_ip(entry, admin, now=None):
    now = now or timeutil.utcnow()
    entry.status = BlockStatus.REMOVED
    entry.unblocked_at = now
    entry.unblocked_by_id = admin.id if admin is not None else None
    actor = f"Admin {admin.username}" if admin is not None else "Lệnh CLI"
    audit_log.log_event(
        EventType.IP_UNBLOCKED, severity=Severity.INFO, ip=entry.ip_address,
        description=f"{actor} gỡ chặn IP {entry.ip_address}", action_taken="Gỡ chặn thủ công",
    )
    db.session.commit()


# ---------------------------------------------------------------------------
# Khoá tài khoản
# ---------------------------------------------------------------------------
def lock_account(user, now, policy):
    """Khoá lũy tiến: lần 1 = base, lần 2 = base*2, ... tối đa account_lock_max_minutes."""
    minutes = min(policy.account_lock_minutes * (2 ** min(user.lock_count, 16)),
                  policy.account_lock_max_minutes)
    user.locked_until = now + timedelta(minutes=minutes)
    user.lock_count += 1
    return minutes


def unlock_account(user, admin=None):
    user.locked_until = None
    user.failed_attempts = 0
    user.lock_count = 0
    actor = f"Admin {admin.username}" if admin is not None else "Lệnh CLI"
    audit_log.log_event(
        EventType.ACCOUNT_UNLOCKED, severity=Severity.INFO, user=user,
        description=f"{actor} mở khoá tài khoản {user.username}", action_taken="Mở khoá thủ công",
    )
    db.session.commit()


def username_failures(username, now, policy):
    """Số lần SAI MẬT KHẨU trên username trong cửa sổ khoá tài khoản."""
    since = now - timedelta(minutes=policy.account_fail_window_minutes)
    return db.session.scalar(
        select(func.count(LoginAttempt.id))
        .where(LoginAttempt.username == username)
        .where(LoginAttempt.failure_reason == FailureReason.INVALID_CREDENTIALS)
        .where(LoginAttempt.attempted_at >= since)
    ) or 0


def is_username_locked(username, user, now, policy):
    """Tài khoản có đang bị khoá không.

    Với username KHÔNG tồn tại, hệ thống mô phỏng "khoá ảo" theo cùng ngưỡng -> phản hồi giống
    hệt tài khoản thật, kẻ tấn công không phân biệt được (chống Account Enumeration).
    """
    if user is not None:
        return user.is_locked(now)
    if not username:
        return False
    return username_failures(username, now, policy) >= policy.account_fail_threshold


def is_trusted_ip(user, ip, now, policy):
    """IP này đã từng đăng nhập thành công vào tài khoản trong trusted_ip_days ngày qua?"""
    if user is None or policy.trusted_ip_days <= 0:
        return False
    since = now - timedelta(days=policy.trusted_ip_days)
    return (db.session.scalar(
        select(func.count(LoginAttempt.id))
        .where(LoginAttempt.user_id == user.id)
        .where(LoginAttempt.source_ip == ip)
        .where(LoginAttempt.status == AttemptStatus.SUCCESS)
        .where(LoginAttempt.attempted_at >= since)
    ) or 0) > 0


# ---------------------------------------------------------------------------
# Progressive delay & CAPTCHA
# ---------------------------------------------------------------------------
def progressive_delay(failures, policy):
    """Số giây phải chờ sau ``failures`` lần sai: 0, ..., base, 2*base, 4*base ... <= max."""
    if failures < policy.delay_after_failures:
        return 0.0
    exponent = min(failures - policy.delay_after_failures, 20)
    return min(policy.delay_max_seconds, policy.delay_base_seconds * (2 ** exponent))


def throttle_remaining(ip, now, policy):
    """Số giây IP còn phải chờ trước khi được thử mật khẩu tiếp (0 = được phép)."""
    since = now - timedelta(minutes=policy.account_fail_window_minutes)
    failures, last_failure = db.session.execute(
        select(func.count(LoginAttempt.id), func.max(LoginAttempt.attempted_at))
        .where(LoginAttempt.source_ip == ip)
        .where(LoginAttempt.failure_reason == FailureReason.INVALID_CREDENTIALS)
        .where(LoginAttempt.attempted_at >= since)
    ).one()
    delay = progressive_delay(failures or 0, policy)
    if not delay or last_failure is None:
        return 0.0
    return max(0.0, (last_failure + timedelta(seconds=delay) - now).total_seconds())


def ip_failures(ip, now, minutes):
    since = now - timedelta(minutes=minutes)
    return db.session.scalar(
        select(func.count(LoginAttempt.id))
        .where(LoginAttempt.source_ip == ip)
        .where(LoginAttempt.status.in_((AttemptStatus.FAILED, AttemptStatus.BLOCKED)))
        .where(or_(LoginAttempt.failure_reason.is_(None),
                   LoginAttempt.failure_reason != FailureReason.IP_BLOCKED))
        .where(LoginAttempt.attempted_at >= since)
    ) or 0


def captcha_required(ip, username, now, policy):
    """Bắt CAPTCHA khi IP hoặc tài khoản đã thất bại >= captcha_after_failures lần."""
    if ip_failures(ip, now, policy.ip_watch_window_minutes) >= policy.captcha_after_failures:
        return True
    return bool(username) and username_failures(username, now, policy) >= policy.captcha_after_failures


# ---------------------------------------------------------------------------
# Phản ứng với kết quả của Detection Engine
# ---------------------------------------------------------------------------
def respond(assessment, *, ip, username=None, now=None, extra_actions=()):
    """Ghi sự kiện phát hiện và áp dụng biện pháp ngăn chặn. Trả về danh sách hành động."""
    now = now or timeutil.utcnow()
    policy = current_policy()
    actions = list(extra_actions)
    window = policy.ip_watch_window_minutes

    if assessment.should_block_ip:
        if is_allowlisted(ip):
            actions.append("IP thuộc allowlist - không tự động chặn")
        elif get_active_block(ip, now) is None:
            block_ip(ip, reason="; ".join(assessment.reasons) or "Vượt ngưỡng rủi ro",
                     minutes=policy.ip_block_minutes, risk_score=assessment.risk_score, now=now)
            actions.append(f"Chặn IP {policy.ip_block_minutes} phút")
    if assessment.should_watch_ip:
        actions.append("Bắt buộc CAPTCHA")
    if assessment.stats.ip_failures_short >= policy.delay_after_failures:
        actions.append("Trễ lũy tiến")
    action_text = ", ".join(actions) or "Theo dõi"

    severity = Severity.CRITICAL if assessment.level == Severity.CRITICAL else Severity.HIGH
    for attack in assessment.attack_types:
        event = ATTACK_EVENTS[attack]
        per_user = attack in (AttackType.BRUTE_FORCE, AttackType.DISTRIBUTED_BRUTE_FORCE)
        if not audit_log.recently_logged(event, ip, window, username=username if per_user else None):
            audit_log.log_event(
                event, severity=severity, ip=ip, username=username,
                risk_score=assessment.risk_score, attack_type=attack,
                description="; ".join(assessment.reasons), action_taken=action_text,
            )

    if (assessment.is_suspicious and not assessment.attack_types
            and not audit_log.recently_logged(EventType.SUSPICIOUS_LOGIN, ip, policy.ip_suspicious_window_minutes)):
        audit_log.log_event(
            EventType.SUSPICIOUS_LOGIN, severity=Severity.MEDIUM, ip=ip, username=username,
            risk_score=assessment.risk_score,
            description="Hoạt động đăng nhập bất thường: " + ("; ".join(assessment.reasons) or "điểm rủi ro cao"),
            action_taken=action_text,
        )

    if assessment.should_watch_ip and not audit_log.recently_logged(EventType.IP_WATCHLISTED, ip, window):
        audit_log.log_event(
            EventType.IP_WATCHLISTED, severity=Severity.MEDIUM, ip=ip, risk_score=assessment.risk_score,
            description=f"IP {ip} được đưa vào diện theo dõi ({assessment.stats.ip_failures_watch} lần "
                        f"thất bại / {policy.ip_watch_window_minutes} phút)",
            action_taken="Bắt buộc CAPTCHA cho IP",
        )
    db.session.commit()
    return actions
