"""Brute Force Detection Engine.

Không dựa vào MỘT ngưỡng cố định: engine thu thập nhiều chỉ số (tần suất theo IP, tốc độ,
số tài khoản khác nhau bị thử từ một IP, số lần sai trên một tài khoản, số IP khác nhau cùng
nhắm vào một tài khoản), rồi cộng điểm rủi ro 0-100 và phân loại kiểu tấn công.

Tách làm 2 bước để dễ kiểm thử:
    collect_stats()  -> truy vấn DB, trả về AttemptStats (số liệu thô)
    evaluate()       -> hàm THUẦN (không đụng DB): số liệu + chính sách -> Assessment
"""

from dataclasses import dataclass, field
from datetime import timedelta

from flask import current_app
from sqlalchemy import func, or_, select

from app import timeutil
from app.extensions import db
from app.models import AttemptStatus, FailureReason, LoginAttempt, Severity

# Các trạng thái được tính là "hành vi thất bại" của một IP (sai mật khẩu, sai CAPTCHA,
# cố gửi khi đang bị khoá/throttle...). Lần bị chặn vì IP ĐÃ bị chặn thì không tính thêm.
_IP_FAILURE_STATUSES = (AttemptStatus.FAILED, AttemptStatus.BLOCKED)


class AttackType:
    BRUTE_FORCE = "BRUTE_FORCE"                          # 1 tài khoản, nhiều mật khẩu
    PASSWORD_SPRAYING = "PASSWORD_SPRAYING"              # 1 IP, nhiều tài khoản
    DISTRIBUTED_BRUTE_FORCE = "DISTRIBUTED_BRUTE_FORCE"  # nhiều IP, 1 tài khoản
    AUTOMATED = "AUTOMATED_ATTACK"                       # tốc độ vượt khả năng con người


@dataclass(frozen=True)
class AttemptStats:
    ip_failures_short: int = 0          # trong cửa sổ "đáng ngờ"
    ip_failures_watch: int = 0          # trong cửa sổ "theo dõi"
    ip_failures_block: int = 0          # trong cửa sổ "chặn"
    ip_failures_last_minute: int = 0    # tốc độ
    ip_distinct_usernames: int = 0      # số username khác nhau IP này đã thử sai
    username_failures: int = 0          # số lần SAI MẬT KHẨU trên username này
    username_distinct_ips: int = 0      # số IP khác nhau thử sai username này


@dataclass
class Assessment:
    risk_score: int
    level: str
    stats: AttemptStats
    attack_types: list = field(default_factory=list)
    reasons: list = field(default_factory=list)
    is_suspicious: bool = False
    should_watch_ip: bool = False
    should_block_ip: bool = False
    should_lock_account: bool = False

    @property
    def primary_attack(self):
        return self.attack_types[0] if self.attack_types else None


def _count(query):
    return db.session.scalar(query) or 0


def collect_stats(ip, username, now, policy):
    """Truy vấn login_attempts để lấy các chỉ số cho một cặp (IP, username)."""
    def since(minutes):
        return now - timedelta(minutes=minutes)

    ip_fail = (
        select(func.count(LoginAttempt.id))
        .where(LoginAttempt.source_ip == ip)
        .where(LoginAttempt.status.in_(_IP_FAILURE_STATUSES))
        .where(or_(LoginAttempt.failure_reason.is_(None),
                   LoginAttempt.failure_reason != FailureReason.IP_BLOCKED))
    )
    stats = {
        "ip_failures_short": _count(ip_fail.where(LoginAttempt.attempted_at >= since(policy.ip_suspicious_window_minutes))),
        "ip_failures_watch": _count(ip_fail.where(LoginAttempt.attempted_at >= since(policy.ip_watch_window_minutes))),
        "ip_failures_block": _count(ip_fail.where(LoginAttempt.attempted_at >= since(policy.ip_block_window_minutes))),
        "ip_failures_last_minute": _count(ip_fail.where(LoginAttempt.attempted_at >= since(1))),
        "ip_distinct_usernames": _count(
            select(func.count(func.distinct(LoginAttempt.username)))
            .where(LoginAttempt.source_ip == ip)
            .where(LoginAttempt.status == AttemptStatus.FAILED)
            .where(LoginAttempt.attempted_at >= since(policy.ip_distinct_users_window_minutes))
        ),
    }
    if username:
        wrong_password = (
            select(func.count(LoginAttempt.id))
            .where(LoginAttempt.username == username)
            .where(LoginAttempt.failure_reason == FailureReason.INVALID_CREDENTIALS)
            .where(LoginAttempt.attempted_at >= since(policy.account_fail_window_minutes))
        )
        stats["username_failures"] = _count(wrong_password)
        stats["username_distinct_ips"] = _count(
            select(func.count(func.distinct(LoginAttempt.source_ip)))
            .where(LoginAttempt.username == username)
            .where(LoginAttempt.failure_reason == FailureReason.INVALID_CREDENTIALS)
            .where(LoginAttempt.attempted_at >= since(policy.account_fail_window_minutes))
        )
    return AttemptStats(**stats)


def risk_level(score, policy):
    if score >= policy.risk_critical:
        return Severity.CRITICAL
    if score >= policy.risk_high:
        return Severity.HIGH
    if score >= policy.risk_suspicious:
        return Severity.MEDIUM
    return Severity.LOW


def evaluate(stats, policy):
    """Chấm điểm rủi ro (0-100) và phân loại tấn công từ số liệu thô. Không truy cập DB."""
    score = 0
    reasons = []
    attack_types = []

    # 1) Tần suất thất bại theo IP (tối đa 30 điểm)
    score += min(30, stats.ip_failures_watch * 3)
    if stats.ip_failures_short >= policy.ip_suspicious_threshold:
        reasons.append(
            f"{stats.ip_failures_short} lần thất bại từ IP trong {policy.ip_suspicious_window_minutes} phút"
        )

    # 2) Tốc độ: nhiều lần/phút -> gần như chắc chắn là công cụ tự động (+20)
    if stats.ip_failures_last_minute >= policy.velocity_per_minute:
        score += 20
        attack_types.append(AttackType.AUTOMATED)
        reasons.append(f"{stats.ip_failures_last_minute} lần thất bại trong 1 phút (tốc độ bất thường)")

    # 3) Một IP thử nhiều tài khoản khác nhau -> Password Spraying / Credential Stuffing (+30)
    if stats.ip_distinct_usernames >= policy.ip_distinct_users_threshold:
        score += 30
        attack_types.insert(0, AttackType.PASSWORD_SPRAYING)
        reasons.append(f"IP đã thử {stats.ip_distinct_usernames} tài khoản khác nhau")
    elif stats.ip_distinct_usernames > 1:
        score += (stats.ip_distinct_usernames - 1) * 5

    # 4) Một tài khoản bị đoán mật khẩu nhiều lần (tối đa 25 điểm)
    score += min(25, stats.username_failures * 5)
    if stats.username_failures >= policy.account_fail_threshold:
        attack_types.insert(0, AttackType.BRUTE_FORCE)
        reasons.append(
            f"Tài khoản bị nhập sai {stats.username_failures} lần trong {policy.account_fail_window_minutes} phút"
        )

    # 5) Nhiều IP cùng nhắm vào một tài khoản -> tấn công phân tán (+15)
    if stats.username_distinct_ips >= 3 and stats.username_failures >= policy.account_fail_threshold:
        score += 15
        attack_types.insert(0, AttackType.DISTRIBUTED_BRUTE_FORCE)
        reasons.append(f"{stats.username_distinct_ips} IP khác nhau cùng thử tài khoản")

    score = min(100, score)
    return Assessment(
        risk_score=score,
        level=risk_level(score, policy),
        stats=stats,
        attack_types=attack_types,
        reasons=reasons,
        is_suspicious=(stats.ip_failures_short >= policy.ip_suspicious_threshold
                       or score >= policy.risk_suspicious),
        should_watch_ip=(stats.ip_failures_watch >= policy.ip_watch_threshold
                         or score >= policy.risk_high),
        should_block_ip=(stats.ip_failures_block >= policy.ip_block_threshold
                         or score >= policy.risk_critical),
        should_lock_account=stats.username_failures >= policy.account_fail_threshold,
    )


def assess(ip, username, now=None, policy=None):
    """Thu thập số liệu + đánh giá cho request hiện tại."""
    now = now or timeutil.utcnow()
    policy = policy or current_app.config["SECURITY_POLICY"]
    return evaluate(collect_stats(ip, username, now, policy), policy)
