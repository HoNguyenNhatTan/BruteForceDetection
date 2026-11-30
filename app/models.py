"""Mô hình dữ liệu (SQLAlchemy ORM) - database ``bruteforce_db``.

Quan hệ:
    users 1 ── N login_attempts   (login_attempts.user_id NULL khi username không tồn tại)
    users 1 ── N security_logs    (security_logs.user_id NULL với sự kiện không gắn user)
    users 1 ── N blocked_ips      (blocked_by_id / unblocked_by_id = admin thao tác; NULL = hệ thống)

Toàn bộ thời gian lưu theo UTC. Mọi truy vấn đi qua ORM với tham số ràng buộc (bound
parameters) -> không ghép chuỗi SQL từ dữ liệu người dùng -> chống SQL Injection.
"""

import uuid

from flask_login import UserMixin

from app import timeutil
from app.extensions import db

# BIGINT cho bảng tăng nhanh; SQLite (dùng khi test) chỉ tự tăng với INTEGER.
BigId = db.BigInteger().with_variant(db.Integer(), "sqlite")


def _now():
    return timeutil.utcnow()


# ---------------------------------------------------------------------------
# Hằng số giá trị cột (dùng chung toàn dự án, tránh "magic string")
# ---------------------------------------------------------------------------
class Role:
    USER = "user"
    ADMIN = "admin"
    ALL = (USER, ADMIN)


class AttemptStatus:
    SUCCESS = "SUCCESS"
    FAILED = "FAILED"      # sai thông tin đăng nhập / sai CAPTCHA
    BLOCKED = "BLOCKED"    # bị chặn trước khi kiểm tra mật khẩu (IP bị chặn, khoá, throttle...)
    ALL = (SUCCESS, FAILED, BLOCKED)


class FailureReason:
    INVALID_CREDENTIALS = "INVALID_CREDENTIALS"
    ACCOUNT_LOCKED = "ACCOUNT_LOCKED"
    ACCOUNT_DISABLED = "ACCOUNT_DISABLED"
    IP_BLOCKED = "IP_BLOCKED"
    THROTTLED = "THROTTLED"
    CAPTCHA_REQUIRED = "CAPTCHA_REQUIRED"
    CAPTCHA_FAILED = "CAPTCHA_FAILED"
    RATE_LIMITED = "RATE_LIMITED"


class BlockStatus:
    ACTIVE = "ACTIVE"
    EXPIRED = "EXPIRED"
    REMOVED = "REMOVED"


class Severity:
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"
    ORDER = (INFO, LOW, MEDIUM, HIGH, CRITICAL)


class EventType:
    LOGIN_SUCCESS = "LOGIN_SUCCESS"
    LOGIN_FAILED = "LOGIN_FAILED"
    LOGIN_BLOCKED = "LOGIN_BLOCKED"
    SUSPICIOUS_LOGIN = "SUSPICIOUS_LOGIN"
    BRUTE_FORCE_DETECTED = "BRUTE_FORCE_DETECTED"
    PASSWORD_SPRAYING_DETECTED = "PASSWORD_SPRAYING_DETECTED"
    DISTRIBUTED_ATTACK_DETECTED = "DISTRIBUTED_ATTACK_DETECTED"
    AUTOMATED_ATTACK_DETECTED = "AUTOMATED_ATTACK_DETECTED"
    IP_WATCHLISTED = "IP_WATCHLISTED"
    ACCOUNT_LOCKED = "ACCOUNT_LOCKED"
    ACCOUNT_UNLOCKED = "ACCOUNT_UNLOCKED"
    IP_BLOCKED = "IP_BLOCKED"
    IP_UNBLOCKED = "IP_UNBLOCKED"
    IP_BLOCK_EXPIRED = "IP_BLOCK_EXPIRED"
    CAPTCHA_FAILED = "CAPTCHA_FAILED"
    RATE_LIMITED = "RATE_LIMITED"
    CSRF_VIOLATION = "CSRF_VIOLATION"
    ACCESS_DENIED = "ACCESS_DENIED"
    USER_REGISTERED = "USER_REGISTERED"
    PASSWORD_CHANGED = "PASSWORD_CHANGED"
    LOGOUT = "LOGOUT"
    USER_DISABLED = "USER_DISABLED"
    USER_ENABLED = "USER_ENABLED"
    ROLE_CHANGED = "ROLE_CHANGED"
    SESSIONS_REVOKED = "SESSIONS_REVOKED"
    SESSION_ANOMALY = "SESSION_ANOMALY"

    # Nhóm sự kiện được tính là "tấn công đã phát hiện" trên Dashboard
    ATTACKS = (
        BRUTE_FORCE_DETECTED, PASSWORD_SPRAYING_DETECTED,
        DISTRIBUTED_ATTACK_DETECTED, AUTOMATED_ATTACK_DETECTED,
    )


# ---------------------------------------------------------------------------
# Bảng
# ---------------------------------------------------------------------------
class User(UserMixin, db.Model):
    __tablename__ = "users"
    __table_args__ = (
        db.CheckConstraint("role IN ('user', 'admin')", name="ck_users_role"),
        db.CheckConstraint("failed_attempts >= 0", name="ck_users_failed_attempts"),
        {"mysql_engine": "InnoDB", "mysql_charset": "utf8mb4"},
    )

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(32), nullable=False, unique=True)      # luôn lưu chữ thường
    email = db.Column(db.String(120), nullable=False, unique=True)
    password_hash = db.Column(db.String(128), nullable=False)             # bcrypt, không bao giờ lưu plaintext
    role = db.Column(db.String(10), nullable=False, default=Role.USER, index=True)
    active = db.Column("is_active", db.Boolean, nullable=False, default=True)
    failed_attempts = db.Column(db.Integer, nullable=False, default=0)    # số lần sai liên tiếp
    lock_count = db.Column(db.Integer, nullable=False, default=0)         # số lần đã bị khoá (khoá lũy tiến)
    locked_until = db.Column(db.DateTime, nullable=True, index=True)
    session_version = db.Column(db.Integer, nullable=False, default=1)    # tăng lên -> mọi phiên cũ mất hiệu lực
    last_login_at = db.Column(db.DateTime, nullable=True)
    last_login_ip = db.Column(db.String(45), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=_now)
    updated_at = db.Column(db.DateTime, nullable=False, default=_now, onupdate=_now)

    @property
    def is_active(self):              # Flask-Login từ chối đăng nhập user bị vô hiệu hoá
        return bool(self.active)

    @property
    def is_admin(self):
        return self.role == Role.ADMIN

    def get_id(self):
        # "id.version": khi session_version tăng (đổi mật khẩu, admin thu hồi phiên),
        # cookie cũ không còn khớp -> bị đăng xuất. Chống Session Hijacking kéo dài.
        return f"{self.id}.{self.session_version}"

    def is_locked(self, now=None):
        now = now or timeutil.utcnow()
        return self.locked_until is not None and self.locked_until > now

    def __repr__(self):
        return f"<User {self.username} ({self.role})>"


class LoginAttempt(db.Model):
    __tablename__ = "login_attempts"
    __table_args__ = (
        db.Index("ix_login_attempts_ip_time", "source_ip", "attempted_at"),
        db.Index("ix_login_attempts_username_time", "username", "attempted_at"),
        db.Index("ix_login_attempts_status_time", "status", "attempted_at"),
        db.CheckConstraint("status IN ('SUCCESS', 'FAILED', 'BLOCKED')", name="ck_login_attempts_status"),
        {"mysql_engine": "InnoDB", "mysql_charset": "utf8mb4"},
    )

    id = db.Column(BigId, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    username = db.Column(db.String(64), nullable=False)        # username người dùng NHẬP (có thể không tồn tại)
    source_ip = db.Column(db.String(45), nullable=False)       # đủ dài cho IPv6
    user_agent = db.Column(db.String(255), nullable=True)
    status = db.Column(db.String(10), nullable=False)
    failure_reason = db.Column(db.String(32), nullable=True)
    risk_score = db.Column(db.SmallInteger, nullable=False, default=0)
    attempted_at = db.Column(db.DateTime, nullable=False, default=_now)

    user = db.relationship("User")


class SecurityLog(db.Model):
    __tablename__ = "security_logs"
    __table_args__ = (
        db.Index("ix_security_logs_type_time", "event_type", "created_at"),
        db.Index("ix_security_logs_ip_time", "source_ip", "created_at"),
        db.Index("ix_security_logs_severity_time", "severity", "created_at"),
        {"mysql_engine": "InnoDB", "mysql_charset": "utf8mb4"},
    )

    id = db.Column(BigId, primary_key=True)
    event_id = db.Column(db.String(32), nullable=False, unique=True, default=lambda: uuid.uuid4().hex)
    event_type = db.Column(db.String(40), nullable=False)
    severity = db.Column(db.String(10), nullable=False, default=Severity.INFO)
    source_ip = db.Column(db.String(45), nullable=True)
    username = db.Column(db.String(64), nullable=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    user_agent = db.Column(db.String(255), nullable=True)
    risk_score = db.Column(db.SmallInteger, nullable=False, default=0)
    attack_type = db.Column(db.String(40), nullable=True)
    description = db.Column(db.String(500), nullable=False, default="")
    action_taken = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=_now, index=True)

    user = db.relationship("User")


class BlockedIP(db.Model):
    __tablename__ = "blocked_ips"
    __table_args__ = (
        db.Index("ix_blocked_ips_status_expires", "status", "expires_at"),
        db.CheckConstraint("status IN ('ACTIVE', 'EXPIRED', 'REMOVED')", name="ck_blocked_ips_status"),
        {"mysql_engine": "InnoDB", "mysql_charset": "utf8mb4"},
    )

    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(45), nullable=False, unique=True)    # 1 dòng / IP, chặn lại thì cập nhật
    reason = db.Column(db.String(255), nullable=False, default="")
    status = db.Column(db.String(10), nullable=False, default=BlockStatus.ACTIVE)
    blocked_at = db.Column(db.DateTime, nullable=False, default=_now)
    expires_at = db.Column(db.DateTime, nullable=True)                    # NULL = chặn vĩnh viễn (chỉ admin)
    block_count = db.Column(db.Integer, nullable=False, default=1)
    blocked_by_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    unblocked_at = db.Column(db.DateTime, nullable=True)
    unblocked_by_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True)

    blocked_by = db.relationship("User", foreign_keys=[blocked_by_id])
    unblocked_by = db.relationship("User", foreign_keys=[unblocked_by_id])

    def is_active(self, now=None):
        now = now or timeutil.utcnow()
        return self.status == BlockStatus.ACTIVE and (self.expires_at is None or self.expires_at > now)
