"""Trang của người dùng: User Dashboard và Account Profile (đổi mật khẩu)."""

from datetime import timedelta

from flask import current_app, flash, redirect, render_template, url_for
from flask_login import current_user, login_required, login_user
from sqlalchemy import func, or_, select

from app import timeutil
from app.auth.forms import ChangePasswordForm
from app.extensions import db, limiter
from app.models import AttemptStatus, EventType, LoginAttempt, Severity
from app.main import bp
from app.security import audit_log
from app.security.passwords import hash_password, verify_password


def _own_attempts():
    """Các lần đăng nhập nhắm vào tài khoản hiện tại (kể cả lần nhập sai mật khẩu)."""
    return or_(LoginAttempt.user_id == current_user.id, LoginAttempt.username == current_user.username)


@bp.route("/")
def index():
    if current_user.is_authenticated:
        return redirect(url_for("admin.dashboard" if current_user.is_admin else "main.dashboard"))
    return redirect(url_for("auth.login"))


@bp.route("/dashboard")
@login_required
def dashboard():
    now = timeutil.utcnow()
    since = now - timedelta(hours=24)
    recent = db.session.scalars(
        select(LoginAttempt).where(_own_attempts()).order_by(LoginAttempt.attempted_at.desc()).limit(10)
    ).all()
    failed_24h = db.session.scalar(
        select(func.count(LoginAttempt.id)).where(_own_attempts())
        .where(LoginAttempt.status != AttemptStatus.SUCCESS).where(LoginAttempt.attempted_at >= since)
    ) or 0
    success_logins = db.session.scalars(
        select(LoginAttempt).where(LoginAttempt.user_id == current_user.id)
        .where(LoginAttempt.status == AttemptStatus.SUCCESS)
        .order_by(LoginAttempt.attempted_at.desc()).limit(2)
    ).all()
    previous_login = success_logins[1] if len(success_logins) > 1 else None
    distinct_ips = db.session.scalar(
        select(func.count(func.distinct(LoginAttempt.source_ip))).where(_own_attempts())
        .where(LoginAttempt.status != AttemptStatus.SUCCESS).where(LoginAttempt.attempted_at >= since)
    ) or 0
    return render_template(
        "main/dashboard.html", recent=recent, failed_24h=failed_24h,
        previous_login=previous_login, distinct_ips=distinct_ips,
    )


@bp.route("/profile", methods=["GET", "POST"])
@login_required
@limiter.limit(lambda: current_app.config["PASSWORD_CHANGE_RATE_LIMIT"], methods=["POST"])
def profile():
    form = ChangePasswordForm()
    if form.validate_on_submit():
        if not verify_password(current_user, form.current_password.data):
            audit_log.log_event(EventType.LOGIN_FAILED, severity=Severity.MEDIUM, user=current_user,
                                description="Nhập sai mật khẩu hiện tại khi đổi mật khẩu",
                                action_taken="Từ chối đổi mật khẩu")
            db.session.commit()
            flash("Mật khẩu hiện tại không đúng.", "danger")
        else:
            user = current_user._get_current_object()
            user.password_hash = hash_password(form.new_password.data)
            user.session_version += 1            # vô hiệu hoá mọi phiên đăng nhập khác
            audit_log.log_event(EventType.PASSWORD_CHANGED, severity=Severity.INFO, user=user,
                                description="Người dùng đổi mật khẩu",
                                action_taken="Thu hồi các phiên đăng nhập khác")
            db.session.commit()
            login_user(user)                     # cấp lại phiên hiện tại với session_version mới
            flash("Đổi mật khẩu thành công. Các phiên đăng nhập khác đã bị đăng xuất.", "success")
            return redirect(url_for("main.profile"))
    return render_template("main/profile.html", form=form)
