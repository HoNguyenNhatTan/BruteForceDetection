"""Route xác thực. Logic nghiệp vụ nằm ở app/auth/service.py."""

from flask import (current_app, flash, make_response, redirect, render_template, request, session,
                   url_for)
from flask_login import current_user, login_required, login_user, logout_user

from app import timeutil
from app.auth import bp
from app.auth.forms import LoginForm, RegisterForm
from app.auth.service import normalize_username, process_login, register_user
from app.extensions import db, limiter
from app.models import AttemptStatus, EventType, FailureReason, Severity
from app.security import audit_log, captcha, prevention
from app.security.network import get_client_ip
from app.security.session_guard import bind_session


def safe_next_url(target):
    """Chỉ chấp nhận đường dẫn nội bộ (bắt đầu bằng 1 dấu '/') -> chống Open Redirect."""
    if target and target.startswith("/") and not target.startswith("//") and "\\" not in target:
        return target
    return None


def home_for(user):
    return url_for("admin.dashboard") if user.is_admin else url_for("main.dashboard")


@bp.before_request
def reject_blocked_ip():
    """IP đang bị chặn không được dùng trang đăng nhập / đăng ký."""
    if request.endpoint not in ("auth.login", "auth.register"):
        return None
    ip = get_client_ip()
    entry = prevention.get_active_block(ip)
    if entry is None:
        return None
    if request.method == "POST" and request.endpoint == "auth.login":
        audit_log.record_attempt(normalize_username(request.form.get("username")), AttemptStatus.BLOCKED,
                                 failure_reason=FailureReason.IP_BLOCKED, ip=ip)
        db.session.commit()
    return render_template("auth/blocked.html", entry=entry, ip=ip), 403


@bp.route("/login", methods=["GET", "POST"])
@limiter.limit(lambda: current_app.config["LOGIN_RATE_LIMIT"], methods=["POST"])
def login():
    if current_user.is_authenticated:
        return redirect(home_for(current_user))

    form = LoginForm()
    ip = get_client_ip()
    next_url = safe_next_url(request.args.get("next"))
    policy = current_app.config["SECURITY_POLICY"]
    show_captcha = prevention.captcha_required(ip, None, timeutil.utcnow(), policy)
    status_code = 200

    if form.validate_on_submit():
        result = process_login(form.username.data, form.password.data, form.captcha.data, ip)
        if result.ok:
            session.clear()                       # chống Session Fixation: bỏ mọi dữ liệu phiên cũ
            login_user(result.user, remember=form.remember.data)
            session.permanent = True              # áp dụng PERMANENT_SESSION_LIFETIME (30 phút)
            bind_session()                        # gắn phiên với IP + User-Agent (chống Session Hijacking)
            flash(f"Xin chào {result.user.username}! Đăng nhập thành công.", "success")
            return redirect(next_url or home_for(result.user))
        flash(result.message, "danger")
        show_captcha = result.show_captcha
        status_code = result.status_code
        retry_after = result.retry_after
    else:
        retry_after = None
        if request.method == "POST":
            status_code = 400

    form.password.data = ""
    form.captcha.data = ""
    response = make_response(
        render_template("auth/login.html", form=form, show_captcha=show_captcha, next_url=next_url),
        status_code,
    )
    if retry_after:
        response.headers["Retry-After"] = str(retry_after)
    return response


@bp.route("/captcha.png")
@limiter.limit(lambda: current_app.config["CAPTCHA_RATE_LIMIT"])
def captcha_image():
    response = make_response(captcha.new_challenge_png())
    response.headers["Content-Type"] = "image/png"
    response.headers["Cache-Control"] = "no-store"
    return response


@bp.route("/register", methods=["GET", "POST"])
@limiter.limit(lambda: current_app.config["REGISTER_RATE_LIMIT"], methods=["POST"])
def register():
    if current_user.is_authenticated:
        return redirect(home_for(current_user))
    form = RegisterForm()
    if form.validate_on_submit():
        user, error = register_user(form.username.data, form.email.data, form.password.data)
        if user is not None:
            flash("Đăng ký thành công. Bạn có thể đăng nhập ngay bây giờ.", "success")
            return redirect(url_for("auth.login"))
        flash(error, "danger")
    status = 400 if request.method == "POST" else 200
    return render_template("auth/register.html", form=form), status


@bp.route("/logout", methods=["POST"])     # chỉ POST + CSRF: trang khác không thể ép người dùng đăng xuất
@login_required
def logout():
    audit_log.log_event(EventType.LOGOUT, severity=Severity.INFO, user=current_user,
                        description="Người dùng đăng xuất", action_taken="Huỷ phiên đăng nhập")
    db.session.commit()
    logout_user()
    session.clear()
    flash("Bạn đã đăng xuất.", "info")
    return redirect(url_for("auth.login"))
