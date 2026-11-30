"""Admin Security Dashboard: thống kê, sự kiện bảo mật, lịch sử đăng nhập, giám sát IP,
quản lý IP bị chặn và quản lý người dùng."""

from datetime import timedelta

from flask import abort, current_app, flash, jsonify, redirect, render_template, request, url_for
from flask_login import current_user
from sqlalchemy import or_, select

from app import timeutil
from app.admin import bp
from app.admin import services as svc
from app.admin.forms import BlockIPForm
from app.extensions import db, login_manager
from app.models import (
    AttemptStatus, BlockedIP, BlockStatus, EventType, FailureReason, LoginAttempt, Role,
    SecurityLog, Severity, User,
)
from app.security import audit_log, prevention
from app.security.network import get_client_ip


# ---------------------------------------------------------------------------
# Phân quyền: áp dụng cho MỌI route trong blueprint -> không thể "quên" kiểm tra quyền
# ---------------------------------------------------------------------------
@bp.before_request
def require_admin():
    if not current_user.is_authenticated:
        return login_manager.unauthorized()
    if not current_user.is_admin:
        audit_log.log_event(
            EventType.ACCESS_DENIED, severity=Severity.MEDIUM, user=current_user,
            description=f"Tài khoản không có quyền admin truy cập {request.path}",
            action_taken="Trả về 403 Forbidden",
        )
        db.session.commit()
        abort(403)
    return None


@bp.context_processor
def inject_threat_level():
    return {"threat_level": svc.threat_level(timeutil.utcnow())}


def _page():
    return max(1, request.args.get("page", 1, type=int))


def _paginate(query):
    return db.paginate(query, page=_page(), per_page=current_app.config["ADMIN_PAGE_SIZE"], error_out=False)


def _filters():
    """Tham số lọc hiện tại (để giữ lại khi chuyển trang / xuất CSV)."""
    return {k: v for k, v in request.args.items() if k != "page" and v}


# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------
@bp.route("/")
def dashboard():
    now = timeutil.utcnow()
    range_key, _ = svc.parse_range(request.args.get("range"))
    data = svc.dashboard_data(now, range_key)
    recent_events = db.session.scalars(
        select(SecurityLog).order_by(SecurityLog.id.desc()).limit(10)
    ).all()
    active_attacks = db.session.scalars(
        select(SecurityLog).where(SecurityLog.event_type.in_(EventType.ATTACKS))
        .where(SecurityLog.created_at >= now - timedelta(minutes=15))
        .order_by(SecurityLog.id.desc()).limit(3)
    ).all()
    return render_template(
        "admin/dashboard.html", data=data, range_key=range_key, ranges=svc.RANGE_LABELS,
        recent_events=recent_events, active_attacks=active_attacks,
        policy=current_app.config["SECURITY_POLICY"],
    )


@bp.route("/api/stats")
def api_stats():
    range_key, _ = svc.parse_range(request.args.get("range"))
    return jsonify(svc.dashboard_data(timeutil.utcnow(), range_key))


@bp.route("/api/alerts")
def api_alerts():
    after = request.args.get("after", type=int)
    latest = svc.latest_event_id()
    if after is None:                       # lần gọi đầu: chỉ lấy mốc, không hiện cảnh báo cũ
        return jsonify({"latest_id": latest, "alerts": []})
    offset = svc.offset_hours()
    alerts = [
        {
            "id": e.id, "event_type": e.event_type, "severity": e.severity, "ip": e.source_ip,
            "username": e.username, "description": e.description,
            "time": timeutil.to_local(e.created_at, offset).strftime("%H:%M:%S"),
            "url": url_for("admin.event_detail", log_id=e.id),
        }
        for e in svc.recent_alerts(after)
    ]
    return jsonify({"latest_id": latest, "alerts": alerts})


# ---------------------------------------------------------------------------
# Security Events
# ---------------------------------------------------------------------------
@bp.route("/events")
def events():
    pagination = _paginate(svc.events_query(request.args))
    event_types = db.session.scalars(select(SecurityLog.event_type).distinct().order_by(SecurityLog.event_type)).all()
    return render_template("admin/events.html", pagination=pagination, filters=_filters(),
                           event_types=event_types, severities=Severity.ORDER)


@bp.route("/events/<int:log_id>")
def event_detail(log_id):
    event = db.get_or_404(SecurityLog, log_id)
    related = []
    if event.source_ip:
        related = db.session.scalars(
            select(LoginAttempt).where(LoginAttempt.source_ip == event.source_ip)
            .where(LoginAttempt.attempted_at <= event.created_at + timedelta(seconds=1))
            .order_by(LoginAttempt.attempted_at.desc()).limit(15)
        ).all()
    block = db.session.scalar(select(BlockedIP).where(BlockedIP.ip_address == event.source_ip)) if event.source_ip else None
    return render_template("admin/event_detail.html", event=event, related=related, block=block)


@bp.route("/events/export.csv")
def export_events():
    rows = db.session.scalars(svc.events_query(request.args).limit(svc.CSV_MAX_ROWS)).all()
    header = ["event_id", "created_at", "event_type", "severity", "source_ip", "username",
              "risk_score", "attack_type", "description", "action_taken", "user_agent"]
    data = ([e.event_id, e.created_at, e.event_type, e.severity, e.source_ip, e.username, e.risk_score,
             e.attack_type, e.description, e.action_taken, e.user_agent] for e in rows)
    return svc.csv_response(f"security_events_{timeutil.utcnow():%Y%m%d_%H%M%S}.csv", header, data)


# ---------------------------------------------------------------------------
# Login Attempts
# ---------------------------------------------------------------------------
@bp.route("/attempts")
def attempts():
    pagination = _paginate(svc.attempts_query(request.args))
    reasons = [v for k, v in vars(FailureReason).items() if k.isupper()]
    return render_template("admin/attempts.html", pagination=pagination, filters=_filters(),
                           statuses=AttemptStatus.ALL, reasons=reasons)


@bp.route("/attempts/export.csv")
def export_attempts():
    rows = db.session.scalars(svc.attempts_query(request.args).limit(svc.CSV_MAX_ROWS)).all()
    header = ["id", "attempted_at", "username", "source_ip", "status", "failure_reason",
              "risk_score", "user_agent"]
    data = ([a.id, a.attempted_at, a.username, a.source_ip, a.status, a.failure_reason, a.risk_score,
             a.user_agent] for a in rows)
    return svc.csv_response(f"login_attempts_{timeutil.utcnow():%Y%m%d_%H%M%S}.csv", header, data)


# ---------------------------------------------------------------------------
# IP Monitoring & Blocked IPs
# ---------------------------------------------------------------------------
@bp.route("/ips")
def ips():
    now = timeutil.utcnow()
    range_key, delta = svc.parse_range(request.args.get("range"))
    q = request.args.get("q", "").strip()
    rows = svc.ip_overview(now - delta, q=q)
    blocks = svc.active_blocks_by_ip(now)
    policy = current_app.config["SECURITY_POLICY"]
    items = [{"row": row, "status": svc.ip_status(row, blocks, policy), "block": blocks.get(row.source_ip)}
             for row in rows]
    status_filter = request.args.get("status")
    if status_filter:
        items = [i for i in items if i["status"] == status_filter]
    form = BlockIPForm(ip_address=request.args.get("block", ""))
    return render_template("admin/ips.html", items=items, range_key=range_key, ranges=svc.RANGE_LABELS,
                           q=q, status_filter=status_filter, form=form, my_ip=get_client_ip())


@bp.route("/ips/block", methods=["POST"])
def block_ip():
    form = BlockIPForm()
    if not form.validate_on_submit():
        for errors in form.errors.values():
            for error in errors:
                flash(error, "danger")
        return redirect(request.referrer or url_for("admin.blocked_ips"))
    ip = form.ip_address.data
    if ip == get_client_ip():
        flash("Không thể chặn chính IP bạn đang dùng (tránh tự khoá quyền truy cập).", "warning")
        return redirect(url_for("admin.blocked_ips"))
    minutes = int(form.duration.data) or None
    prevention.block_ip(ip, reason=form.reason.data, minutes=minutes, admin=current_user)
    flash(f"Đã chặn IP {ip}.", "success")
    return redirect(url_for("admin.blocked_ips"))


@bp.route("/blocked-ips")
def blocked_ips():
    now = timeutil.utcnow()
    show = request.args.get("show", "active")
    query = select(BlockedIP)
    if show == "active":
        query = query.where(BlockedIP.status == BlockStatus.ACTIVE).where(
            or_(BlockedIP.expires_at.is_(None), BlockedIP.expires_at > now))
    q = request.args.get("q", "").strip()
    if q:
        query = query.where(BlockedIP.ip_address.like(f"{svc.escape_like(q[:45])}%", escape="\\"))
    pagination = _paginate(query.order_by(BlockedIP.blocked_at.desc()))
    return render_template("admin/blocked_ips.html", pagination=pagination, show=show, q=q,
                           form=BlockIPForm(), now=now, filters=_filters())


@bp.route("/blocked-ips/<int:block_id>/unblock", methods=["POST"])
def unblock_ip(block_id):
    entry = db.get_or_404(BlockedIP, block_id)
    if entry.status != BlockStatus.ACTIVE:
        flash("IP này hiện không bị chặn.", "info")
    else:
        prevention.unblock_ip(entry, current_user)
        flash(f"Đã gỡ chặn IP {entry.ip_address}.", "success")
    return redirect(request.referrer or url_for("admin.blocked_ips"))


# ---------------------------------------------------------------------------
# User Management
# ---------------------------------------------------------------------------
@bp.route("/users")
def users():
    now = timeutil.utcnow()
    query = select(User)
    q = request.args.get("q", "").strip()[:64]
    if q:
        pattern = f"%{svc.escape_like(q.lower())}%"
        query = query.where(or_(User.username.like(pattern, escape="\\"), User.email.like(pattern, escape="\\")))
    state = request.args.get("state")
    if state == "locked":
        query = query.where(User.locked_until > now)
    elif state == "disabled":
        query = query.where(User.active.is_(False))
    elif state == "admin":
        query = query.where(User.role == Role.ADMIN)
    pagination = _paginate(query.order_by(User.created_at.desc()))
    return render_template("admin/users.html", pagination=pagination, q=q, state=state, now=now,
                           filters=_filters())


def _target_user(user_id):
    return db.get_or_404(User, user_id)


@bp.route("/users/<int:user_id>/unlock", methods=["POST"])
def unlock_user(user_id):
    user = _target_user(user_id)
    prevention.unlock_account(user, admin=current_user)
    flash(f"Đã mở khoá tài khoản {user.username}.", "success")
    return redirect(request.referrer or url_for("admin.users"))


@bp.route("/users/<int:user_id>/toggle-active", methods=["POST"])
def toggle_active(user_id):
    user = _target_user(user_id)
    if user.id == current_user.id:
        flash("Không thể vô hiệu hoá chính tài khoản của bạn.", "warning")
        return redirect(url_for("admin.users"))
    user.active = not user.active
    if not user.active:
        user.session_version += 1           # đăng xuất ngay mọi phiên của user bị vô hiệu hoá
    audit_log.log_event(
        EventType.USER_ENABLED if user.active else EventType.USER_DISABLED,
        severity=Severity.INFO if user.active else Severity.MEDIUM, user=user,
        description=f"Admin {current_user.username} {'kích hoạt' if user.active else 'vô hiệu hoá'} tài khoản {user.username}",
        action_taken="Kích hoạt tài khoản" if user.active else "Vô hiệu hoá + thu hồi phiên",
    )
    db.session.commit()
    flash(f"Đã {'kích hoạt' if user.active else 'vô hiệu hoá'} tài khoản {user.username}.", "success")
    return redirect(request.referrer or url_for("admin.users"))


@bp.route("/users/<int:user_id>/role", methods=["POST"])
def change_role(user_id):
    user = _target_user(user_id)
    role = request.form.get("role")
    if role not in Role.ALL:
        abort(400)
    if user.id == current_user.id:
        flash("Không thể tự thay đổi quyền của chính bạn.", "warning")
        return redirect(url_for("admin.users"))
    if user.role != role:
        old = user.role
        user.role = role
        user.session_version += 1
        audit_log.log_event(
            EventType.ROLE_CHANGED, severity=Severity.MEDIUM, user=user,
            description=f"Admin {current_user.username} đổi quyền {user.username}: {old} -> {role}",
            action_taken="Đổi quyền + thu hồi phiên",
        )
        db.session.commit()
        flash(f"Đã đổi quyền của {user.username} thành {role}.", "success")
    return redirect(request.referrer or url_for("admin.users"))


@bp.route("/users/<int:user_id>/revoke-sessions", methods=["POST"])
def revoke_sessions(user_id):
    user = _target_user(user_id)
    user.session_version += 1
    audit_log.log_event(
        EventType.SESSIONS_REVOKED, severity=Severity.MEDIUM, user=user,
        description=f"Admin {current_user.username} thu hồi mọi phiên đăng nhập của {user.username}",
        action_taken="Thu hồi phiên",
    )
    db.session.commit()
    if user.id == current_user.id:
        flash("Bạn đã thu hồi phiên của chính mình, vui lòng đăng nhập lại.", "info")
        return redirect(url_for("auth.login"))
    flash(f"Đã đăng xuất {user.username} khỏi mọi thiết bị.", "success")
    return redirect(request.referrer or url_for("admin.users"))


@bp.route("/policy")
def policy():
    """Xem chính sách bảo mật đang áp dụng (chỉ đọc - thay đổi trong .env rồi khởi động lại)."""
    config = current_app.config
    settings = {
        "LOGIN_RATE_LIMIT": config["LOGIN_RATE_LIMIT"],
        "REGISTER_RATE_LIMIT": config["REGISTER_RATE_LIMIT"],
        "SESSION_LIFETIME": str(config["PERMANENT_SESSION_LIFETIME"]),
        "SESSION_COOKIE_SECURE": config["SESSION_COOKIE_SECURE"],
        "BCRYPT_LOG_ROUNDS": config["BCRYPT_LOG_ROUNDS"],
        "TRUSTED_PROXY_COUNT": config["TRUSTED_PROXY_COUNT"],
        "IP_ALLOWLIST": ", ".join(config["IP_ALLOWLIST"]) or "(trống)",
    }
    return render_template("admin/policy.html", policy=config["SECURITY_POLICY"].as_dict(), settings=settings)
