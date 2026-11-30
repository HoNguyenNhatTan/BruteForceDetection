"""Truy vấn thống kê, bộ lọc và xuất CSV cho Admin Security Dashboard."""

import csv
import io
from collections import Counter
from datetime import date, datetime, timedelta

from flask import Response, current_app
from sqlalchemy import case, func, or_, select

from app import timeutil
from app.extensions import db
from app.models import (
    AttemptStatus, BlockedIP, BlockStatus, EventType, LoginAttempt, SecurityLog, Severity, User,
)

RANGES = {"24h": timedelta(hours=24), "7d": timedelta(days=7), "30d": timedelta(days=30)}
RANGE_LABELS = {"24h": "24 giờ qua", "7d": "7 ngày qua", "30d": "30 ngày qua"}
CSV_MAX_ROWS = 50_000
_ALERT_SEVERITIES = (Severity.HIGH, Severity.CRITICAL)
_RISKY_SEVERITIES = (Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)


def offset_hours():
    return current_app.config["DISPLAY_UTC_OFFSET_HOURS"]


def parse_range(value):
    key = value if value in RANGES else "24h"
    return key, RANGES[key]


def escape_like(text):
    """Thoát ký tự đặc biệt của LIKE để tìm kiếm đúng nghĩa đen (vẫn dùng bound parameter)."""
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _parse_day(value):
    try:
        return date.fromisoformat(value) if value else None
    except ValueError:
        return None


def date_bounds(args):
    """date_from / date_to (YYYY-MM-DD, giờ địa phương) -> khoảng thời gian UTC [start, end)."""
    day_from, day_to = _parse_day(args.get("date_from")), _parse_day(args.get("date_to"))
    start = timeutil.local_date_to_utc(day_from, offset_hours()) if day_from else None
    end = timeutil.local_date_to_utc(day_to, offset_hours()) + timedelta(days=1) if day_to else None
    return start, end


# ---------------------------------------------------------------------------
# KPI & biểu đồ
# ---------------------------------------------------------------------------
def _count(query):
    return db.session.scalar(query) or 0


def kpis(now, since):
    attempts = select(func.count(LoginAttempt.id)).where(LoginAttempt.attempted_at >= since)
    return {
        "total_users": _count(select(func.count(User.id))),
        "successful_logins": _count(attempts.where(LoginAttempt.status == AttemptStatus.SUCCESS)),
        "failed_logins": _count(attempts.where(LoginAttempt.status == AttemptStatus.FAILED)),
        "blocked_attempts": _count(attempts.where(LoginAttempt.status == AttemptStatus.BLOCKED)),
        "detected_attacks": _count(
            select(func.count(SecurityLog.id))
            .where(SecurityLog.event_type.in_(EventType.ATTACKS)).where(SecurityLog.created_at >= since)
        ),
        "suspicious_ips": _count(
            select(func.count(func.distinct(SecurityLog.source_ip)))
            .where(SecurityLog.severity.in_(_RISKY_SEVERITIES))
            .where(SecurityLog.source_ip.is_not(None)).where(SecurityLog.created_at >= since)
        ),
        "locked_accounts": _count(select(func.count(User.id)).where(User.locked_until > now)),
        "blocked_ips": _count(
            select(func.count(BlockedIP.id)).where(BlockedIP.status == BlockStatus.ACTIVE)
            .where(or_(BlockedIP.expires_at.is_(None), BlockedIP.expires_at > now))
        ),
    }


def _buckets(now, range_key):
    """Danh sách mốc thời gian (giờ địa phương) cho biểu đồ theo thời gian."""
    local_now = timeutil.to_local(now, offset_hours())
    if range_key == "24h":
        end = local_now.replace(minute=0, second=0, microsecond=0)
        return [end - timedelta(hours=i) for i in range(23, -1, -1)], "hour"
    days = RANGES[range_key].days
    end = datetime(local_now.year, local_now.month, local_now.day)
    return [end - timedelta(days=i) for i in range(days - 1, -1, -1)], "day"


def _bucket_key(local_dt, unit):
    if unit == "hour":
        return local_dt.replace(minute=0, second=0, microsecond=0)
    return datetime(local_dt.year, local_dt.month, local_dt.day)


def timeline(now, range_key, since):
    buckets, unit = _buckets(now, range_key)
    rows = db.session.execute(
        select(LoginAttempt.attempted_at, LoginAttempt.status).where(LoginAttempt.attempted_at >= since)
    ).all()
    counters = {status: Counter() for status in AttemptStatus.ALL}
    for attempted_at, status in rows:
        key = _bucket_key(timeutil.to_local(attempted_at, offset_hours()), unit)
        counters[status][key] += 1
    label_format = "%H:00" if unit == "hour" else "%d/%m"
    return {
        "labels": [b.strftime(label_format) for b in buckets],
        "success": [counters[AttemptStatus.SUCCESS][b] for b in buckets],
        "failed": [counters[AttemptStatus.FAILED][b] for b in buckets],
        "blocked": [counters[AttemptStatus.BLOCKED][b] for b in buckets],
    }


def detection_stats(since):
    tracked = (*EventType.ATTACKS, EventType.SUSPICIOUS_LOGIN, EventType.ACCOUNT_LOCKED,
               EventType.IP_WATCHLISTED, EventType.IP_BLOCKED)
    rows = dict(db.session.execute(
        select(SecurityLog.event_type, func.count(SecurityLog.id))
        .where(SecurityLog.event_type.in_(tracked)).where(SecurityLog.created_at >= since)
        .group_by(SecurityLog.event_type)
    ).all())
    return {"labels": list(tracked), "values": [rows.get(t, 0) for t in tracked]}


def top_ips(since, limit=10):
    failures = func.count(LoginAttempt.id).label("failures")
    rows = db.session.execute(
        select(LoginAttempt.source_ip, failures)
        .where(LoginAttempt.status != AttemptStatus.SUCCESS).where(LoginAttempt.attempted_at >= since)
        .group_by(LoginAttempt.source_ip).order_by(failures.desc()).limit(limit)
    ).all()
    return {"labels": [r[0] for r in rows], "values": [r[1] for r in rows]}


def attacks_by_date(now, days=14):
    local_today = timeutil.to_local(now, offset_hours()).date()
    first_day = local_today - timedelta(days=days - 1)
    since = timeutil.local_date_to_utc(first_day, offset_hours())
    rows = db.session.execute(
        select(SecurityLog.created_at, SecurityLog.severity)
        .where(SecurityLog.event_type.in_(EventType.ATTACKS)).where(SecurityLog.created_at >= since)
    ).all()
    high, critical = Counter(), Counter()
    for created_at, severity in rows:
        day = timeutil.to_local(created_at, offset_hours()).date()
        (critical if severity == Severity.CRITICAL else high)[day] += 1
    day_list = [first_day + timedelta(days=i) for i in range(days)]
    return {
        "labels": [d.strftime("%d/%m") for d in day_list],
        "high": [high[d] for d in day_list],
        "critical": [critical[d] for d in day_list],
    }


def dashboard_data(now, range_key):
    _, delta = parse_range(range_key)
    since = now - delta
    k = kpis(now, since)
    return {
        "range": range_key,
        "kpis": k,
        "timeline": timeline(now, range_key, since),
        "success_vs_failed": {
            "labels": ["Thành công", "Thất bại", "Bị chặn"],
            "values": [k["successful_logins"], k["failed_logins"], k["blocked_attempts"]],
        },
        "detections": detection_stats(since),
        "top_ips": top_ips(since),
        "attacks_by_date": attacks_by_date(now),
        "generated_at": timeutil.to_local(now, offset_hours()).strftime("%H:%M:%S %d/%m/%Y"),
    }


def threat_level(now, minutes=15):
    """Mức đe doạ hiện tại = mức nghiêm trọng cao nhất trong 15 phút gần nhất."""
    since = now - timedelta(minutes=minutes)
    severities = set(db.session.scalars(
        select(SecurityLog.severity).where(SecurityLog.created_at >= since)
        .where(SecurityLog.severity.in_(_RISKY_SEVERITIES)).distinct()
    ).all())
    for level in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM):
        if level in severities:
            return level
    return Severity.LOW


def recent_alerts(after_id, limit=5):
    return db.session.scalars(
        select(SecurityLog).where(SecurityLog.id > after_id)
        .where(SecurityLog.severity.in_(_ALERT_SEVERITIES))
        .order_by(SecurityLog.id.desc()).limit(limit)
    ).all()


def latest_event_id():
    return db.session.scalar(select(func.max(SecurityLog.id))) or 0


# ---------------------------------------------------------------------------
# Danh sách có bộ lọc
# ---------------------------------------------------------------------------
def events_query(args):
    query = select(SecurityLog)
    q = (args.get("q") or "").strip()[:100]
    if q:
        pattern = f"%{escape_like(q)}%"
        query = query.where(or_(
            SecurityLog.description.like(pattern, escape="\\"),
            SecurityLog.username.like(pattern, escape="\\"),
            SecurityLog.source_ip.like(pattern, escape="\\"),
            SecurityLog.event_id.like(pattern, escape="\\"),
        ))
    if args.get("event_type"):
        query = query.where(SecurityLog.event_type == args["event_type"][:40])
    if args.get("severity") in Severity.ORDER:
        query = query.where(SecurityLog.severity == args["severity"])
    if args.get("ip"):
        query = query.where(SecurityLog.source_ip == args["ip"].strip()[:45])
    start, end = date_bounds(args)
    if start:
        query = query.where(SecurityLog.created_at >= start)
    if end:
        query = query.where(SecurityLog.created_at < end)
    return query.order_by(SecurityLog.created_at.desc(), SecurityLog.id.desc())


def attempts_query(args):
    query = select(LoginAttempt)
    if args.get("username"):
        pattern = f"%{escape_like(args['username'].strip().lower()[:64])}%"
        query = query.where(LoginAttempt.username.like(pattern, escape="\\"))
    if args.get("ip"):
        query = query.where(LoginAttempt.source_ip == args["ip"].strip()[:45])
    if args.get("status") in AttemptStatus.ALL:
        query = query.where(LoginAttempt.status == args["status"])
    if args.get("reason"):
        query = query.where(LoginAttempt.failure_reason == args["reason"][:32])
    start, end = date_bounds(args)
    if start:
        query = query.where(LoginAttempt.attempted_at >= start)
    if end:
        query = query.where(LoginAttempt.attempted_at < end)
    return query.order_by(LoginAttempt.attempted_at.desc(), LoginAttempt.id.desc())


def ip_overview(since, q=None, limit=100):
    """Tổng hợp hoạt động theo IP cho trang IP Monitoring."""
    failures = func.sum(case((LoginAttempt.status != AttemptStatus.SUCCESS, 1), else_=0)).label("failures")
    query = (
        select(
            LoginAttempt.source_ip,
            func.count(LoginAttempt.id).label("total"),
            failures,
            func.sum(case((LoginAttempt.status == AttemptStatus.SUCCESS, 1), else_=0)).label("successes"),
            func.count(func.distinct(LoginAttempt.username)).label("usernames"),
            func.max(LoginAttempt.risk_score).label("max_risk"),
            func.min(LoginAttempt.attempted_at).label("first_seen"),
            func.max(LoginAttempt.attempted_at).label("last_seen"),
        )
        .where(LoginAttempt.attempted_at >= since)
        .group_by(LoginAttempt.source_ip)
        .order_by(failures.desc(), func.max(LoginAttempt.attempted_at).desc())
        .limit(limit)
    )
    if q:
        query = query.where(LoginAttempt.source_ip.like(f"{escape_like(q.strip()[:45])}%", escape="\\"))
    return db.session.execute(query).all()


def active_blocks_by_ip(now):
    rows = db.session.scalars(
        select(BlockedIP).where(BlockedIP.status == BlockStatus.ACTIVE)
        .where(or_(BlockedIP.expires_at.is_(None), BlockedIP.expires_at > now))
    ).all()
    return {row.ip_address: row for row in rows}


def ip_status(row, blocks, policy):
    """Phân loại IP: BLOCKED > WATCH > SUSPICIOUS > NORMAL."""
    if row.source_ip in blocks:
        return "BLOCKED"
    if row.failures >= policy.ip_watch_threshold or (row.max_risk or 0) >= policy.risk_high:
        return "WATCH"
    if row.failures >= policy.ip_suspicious_threshold or (row.max_risk or 0) >= policy.risk_suspicious:
        return "SUSPICIOUS"
    return "NORMAL"


# ---------------------------------------------------------------------------
# Xuất CSV (chống CSV/Formula Injection)
# ---------------------------------------------------------------------------
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def csv_safe(value):
    """Ô bắt đầu bằng = + - @ sẽ bị Excel hiểu là công thức -> thêm dấu ' phía trước."""
    if value is None:
        return ""
    if isinstance(value, datetime):
        return timeutil.to_local(value, offset_hours()).strftime("%Y-%m-%d %H:%M:%S")
    text = str(value)
    return "'" + text if text.startswith(_FORMULA_PREFIXES) else text


def csv_response(filename, header, rows):
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(header)
    for row in rows:
        writer.writerow([csv_safe(v) for v in row])
    # BOM UTF-8 để Excel hiển thị đúng tiếng Việt
    response = Response("﻿" + buffer.getvalue(), mimetype="text/csv; charset=utf-8")
    response.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    return response
