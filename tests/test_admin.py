"""Kiểm thử Admin Security Dashboard và phân quyền."""

from datetime import timedelta

import pytest
from sqlalchemy import func, select

from app import timeutil
from app.extensions import db
from app.models import BlockedIP, BlockStatus, EventType, SecurityLog, User
from tests.conftest import ATTACKER_IP, USER_IP, login_as, post_login


@pytest.fixture
def admin_client(app, make_user):
    make_user("admin", role="admin")
    client = app.test_client()
    login_as(client, "admin")
    return client


def get(client, url):
    return client.get(url, environ_base={"REMOTE_ADDR": USER_IP})


def post(client, url, data=None):
    return client.post(url, data=data or {}, environ_base={"REMOTE_ADDR": USER_IP})


def _event_count(app, event_type):
    with app.app_context():
        return db.session.scalar(select(func.count()).select_from(SecurityLog)
                                 .where(SecurityLog.event_type == event_type))


def test_anonymous_is_redirected_to_login(client):
    response = client.get("/admin/")
    assert response.status_code == 302 and "/login" in response.headers["Location"]


def test_normal_user_gets_403_and_is_logged(app, make_user):
    make_user("alice")
    client = app.test_client()
    login_as(client, "alice")
    assert get(client, "/admin/").status_code == 403
    assert get(client, "/admin/api/stats").status_code == 403
    assert _event_count(app, EventType.ACCESS_DENIED) == 2


@pytest.mark.parametrize("url", [
    "/admin/", "/admin/?range=7d", "/admin/?range=30d", "/admin/events", "/admin/attempts",
    "/admin/ips", "/admin/ips?range=30d&status=WATCH", "/admin/blocked-ips", "/admin/blocked-ips?show=all",
    "/admin/users", "/admin/users?state=locked", "/admin/policy", "/dashboard", "/profile",
    "/admin/events?q=100%25_test&severity=HIGH&date_from=2026-01-01&date_to=2026-12-31",
])
def test_admin_pages_render(admin_client, url):
    assert get(admin_client, url).status_code == 200


def test_stats_api_reflects_activity(app, admin_client):
    post_login(app.test_client(), "ghost", "Wrong-Pass-1")
    data = get(admin_client, "/admin/api/stats").get_json()
    assert data["kpis"]["total_users"] == 1
    assert data["kpis"]["successful_logins"] == 1           # lần đăng nhập của admin
    assert data["kpis"]["failed_logins"] == 1
    assert len(data["timeline"]["labels"]) == 24
    assert set(data) >= {"timeline", "success_vs_failed", "detections", "top_ips", "attacks_by_date"}
    assert ATTACKER_IP in data["top_ips"]["labels"]


def test_alerts_api_returns_new_high_severity_events(app, admin_client):
    first = get(admin_client, "/admin/api/alerts").get_json()
    assert first["alerts"] == []
    with app.app_context():
        from app.security import audit_log
        audit_log.log_event(EventType.BRUTE_FORCE_DETECTED, severity="HIGH", ip=ATTACKER_IP,
                            description="test alert")
        db.session.commit()
    data = get(admin_client, f"/admin/api/alerts?after={first['latest_id']}").get_json()
    assert [a["event_type"] for a in data["alerts"]] == [EventType.BRUTE_FORCE_DETECTED]


def test_event_detail_and_404(app, admin_client):
    with app.app_context():
        event_id = db.session.scalar(select(func.max(SecurityLog.id)))
    assert get(admin_client, f"/admin/events/{event_id}").status_code == 200
    assert get(admin_client, "/admin/events/999999").status_code == 404


def test_stored_xss_payload_is_escaped(app, admin_client):
    payload = "<script>alert(1)</script>"
    post_login(app.test_client(), payload, "Wrong-Pass-1")
    for url in ("/admin/attempts", "/admin/events", "/admin/"):
        html = get(admin_client, url).get_data(as_text=True)
        assert payload not in html
    assert "&lt;script&gt;" in get(admin_client, "/admin/attempts").get_data(as_text=True)


def test_csv_export_neutralises_formulas(app, admin_client):
    post_login(app.test_client(), "=HYPERLINK(\"http://x\")", "Wrong-Pass-1")
    response = get(admin_client, "/admin/attempts/export.csv")
    assert response.mimetype == "text/csv"
    body = response.get_data(as_text=True)
    assert "'=hyperlink" in body                  # username đã chuẩn hoá chữ thường + dấu ' chặn công thức
    events_csv = get(admin_client, "/admin/events/export.csv?severity=INFO")
    assert events_csv.status_code == 200 and "event_type" in events_csv.get_data(as_text=True)


def test_admin_can_unlock_account(app, admin_client, make_user):
    user_id = make_user("bob")
    with app.app_context():
        user = db.session.get(User, user_id)
        user.locked_until = timeutil.utcnow() + timedelta(minutes=30)
        user.failed_attempts = 7
        db.session.commit()
    assert post(admin_client, f"/admin/users/{user_id}/unlock").status_code == 302
    with app.app_context():
        user = db.session.get(User, user_id)
        assert user.locked_until is None and user.failed_attempts == 0
    assert _event_count(app, EventType.ACCOUNT_UNLOCKED) == 1


def test_admin_can_block_and_unblock_ip(app, admin_client):
    response = post(admin_client, "/admin/ips/block",
                    {"ip_address": ATTACKER_IP, "duration": "60", "reason": "Kali lab"})
    assert response.status_code == 302
    assert app.test_client().get("/login", environ_base={"REMOTE_ADDR": ATTACKER_IP}).status_code == 403
    with app.app_context():
        block = db.session.scalar(select(BlockedIP))
        assert block.status == BlockStatus.ACTIVE and block.blocked_by is not None
        block_id = block.id
    post(admin_client, f"/admin/blocked-ips/{block_id}/unblock")
    assert app.test_client().get("/login", environ_base={"REMOTE_ADDR": ATTACKER_IP}).status_code == 200
    assert _event_count(app, EventType.IP_UNBLOCKED) == 1


def test_admin_cannot_block_own_ip_or_invalid_ip(app, admin_client):
    post(admin_client, "/admin/ips/block", {"ip_address": USER_IP, "duration": "60", "reason": "x"})
    post(admin_client, "/admin/ips/block", {"ip_address": "999.1.1.1", "duration": "60", "reason": "x"})
    with app.app_context():
        assert db.session.scalar(select(func.count()).select_from(BlockedIP)) == 0


def test_admin_cannot_demote_or_disable_self(app, admin_client):
    with app.app_context():
        admin_id = db.session.scalar(select(User.id).where(User.username == "admin"))
    post(admin_client, f"/admin/users/{admin_id}/role", {"role": "user"})
    post(admin_client, f"/admin/users/{admin_id}/toggle-active")
    with app.app_context():
        admin = db.session.get(User, admin_id)
        assert admin.role == "admin" and admin.active


def test_disabling_user_kills_their_session(app, admin_client, make_user):
    user_id = make_user("bob")
    bob = app.test_client()
    login_as(bob, "bob")
    post(admin_client, f"/admin/users/{user_id}/toggle-active")
    assert get(bob, "/dashboard").status_code == 302
    assert _event_count(app, EventType.USER_DISABLED) == 1


def test_role_change_and_session_revocation(app, admin_client, make_user):
    user_id = make_user("bob")
    bob = app.test_client()
    login_as(bob, "bob")
    post(admin_client, f"/admin/users/{user_id}/role", {"role": "admin"})
    with app.app_context():
        assert db.session.get(User, user_id).role == "admin"
    assert get(bob, "/dashboard").status_code == 302          # phiên cũ bị thu hồi khi đổi quyền
    login_as(bob, "bob")
    post(admin_client, f"/admin/users/{user_id}/revoke-sessions")
    assert get(bob, "/dashboard").status_code == 302
