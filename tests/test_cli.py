"""Kiểm thử lệnh quản trị: flask --app run <lệnh>."""

from sqlalchemy import select

from app import timeutil
from app.extensions import db
from app.models import BlockedIP, BlockStatus, User
from app.security import prevention


def test_create_admin_and_recovery_commands(app, tmp_path):
    runner = app.test_cli_runner()
    assert runner.invoke(args=["init-db"]).exit_code == 0

    result = runner.invoke(args=["create-admin", "--username", "SOC_Admin", "--email", "soc@example.com",
                                 "--password-stdin"], input="Admin-Pass-2026\n")
    assert result.exit_code == 0, result.output
    with app.app_context():
        admin = db.session.scalar(select(User).where(User.username == "soc_admin"))
        assert admin.role == "admin" and admin.password_hash.startswith("$2b$")

    # Dữ liệu pipe từ PowerShell có BOM ở đầu -> vẫn phải đăng nhập được bằng mật khẩu gốc
    bom = runner.invoke(args=["create-admin", "--username", "bom_admin", "--email", "bom@example.com",
                              "--password-stdin"], input="﻿Bom-Pass-2026\n")
    assert bom.exit_code == 0, bom.output
    with app.app_context():
        from app.security.passwords import verify_password
        assert verify_password(db.session.scalar(select(User).where(User.username == "bom_admin")), "Bom-Pass-2026")

    weak = runner.invoke(args=["create-admin", "--username", "x_admin", "--email", "x@example.com",
                               "--password-stdin"], input="12345678\n")
    assert weak.exit_code != 0

    with app.app_context():
        admin = db.session.scalar(select(User).where(User.username == "soc_admin"))
        admin.locked_until = timeutil.utcnow().replace(year=2099)
        prevention.block_ip("10.10.10.10", reason="test", minutes=60)
        db.session.commit()
    assert runner.invoke(args=["unlock-user", "soc_admin"]).exit_code == 0
    assert runner.invoke(args=["unblock-ip", "10.10.10.10"]).exit_code == 0
    with app.app_context():
        assert db.session.scalar(select(User.locked_until).where(User.username == "soc_admin")) is None
        assert db.session.scalar(select(BlockedIP.status)) == BlockStatus.REMOVED

    output = tmp_path / "schema.sql"
    assert runner.invoke(args=["export-schema", "--output", str(output)]).exit_code == 0
    schema = output.read_text(encoding="utf-8")
    for table in ("users", "login_attempts", "security_logs", "blocked_ips"):
        assert f"CREATE TABLE IF NOT EXISTS {table}" in schema
    assert "FOREIGN KEY(user_id) REFERENCES users (id) ON DELETE SET NULL" in schema

    policy = runner.invoke(args=["show-policy"])
    assert "BF_ACCOUNT_FAIL_THRESHOLD" in policy.output
