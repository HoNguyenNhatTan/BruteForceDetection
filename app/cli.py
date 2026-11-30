"""Lệnh quản trị qua terminal:  flask --app run <lệnh>

    init-db         Tạo các bảng trong database
    create-admin    Tạo tài khoản quản trị (mật khẩu nhập ẩn, không lưu vào lịch sử lệnh)
    unlock-user     Mở khoá tài khoản (cứu hộ khi admin bị khoá)
    unblock-ip      Gỡ chặn IP (cứu hộ khi IP của admin bị chặn)
    export-schema   Xuất câu lệnh CREATE TABLE (MySQL) ra database/schema.sql
    purge-logs      Xoá login_attempts / security_logs cũ hơn N ngày
    show-policy     In chính sách Brute Force đang áp dụng
"""

import re
import sys
from datetime import timedelta
from pathlib import Path

import click
from sqlalchemy import delete, select
from sqlalchemy.dialects import mysql
from sqlalchemy.schema import CreateIndex, CreateTable

from app import timeutil
from app.extensions import db
from app.models import BlockedIP, BlockStatus, LoginAttempt, Role, SecurityLog, User
from app.security import prevention
from app.security.network import normalize_ip
from app.security.passwords import hash_password, password_problems

USERNAME_RE = r"^[a-z0-9_.]{3,32}$"


def register_cli(app):
    @app.cli.command("init-db")
    def init_db():
        """Tạo tất cả các bảng (không xoá dữ liệu đang có)."""
        db.create_all()
        tables = ", ".join(sorted(db.metadata.tables))
        click.echo(f"[ OK ] Đã tạo / kiểm tra các bảng: {tables}")

    @app.cli.command("create-admin")
    @click.option("--username", prompt="Tên đăng nhập admin")
    @click.option("--email", prompt="Email admin")
    @click.option("--password-stdin", is_flag=True, help="Đọc mật khẩu từ stdin (dùng cho script).")
    def create_admin(username, email, password_stdin):
        """Tạo tài khoản admin hoặc nâng quyền tài khoản đã có."""
        username = username.strip().lower()
        email = email.strip().lower()
        if not re.fullmatch(USERNAME_RE, username):
            raise click.ClickException("Tên đăng nhập chỉ gồm a-z, 0-9, _ và . (3-32 ký tự).")
        if password_stdin:
            # PowerShell có thể chèn BOM (﻿) vào đầu dữ liệu pipe -> loại bỏ
            password = sys.stdin.readline().lstrip("﻿").rstrip("\r\n")
        else:
            password = click.prompt("Mật khẩu", hide_input=True, confirmation_prompt="Nhập lại mật khẩu")
        problems = password_problems(password, username)
        if problems:
            raise click.ClickException(" ".join(problems))
        user = db.session.scalar(select(User).where(User.username == username))
        if user is None:
            if db.session.scalar(select(User.id).where(User.email == email)):
                raise click.ClickException("Email đã được dùng cho tài khoản khác.")
            user = User(username=username, email=email)
            db.session.add(user)
        user.password_hash = hash_password(password)
        user.role = Role.ADMIN
        user.active = True
        user.session_version = (user.session_version or 0) + 1
        db.session.commit()
        click.echo(f"[ OK ] Tài khoản admin '{username}' đã sẵn sàng.")

    @app.cli.command("unlock-user")
    @click.argument("username")
    def unlock_user(username):
        user = db.session.scalar(select(User).where(User.username == username.strip().lower()))
        if user is None:
            raise click.ClickException("Không tìm thấy tài khoản.")
        prevention.unlock_account(user, admin=None)
        click.echo(f"[ OK ] Đã mở khoá {user.username}.")

    @app.cli.command("unblock-ip")
    @click.argument("ip")
    def unblock_ip(ip):
        normalized = normalize_ip(ip)
        entry = db.session.scalar(select(BlockedIP).where(BlockedIP.ip_address == normalized))
        if entry is None or entry.status != BlockStatus.ACTIVE:
            raise click.ClickException("IP này không bị chặn.")
        prevention.unblock_ip(entry, admin=None)
        click.echo(f"[ OK ] Đã gỡ chặn {normalized}.")

    @app.cli.command("export-schema")
    @click.option("--output", default="database/schema.sql", show_default=True)
    def export_schema(output):
        """Sinh schema.sql từ chính models.py -> tài liệu luôn khớp với code."""
        dialect = mysql.dialect()
        name = app.config.get("SQLALCHEMY_DATABASE_URI", "").rsplit("/", 1)[-1].split("?")[0] or "bruteforce_db"
        if not name.replace("_", "").isalnum():
            name = "bruteforce_db"
        lines = [
            "-- Schema database cho dự án BruteForceDetection",
            "-- Sinh tự động bằng: flask --app run export-schema  (từ app/models.py)",
            "-- Import vào database TRỐNG bằng phpMyAdmin (tab Import) hoặc dùng: flask --app run init-db",
            "",
            f"CREATE DATABASE IF NOT EXISTS `{name}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;",
            f"USE `{name}`;",
            "",
        ]
        for table in db.metadata.sorted_tables:
            lines.append(str(CreateTable(table, if_not_exists=True).compile(dialect=dialect)).strip() + ";")
            for index in sorted(table.indexes, key=lambda i: i.name):
                lines.append(str(CreateIndex(index).compile(dialect=dialect)).strip() + ";")
            lines.append("")
        path = Path(app.root_path).parent / output
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(lines), encoding="utf-8")
        click.echo(f"[ OK ] Đã ghi {path}")

    @app.cli.command("purge-logs")
    @click.option("--days", default=90, show_default=True, type=click.IntRange(7, 3650))
    @click.confirmation_option(prompt="Xoá vĩnh viễn log cũ? Thao tác không thể hoàn tác")
    def purge_logs(days):
        cutoff = timeutil.utcnow() - timedelta(days=days)
        attempts = db.session.execute(delete(LoginAttempt).where(LoginAttempt.attempted_at < cutoff)).rowcount
        events = db.session.execute(delete(SecurityLog).where(SecurityLog.created_at < cutoff)).rowcount
        db.session.commit()
        click.echo(f"[ OK ] Đã xoá {attempts} login_attempts và {events} security_logs cũ hơn {days} ngày.")

    @app.cli.command("show-policy")
    def show_policy():
        for key, value in app.config["SECURITY_POLICY"].as_dict().items():
            click.echo(f"BF_{key.upper():<38} = {value}")
