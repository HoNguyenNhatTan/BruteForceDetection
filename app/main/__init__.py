"""Blueprint dành cho người dùng đã đăng nhập: User Dashboard, Account Profile."""

from flask import Blueprint

bp = Blueprint("main", __name__)

from app.main import routes  # noqa: E402,F401
