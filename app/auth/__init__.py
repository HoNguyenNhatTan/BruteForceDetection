"""Blueprint xác thực: đăng ký, đăng nhập, đăng xuất, CAPTCHA."""

from flask import Blueprint

bp = Blueprint("auth", __name__)

from app.auth import routes  # noqa: E402,F401  (đăng ký route vào blueprint)
