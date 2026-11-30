"""Blueprint Admin Security Dashboard (/admin) - chỉ tài khoản role 'admin' truy cập được."""

from flask import Blueprint

bp = Blueprint("admin", __name__, url_prefix="/admin")

from app.admin import routes  # noqa: E402,F401
