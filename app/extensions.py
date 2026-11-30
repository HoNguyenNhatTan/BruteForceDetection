"""Khởi tạo các Flask extension (chưa gắn vào app - gắn trong create_app)."""

from flask_bcrypt import Bcrypt
from flask_limiter import Limiter
from flask_login import LoginManager
from flask_sqlalchemy import SQLAlchemy
from flask_wtf import CSRFProtect

from app.security.network import get_client_ip

db = SQLAlchemy()
bcrypt = Bcrypt()
login_manager = LoginManager()
csrf = CSRFProtect()
# Khoá rate limit = IP nguồn đã được chuẩn hoá (KHÔNG đọc thẳng X-Forwarded-For).
limiter = Limiter(key_func=get_client_ip)
