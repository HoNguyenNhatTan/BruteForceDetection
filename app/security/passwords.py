"""Băm & kiểm tra mật khẩu (bcrypt) + chính sách độ mạnh mật khẩu."""

import re

from flask import current_app

from app.extensions import bcrypt

# Một số mật khẩu phổ biến nhất (rút gọn) - bị từ chối khi đăng ký / đổi mật khẩu.
COMMON_PASSWORDS = {
    "password", "password1", "password123", "12345678", "123456789", "1234567890",
    "qwerty123", "abc12345", "iloveyou1", "admin123", "admin1234", "11111111",
    "matkhau123", "welcome1", "letmein1", "123123123", "000000000",
}

_dummy_hash_cache = {}


def password_problems(password, username=None):
    """Trả về danh sách lỗi của mật khẩu (rỗng = hợp lệ)."""
    config = current_app.config
    problems = []
    if len(password) < config["PASSWORD_MIN_LENGTH"]:
        problems.append(f"Mật khẩu phải có ít nhất {config['PASSWORD_MIN_LENGTH']} ký tự.")
    if len(password.encode("utf-8")) > config["PASSWORD_MAX_BYTES"]:
        problems.append(f"Mật khẩu không được dài quá {config['PASSWORD_MAX_BYTES']} byte.")
    if not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
        problems.append("Mật khẩu phải có cả chữ cái và chữ số.")
    if username and username.lower() in password.lower():
        problems.append("Mật khẩu không được chứa tên đăng nhập.")
    if password.lower() in COMMON_PASSWORDS:
        problems.append("Mật khẩu quá phổ biến, dễ bị đoán.")
    return problems


def hash_password(password):
    """bcrypt tự sinh salt ngẫu nhiên cho mỗi mật khẩu; chi phí = BCRYPT_LOG_ROUNDS."""
    return bcrypt.generate_password_hash(password).decode("utf-8")


def _dummy_hash():
    rounds = current_app.config["BCRYPT_LOG_ROUNDS"]
    if rounds not in _dummy_hash_cache:
        _dummy_hash_cache[rounds] = hash_password("dummy-password-used-for-timing-1")
    return _dummy_hash_cache[rounds]


def verify_password(user, password):
    """Kiểm tra mật khẩu với thời gian xử lý gần như bằng nhau trong mọi trường hợp.

    Nếu username không tồn tại vẫn chạy bcrypt với một hash giả -> kẻ tấn công không thể
    đo thời gian phản hồi để biết tài khoản có tồn tại hay không (chống Account Enumeration).
    """
    too_long = len(password.encode("utf-8")) > current_app.config["PASSWORD_MAX_BYTES"]
    if user is None or too_long:
        bcrypt.check_password_hash(_dummy_hash(), "x" if too_long else password)
        return False
    return bcrypt.check_password_hash(user.password_hash, password)
