"""HTTP security headers cho mọi response."""

from flask import request
from flask_login import current_user

# CSP: chỉ cho phép script/style từ chính website (+ Chart.js trên jsDelivr).
# Không có 'unsafe-inline' -> script chèn vào trang (XSS) không chạy được.
CONTENT_SECURITY_POLICY = "; ".join([
    "default-src 'self'",
    "script-src 'self' https://cdn.jsdelivr.net",
    "style-src 'self'",
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
])


def apply_security_headers(response):
    headers = response.headers
    headers.setdefault("Content-Security-Policy", CONTENT_SECURITY_POLICY)
    headers.setdefault("X-Content-Type-Options", "nosniff")          # chống MIME sniffing
    headers.setdefault("X-Frame-Options", "DENY")                    # chống Clickjacking
    headers.setdefault("Referrer-Policy", "same-origin")
    headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    # Trang có dữ liệu riêng tư / form đăng nhập: không cho trình duyệt hay proxy lưu cache.
    if request.endpoint != "static" and (current_user.is_authenticated or request.blueprint == "auth"):
        headers["Cache-Control"] = "no-store"
        headers["Pragma"] = "no-cache"
    return response
