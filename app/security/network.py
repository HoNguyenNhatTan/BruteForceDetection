"""Xác định IP nguồn của request một cách an toàn.

Chống IP Spoofing: ứng dụng KHÔNG BAO GIỜ đọc trực tiếp header X-Forwarded-For / X-Real-IP
(kẻ tấn công tự đặt được các header này). IP lấy từ ``request.remote_addr`` - là địa chỉ của
kết nối TCP. Chỉ khi cấu hình TRUSTED_PROXY_COUNT > 0, create_app() mới bật ProxyFix để
Werkzeug lấy đúng số hop proxy đáng tin từ X-Forwarded-For.
"""

import ipaddress

from flask import has_request_context, request

UNKNOWN_IP = "0.0.0.0"


def normalize_ip(value):
    """Chuẩn hoá chuỗi IP; IPv4 dạng IPv6 (::ffff:1.2.3.4) -> 1.2.3.4. Không hợp lệ -> None."""
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return str(ip)


def get_client_ip():
    """IP nguồn của request hiện tại (đã chuẩn hoá)."""
    if not has_request_context():
        return UNKNOWN_IP
    return normalize_ip(request.remote_addr or "") or UNKNOWN_IP


def ip_in_networks(ip, networks):
    """True nếu ``ip`` thuộc một trong các mạng (chuỗi CIDR) trong ``networks``."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address in ipaddress.ip_network(net, strict=False) for net in networks)
