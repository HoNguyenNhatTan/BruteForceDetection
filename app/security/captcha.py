"""CAPTCHA dạng ảnh, sinh và kiểm tra hoàn toàn trên server.

Thiết kế an toàn:
* Đáp án KHÔNG nằm trong cookie (session Flask chỉ được ký, không được mã hoá). Cookie chỉ
  chứa một ``nonce`` ngẫu nhiên; HMAC(SECRET_KEY, nonce + đáp án) được giữ ở server.
* Dùng một lần: kiểm tra xong là xoá -> gửi lại (replay) cookie cũ không có tác dụng.
* Hết hạn sau CAPTCHA_TTL_SECONDS; số challenge lưu trong RAM có giới hạn.

Giới hạn: kho challenge nằm trong RAM của MỘT process (đủ cho lab / flask run).
Khi triển khai nhiều worker cần chuyển sang Redis.
"""

import hashlib
import hmac
import secrets
import threading
import time
from collections import OrderedDict

from captcha.image import ImageCaptcha
from flask import current_app, session

ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"   # bỏ O/0, I/1 dễ nhầm
LENGTH = 5
SESSION_KEY = "captcha_nonce"

OK = "ok"
MISSING = "missing"   # chưa có challenge (chưa xem ảnh / đã dùng / hết hạn)
WRONG = "wrong"


class _ChallengeStore:
    """Kho challenge trong RAM, an toàn đa luồng, có TTL và giới hạn kích thước."""

    def __init__(self, max_items=10_000):
        self._items = OrderedDict()
        self._lock = threading.Lock()
        self._max_items = max_items

    def put(self, nonce, digest, expires_at):
        with self._lock:
            self._purge(time.monotonic())
            self._items[nonce] = (digest, expires_at)
            while len(self._items) > self._max_items:
                self._items.popitem(last=False)

    def pop(self, nonce):
        with self._lock:
            item = self._items.pop(nonce, None)
        if item is None or item[1] < time.monotonic():
            return None
        return item[0]

    def _purge(self, now):
        expired = [key for key, (_, expires) in self._items.items() if expires < now]
        for key in expired:
            del self._items[key]

    def clear(self):
        with self._lock:
            self._items.clear()


_store = _ChallengeStore()


def _random_text():
    return "".join(secrets.choice(ALPHABET) for _ in range(LENGTH))


def _digest(nonce, answer):
    key = current_app.config["SECRET_KEY"].encode("utf-8")
    message = f"{nonce}:{answer.strip().upper()}".encode("utf-8")
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def new_challenge_png():
    """Tạo challenge mới cho phiên hiện tại và trả về ảnh PNG (bytes)."""
    text = _random_text()
    nonce = secrets.token_urlsafe(16)
    ttl = current_app.config["CAPTCHA_TTL_SECONDS"]
    _store.put(nonce, _digest(nonce, text), time.monotonic() + ttl)

    previous = session.get(SESSION_KEY)
    if previous:
        _store.pop(previous)          # mỗi phiên chỉ có 1 challenge hợp lệ
    session[SESSION_KEY] = nonce

    image = ImageCaptcha(width=200, height=70)
    return image.generate(text, format="png").getvalue()


def verify(answer):
    """Kiểm tra đáp án. Luôn tiêu huỷ challenge hiện tại (dùng một lần)."""
    nonce = session.pop(SESSION_KEY, None)
    if not nonce:
        return MISSING
    expected = _store.pop(nonce)
    if expected is None:
        return MISSING
    if not answer or not answer.strip():
        return WRONG
    return OK if hmac.compare_digest(expected, _digest(nonce, answer)) else WRONG


def reset_store():
    """Chỉ dùng trong test."""
    _store.clear()
