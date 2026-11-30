"""
config.py - Cấu hình TẬP TRUNG của dự án BruteForceDetection.

Nguyên tắc thiết kế
-------------------
1. Không hardcode bí mật: SECRET_KEY, mật khẩu DB... chỉ đọc từ biến môi trường
   (được nạp từ file .env bằng python-dotenv).
2. Mọi ngưỡng phát hiện / ngăn chặn Brute Force nằm trong ``SecurityPolicy`` và có thể
   ghi đè bằng biến môi trường ``BF_<TÊN_TRƯỜNG>`` -> đổi chính sách không cần sửa code.
3. Fail fast: cấu hình thiếu, sai kiểu hoặc không an toàn -> ném ``ConfigError`` ngay khi
   khởi động, thay vì âm thầm chạy với cấu hình nguy hiểm.

Cách dùng:
    from config import get_config
    app.config.from_object(get_config())
"""

import ipaddress
import os
import re
from dataclasses import asdict, dataclass, field, fields
from datetime import timedelta
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from dotenv import load_dotenv
from limits import parse_many
from sqlalchemy.engine import URL, make_url

BASE_DIR = Path(__file__).resolve().parent

# override=False: biến môi trường đã đặt sẵn trong terminal được ưu tiên hơn file .env.
# Tiện cho kiểm thử, ví dụ:  $env:BF_ACCOUNT_FAIL_THRESHOLD = "3"  (không phải sửa .env)
load_dotenv(BASE_DIR / ".env", override=False)

MIN_SECRET_KEY_LENGTH = 32
# Các giá trị "mẫu" hay bị quên đổi -> luôn từ chối.
_PLACEHOLDER_SECRETS = {"change-me", "changeme", "secret", "your-secret-key", "dev"}
# Tên database / user MySQL: chỉ chữ, số, gạch dưới -> an toàn khi ghép vào câu lệnh SQL DDL.
_DB_IDENTIFIER_RE = re.compile(r"[A-Za-z0-9_]{1,64}")
_TRUE_VALUES = {"1", "true", "yes", "on"}
_FALSE_VALUES = {"0", "false", "no", "off"}
_LOG_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}


class ConfigError(RuntimeError):
    """Cấu hình thiếu, sai kiểu dữ liệu hoặc không an toàn."""


# ---------------------------------------------------------------------------
# Đọc biến môi trường có kiểm tra kiểu dữ liệu và miền giá trị
# ---------------------------------------------------------------------------
def env_str(name, default=None, *, required=False):
    """Đọc chuỗi (đã bỏ khoảng trắng hai đầu). Chuỗi rỗng được coi như không đặt."""
    raw = os.environ.get(name)
    value = raw.strip() if raw is not None else ""
    if value:
        return value
    if required:
        raise ConfigError(f"Thiếu biến môi trường bắt buộc: {name} (kiểm tra file .env)")
    return default


def _check_range(name, value, min_value, max_value):
    if min_value is not None and value < min_value:
        raise ConfigError(f"{name}={value} nhỏ hơn giá trị tối thiểu cho phép ({min_value})")
    if max_value is not None and value > max_value:
        raise ConfigError(f"{name}={value} lớn hơn giá trị tối đa cho phép ({max_value})")
    return value


def env_int(name, default, *, min_value=None, max_value=None):
    """Đọc số nguyên; báo lỗi rõ ràng nếu không phải số hoặc nằm ngoài miền cho phép."""
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        value = default
    else:
        try:
            value = int(raw.strip())
        except ValueError as exc:
            raise ConfigError(f"{name} phải là số nguyên, nhận được {raw!r}") from exc
    return _check_range(name, value, min_value, max_value)


def env_float(name, default, *, min_value=None, max_value=None):
    """Đọc số thực (dùng cho thời gian trễ tính bằng giây)."""
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        value = float(default)
    else:
        try:
            value = float(raw.strip())
        except ValueError as exc:
            raise ConfigError(f"{name} phải là số, nhận được {raw!r}") from exc
    return _check_range(name, value, min_value, max_value)


def env_bool(name, default):
    """Đọc giá trị đúng/sai: true/false, 1/0, yes/no, on/off (không phân biệt hoa thường)."""
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    value = raw.strip().lower()
    if value in _TRUE_VALUES:
        return True
    if value in _FALSE_VALUES:
        return False
    raise ConfigError(f"{name} phải là true/false, nhận được {raw!r}")


def env_networks(name):
    """Đọc danh sách IP/mạng phân tách bằng dấu phẩy, ví dụ '127.0.0.1, 192.168.56.0/24'."""
    raw = env_str(name, "")
    networks = []
    for item in filter(None, (part.strip() for part in raw.split(","))):
        try:
            networks.append(str(ipaddress.ip_network(item, strict=False)))
        except ValueError as exc:
            raise ConfigError(f"{name} chứa địa chỉ không hợp lệ: {item!r}") from exc
    return tuple(networks)


def is_loopback_host(host):
    """True nếu host chỉ truy cập được từ chính máy này (127.0.0.1, ::1, localhost)."""
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def mask_url_password(uri):
    """Che mật khẩu trong URL (redis://:pass@host) trước khi in ra màn hình / log."""
    parts = urlsplit(uri)
    if parts.password is None:
        return uri
    netloc = parts.netloc.replace(f":{parts.password}@", ":***@", 1)
    return urlunsplit(parts._replace(netloc=netloc))


# ---------------------------------------------------------------------------
# Chính sách phát hiện & ngăn chặn Brute Force
# ---------------------------------------------------------------------------
def _setting(default, min_value, max_value):
    """Khai báo một trường chính sách kèm miền giá trị hợp lệ (dùng khi đọc từ .env)."""
    return field(default=default, metadata={"min": min_value, "max": max_value})


@dataclass(frozen=True)
class SecurityPolicy:
    """Tất cả ngưỡng của Detection Engine / Prevention Engine.

    Mỗi trường ``ten_truong`` có thể ghi đè bằng biến môi trường ``BF_TEN_TRUONG``.
    Đơn vị: *_minutes = phút, *_seconds = giây, *_days = ngày, risk_* = điểm 0-100.
    ``frozen=True``: chính sách không bị sửa ngẫu nhiên trong lúc ứng dụng đang chạy.
    """

    # 1) Theo TÀI KHOẢN - chống đoán mật khẩu nhắm vào một user cụ thể
    account_fail_threshold: int = _setting(5, 1, 100)          # sai N lần trên 1 tài khoản...
    account_fail_window_minutes: int = _setting(5, 1, 1440)    # ...trong cửa sổ này -> khoá tạm
    account_lock_minutes: int = _setting(5, 1, 1440)           # thời gian khoá lần đầu
    account_lock_max_minutes: int = _setting(60, 1, 10080)     # khoá lũy tiến (x2) tối đa

    # 2) Theo IP - phát hiện nguồn tấn công
    ip_suspicious_threshold: int = _setting(5, 1, 1000)        # -> đánh dấu SUSPICIOUS
    ip_suspicious_window_minutes: int = _setting(5, 1, 1440)
    ip_watch_threshold: int = _setting(10, 1, 1000)            # -> đưa IP vào diện theo dõi
    ip_watch_window_minutes: int = _setting(10, 1, 1440)
    ip_block_threshold: int = _setting(20, 1, 10000)           # -> chặn IP tạm thời
    ip_block_window_minutes: int = _setting(10, 1, 1440)
    ip_block_minutes: int = _setting(30, 1, 10080)             # chặn IP tự hết hạn sau N phút
    ip_distinct_users_threshold: int = _setting(5, 2, 1000)    # 1 IP thử >= N username khác nhau
    ip_distinct_users_window_minutes: int = _setting(10, 1, 1440)
    velocity_per_minute: int = _setting(6, 2, 1000)            # >= N lần sai/phút -> công cụ tự động

    # 3) Ngăn chặn mềm (không khoá cứng)
    captcha_after_failures: int = _setting(3, 1, 100)          # bắt CAPTCHA sau N lần sai
    delay_after_failures: int = _setting(2, 1, 100)            # bắt đầu trễ lũy tiến sau N lần sai
    delay_base_seconds: float = _setting(1.0, 0.1, 60.0)       # trễ = base * 2^k giây...
    delay_max_seconds: float = _setting(30.0, 0.1, 600.0)      # ...không vượt quá mức này

    # 4) Thang điểm rủi ro 0-100 (Detection Engine cộng điểm theo nhiều tiêu chí)
    risk_suspicious: int = _setting(40, 1, 100)
    risk_high: int = _setting(70, 1, 100)
    risk_critical: int = _setting(90, 1, 100)

    # 5) Chống DoS do khoá tài khoản: IP "quen" của user không bị khoá cứng
    trusted_ip_days: int = _setting(30, 0, 365)

    @classmethod
    def from_env(cls):
        """Tạo chính sách từ biến môi trường BF_*; trường nào không đặt thì dùng mặc định."""
        values = {}
        for f in fields(cls):
            env_name = f"BF_{f.name.upper()}"
            reader = env_float if f.type is float else env_int
            values[f.name] = reader(
                env_name, f.default, min_value=f.metadata["min"], max_value=f.metadata["max"]
            )
        policy = cls(**values)
        policy.validate()
        return policy

    def validate(self):
        """Kiểm tra tính nhất quán GIỮA các ngưỡng (từng ngưỡng riêng lẻ đã kiểm tra miền)."""
        errors = []
        if not (self.ip_suspicious_threshold <= self.ip_watch_threshold <= self.ip_block_threshold):
            errors.append("Ngưỡng IP phải tăng dần: SUSPICIOUS <= WATCH <= BLOCK")
        if self.captcha_after_failures > self.account_fail_threshold:
            errors.append("CAPTCHA phải xuất hiện trước (hoặc cùng lúc) khi khoá tài khoản")
        if self.account_lock_minutes > self.account_lock_max_minutes:
            errors.append("ACCOUNT_LOCK_MINUTES không được lớn hơn ACCOUNT_LOCK_MAX_MINUTES")
        if self.delay_base_seconds > self.delay_max_seconds:
            errors.append("DELAY_BASE_SECONDS không được lớn hơn DELAY_MAX_SECONDS")
        if not (self.risk_suspicious < self.risk_high < self.risk_critical):
            errors.append("Thang rủi ro phải tăng dần: SUSPICIOUS < HIGH < CRITICAL")
        if errors:
            raise ConfigError("Chính sách Brute Force không hợp lệ:\n  - " + "\n  - ".join(errors))
        return self

    def as_dict(self):
        return asdict(self)


# ---------------------------------------------------------------------------
# Cấu hình Flask theo môi trường
# ---------------------------------------------------------------------------
class BaseConfig:
    """Cấu hình chung. Thuộc tính VIẾT HOA sẽ được Flask nạp qua app.config.from_object()."""

    ENV_NAME = "base"
    APP_NAME = "BruteForce Shield"
    DEBUG = False
    TESTING = False

    # ---- Session cookie (chống Session Hijacking) ----
    SESSION_COOKIE_NAME = "bfd_session"
    SESSION_COOKIE_HTTPONLY = True     # JavaScript không đọc được cookie -> giảm hậu quả XSS
    SESSION_COOKIE_SAMESITE = "Lax"    # trình duyệt không gửi cookie trong POST từ site khác
    REMEMBER_COOKIE_NAME = "bfd_remember"
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_SAMESITE = "Lax"
    REMEMBER_COOKIE_DURATION = timedelta(days=7)
    MAX_CONTENT_LENGTH = 1 * 1024 * 1024   # giới hạn body request 1 MB

    # ---- CSRF (Flask-WTF) ----
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600         # token CSRF hết hạn sau 1 giờ

    # ---- SQLAlchemy ----
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {
        "pool_pre_ping": True,         # kiểm tra kết nối trước khi dùng ("MySQL server has gone away")
        "pool_recycle": 280,           # làm mới kết nối trước khi MySQL tự đóng do wait_timeout
        # READ COMMITTED: mỗi câu lệnh đọc dữ liệu mới nhất đã commit -> bộ đếm đăng nhập sai
        # không bị "đọc cũ" khi nhiều request song song (kết hợp SELECT ... FOR UPDATE).
        "isolation_level": "READ COMMITTED",
    }

    # ---- Flask-Limiter ----
    RATELIMIT_ENABLED = True
    RATELIMIT_STRATEGY = "moving-window"   # cửa sổ trượt: không "dồn" request ở ranh giới phút
    RATELIMIT_HEADERS_ENABLED = True       # trả về X-RateLimit-* và Retry-After
    CAPTCHA_RATE_LIMIT = "30 per minute"   # ảnh CAPTCHA tốn CPU -> giới hạn riêng
    PASSWORD_CHANGE_RATE_LIMIT = "5 per minute"

    # ---- Mật khẩu & CAPTCHA ----
    PASSWORD_MIN_LENGTH = 8
    PASSWORD_MAX_BYTES = 72                # bcrypt chỉ xử lý 72 byte; bcrypt>=5 báo lỗi nếu dài hơn
    CAPTCHA_TTL_SECONDS = 300              # mã CAPTCHA hết hạn sau 5 phút

    # ---- Giao diện quản trị ----
    ADMIN_PAGE_SIZE = 25

    def __init__(self):
        self.APP_HOST = env_str("APP_HOST", "127.0.0.1")
        self.APP_PORT = env_int("APP_PORT", 5000, min_value=1, max_value=65535)
        self.DEBUG = env_bool("APP_DEBUG", type(self).DEBUG)
        self.SECRET_KEY = self._secret_key()
        self.SQLALCHEMY_DATABASE_URI = self._database_uri()

        self.SESSION_COOKIE_SECURE = env_bool("SESSION_COOKIE_SECURE", False)
        self.REMEMBER_COOKIE_SECURE = self.SESSION_COOKIE_SECURE
        self.PERMANENT_SESSION_LIFETIME = timedelta(
            minutes=env_int("SESSION_LIFETIME_MINUTES", 30, min_value=5, max_value=1440)
        )
        self.BCRYPT_LOG_ROUNDS = env_int("BCRYPT_LOG_ROUNDS", 12, min_value=10, max_value=15)

        # Số reverse proxy đáng tin phía trước app. 0 = bỏ qua X-Forwarded-For hoàn toàn,
        # tránh việc kẻ tấn công tự thêm header để giả IP và né cơ chế chặn theo IP.
        self.TRUSTED_PROXY_COUNT = env_int("TRUSTED_PROXY_COUNT", 0, min_value=0, max_value=3)
        # IP/mạng không bao giờ bị TỰ ĐỘNG chặn (ví dụ máy quản trị). Vẫn bị ghi log.
        self.IP_ALLOWLIST = env_networks("IP_ALLOWLIST")

        self.RATELIMIT_STORAGE_URI = env_str("RATELIMIT_STORAGE_URI", "memory://")
        self.LOGIN_RATE_LIMIT = env_str("LOGIN_RATE_LIMIT", "10 per minute;100 per hour")
        self.REGISTER_RATE_LIMIT = env_str("REGISTER_RATE_LIMIT", "5 per minute;20 per hour")

        # Thời gian lưu trong DB là UTC; giao diện hiển thị theo múi giờ này (Việt Nam = +7)
        self.DISPLAY_UTC_OFFSET_HOURS = env_int("DISPLAY_UTC_OFFSET_HOURS", 7, min_value=-12, max_value=14)

        self.LOG_LEVEL = env_str("LOG_LEVEL", "INFO").upper()
        self.LOG_DIR = BASE_DIR / "logs"
        self.SECURITY_POLICY = self._security_policy()
        self.validate()

    # ---- Các bước có thể ghi đè ở lớp con ----
    def _secret_key(self):
        key = env_str("SECRET_KEY", required=True)
        if key.lower() in _PLACEHOLDER_SECRETS or len(key) < MIN_SECRET_KEY_LENGTH:
            raise ConfigError(
                f"SECRET_KEY quá yếu (cần >= {MIN_SECRET_KEY_LENGTH} ký tự ngẫu nhiên). "
                'Sinh khoá: python -c "import secrets; print(secrets.token_hex(32))"'
            )
        return key

    def _database_uri(self):
        name = env_str("DB_NAME", "bruteforce_db")
        if not _DB_IDENTIFIER_RE.fullmatch(name):
            raise ConfigError("DB_NAME chỉ được chứa chữ, số, dấu gạch dưới (tối đa 64 ký tự)")
        # URL.create tự mã hoá ký tự đặc biệt (@ : / # %) trong user/password,
        # tránh lỗi URL khi mật khẩu chứa các ký tự này.
        url = URL.create(
            drivername="mysql+pymysql",
            username=env_str("DB_USER", required=True),
            password=os.environ.get("DB_PASSWORD", ""),   # không strip: khoảng trắng là một phần mật khẩu
            host=env_str("DB_HOST", "127.0.0.1"),
            port=env_int("DB_PORT", 3306, min_value=1, max_value=65535),
            database=name,
            query={"charset": "utf8mb4"},                 # hỗ trợ đầy đủ tiếng Việt & emoji
        )
        return url.render_as_string(hide_password=False)

    def _security_policy(self):
        return SecurityPolicy.from_env()

    def validate(self):
        """Kiểm tra ràng buộc bảo mật áp dụng cho mọi môi trường."""
        for name in ("LOGIN_RATE_LIMIT", "REGISTER_RATE_LIMIT", "CAPTCHA_RATE_LIMIT",
                     "PASSWORD_CHANGE_RATE_LIMIT"):
            value = getattr(self, name)
            try:
                parse_many(value)
            except ValueError as exc:
                raise ConfigError(
                    f"{name} không hợp lệ: {value!r}. Ví dụ đúng: '10 per minute;100 per hour'"
                ) from exc
        if self.DEBUG and not is_loopback_host(self.APP_HOST):
            raise ConfigError(
                f"Không được bật APP_DEBUG khi APP_HOST={self.APP_HOST}: Werkzeug debugger "
                "cho phép người trong mạng thực thi code Python từ xa (RCE)."
            )
        if self.LOG_LEVEL not in _LOG_LEVELS:
            raise ConfigError(f"LOG_LEVEL phải là một trong {sorted(_LOG_LEVELS)}")

    def public_summary(self):
        """Tóm tắt cấu hình đã CHE bí mật - an toàn để in ra terminal hoặc trang Admin."""
        return {
            "APP_ENV": self.ENV_NAME,
            "DEBUG": self.DEBUG,
            "LISTEN": f"{self.APP_HOST}:{self.APP_PORT}",
            "DATABASE": make_url(self.SQLALCHEMY_DATABASE_URI).render_as_string(hide_password=True),
            "SECRET_KEY": f"<{len(self.SECRET_KEY)} ký tự - đã ẩn>",
            "SESSION_LIFETIME": str(self.PERMANENT_SESSION_LIFETIME),
            "SESSION_COOKIE_SECURE": self.SESSION_COOKIE_SECURE,
            "BCRYPT_LOG_ROUNDS": self.BCRYPT_LOG_ROUNDS,
            "TRUSTED_PROXY_COUNT": self.TRUSTED_PROXY_COUNT,
            "IP_ALLOWLIST": ", ".join(self.IP_ALLOWLIST) or "(trống)",
            "RATELIMIT_STORAGE_URI": mask_url_password(self.RATELIMIT_STORAGE_URI),
            "LOGIN_RATE_LIMIT": self.LOGIN_RATE_LIMIT,
            "REGISTER_RATE_LIMIT": self.REGISTER_RATE_LIMIT,
        }


class DevelopmentConfig(BaseConfig):
    ENV_NAME = "development"
    DEBUG = True


class TestingConfig(BaseConfig):
    """Dùng cho pytest: độc lập với .env, DB SQLite trong RAM, chính sách mặc định cố định."""

    ENV_NAME = "testing"
    TESTING = True
    WTF_CSRF_ENABLED = False      # các test CSRF riêng sẽ bật lại
    RATELIMIT_ENABLED = False     # các test rate limit riêng sẽ bật lại
    SQLALCHEMY_ENGINE_OPTIONS = {}

    def __init__(self):
        super().__init__()
        self.DEBUG = False
        self.BCRYPT_LOG_ROUNDS = 4             # hash nhanh để bộ test chạy nhanh
        self.RATELIMIT_STORAGE_URI = "memory://"
        self.IP_ALLOWLIST = ()

    def _secret_key(self):
        return "testing-only-secret-key-never-use-in-production-0001"

    def _database_uri(self):
        return env_str("TEST_DATABASE_URL", "sqlite:///:memory:")

    def _security_policy(self):
        return SecurityPolicy()   # ngưỡng mặc định -> kết quả test ổn định trên mọi máy


class ProductionConfig(BaseConfig):
    ENV_NAME = "production"
    DEBUG = False

    def validate(self):
        super().validate()
        problems = []
        if self.DEBUG:
            problems.append("APP_DEBUG phải là false")
        if not self.SESSION_COOKIE_SECURE:
            problems.append("SESSION_COOKIE_SECURE phải là true (bắt buộc chạy HTTPS)")
        url = make_url(self.SQLALCHEMY_DATABASE_URI)
        if (url.username or "").lower() == "root":
            problems.append("Không dùng tài khoản root của MySQL cho ứng dụng")
        if not url.password:
            problems.append("DB_PASSWORD không được để trống")
        if problems:
            raise ConfigError("Cấu hình production không an toàn:\n  - " + "\n  - ".join(problems))


CONFIG_BY_NAME = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
}


def get_config(name=None):
    """Trả về đối tượng cấu hình theo APP_ENV (mặc định: development)."""
    env_name = (name or env_str("APP_ENV", "development")).lower()
    try:
        config_class = CONFIG_BY_NAME[env_name]
    except KeyError:
        raise ConfigError(
            f"APP_ENV không hợp lệ: {env_name!r}. Chọn một trong: {', '.join(CONFIG_BY_NAME)}"
        ) from None
    return config_class()
