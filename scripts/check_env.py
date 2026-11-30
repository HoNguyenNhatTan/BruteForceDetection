"""
scripts/check_env.py - Kiểm tra môi trường phát triển (Giai đoạn 1).

Chạy tại thư mục gốc dự án, SAU KHI kích hoạt venv:
    python scripts/check_env.py            # kiểm tra đầy đủ (Python, thư viện, .env, MySQL)
    python scripts/check_env.py --skip-db  # bỏ qua phần MySQL

Mã thoát: 0 = không có lỗi FAIL (có thể có WARN) ; 1 = có ít nhất một lỗi FAIL.
"""

import argparse
import importlib
import importlib.metadata as metadata
import os
import platform
import re
import socket
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))   # cho phép "import config" khi chạy file trong thư mục scripts/

# In tiếng Việt an toàn kể cả khi output bị chuyển hướng ra file hoặc pipe.
for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

RECOMMENDED_PYTHON = "3.13"
REQUIREMENT_FILES = ("requirements.txt", "requirements-dev.txt")
# Module phải import được. Các module có phần biên dịch (.pyd) hay gặp lỗi DLL trên Windows.
REQUIRED_MODULES = (
    "flask", "flask_sqlalchemy", "sqlalchemy", "flask_login", "flask_bcrypt", "bcrypt",
    "flask_limiter", "limits", "flask_wtf", "wtforms", "email_validator", "dotenv",
    "pymysql", "cryptography.hazmat.bindings._rust", "captcha.image", "PIL.Image", "pytest",
)
_PIN_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*==\s*([^\s;#]+)")
_GRANT_HASH_RE = re.compile(r"IDENTIFIED BY PASSWORD '[^']*'", re.IGNORECASE)


class Report:
    """In kết quả dạng [ OK ] / [WARN] / [FAIL] và đếm số lượng từng loại."""

    COLORS = {"OK": "\033[92m", "WARN": "\033[93m", "FAIL": "\033[91m", "INFO": "\033[96m"}
    RESET = "\033[0m"

    def __init__(self):
        self.counts = {"OK": 0, "WARN": 0, "FAIL": 0}
        self.use_color = sys.stdout.isatty() and "NO_COLOR" not in os.environ

    def _emit(self, level, message, hint=None):
        tag = f"[{level:^4}]"
        if self.use_color:
            tag = f"{self.COLORS[level]}{tag}{self.RESET}"
        print(f"{tag} {message}")
        if hint:
            print(f"       -> Cách sửa: {hint}")
        if level in self.counts:
            self.counts[level] += 1

    def ok(self, message):
        self._emit("OK", message)

    def warn(self, message, hint=None):
        self._emit("WARN", message, hint)

    def fail(self, message, hint=None):
        self._emit("FAIL", message, hint)

    def info(self, message):
        self._emit("INFO", message)

    @staticmethod
    def section(title):
        print(f"\n=== {title} ===")


def read_pins(path):
    """Đọc các dòng 'ten==phienban' trong file requirements (bỏ qua comment và -r)."""
    pins = []
    for line in path.read_text(encoding="utf-8").splitlines():
        match = _PIN_RE.match(line)
        if match:
            pins.append((match.group(1), match.group(2)))
    return pins


# ---------------------------------------------------------------------------
# 1. Python & virtual environment
# ---------------------------------------------------------------------------
def check_python(report):
    report.section("1. Python & Virtual Environment")
    version = sys.version_info
    compiler = platform.python_compiler()
    label = f"Python {platform.python_version()} ({platform.architecture()[0]}, {compiler})"
    if version < (3, 10):
        report.fail(f"{label} - quá cũ", f"Cài Python {RECOMMENDED_PYTHON} từ python.org")
    elif version >= (3, 15):
        report.warn(f"{label} - mới hơn bản đã kiểm thử", f"Nên dùng Python {RECOMMENDED_PYTHON}")
    else:
        report.ok(label)

    # Python của MSYS2/MinGW/Cygwin không cài được wheel Windows của bcrypt, cryptography...
    if sys.platform == "win32" and "MSC" not in compiler:
        report.fail(
            f"Đang dùng Python không phải bản chính thức của python.org: {sys.base_prefix}",
            f"Xoá .venv rồi tạo lại bằng: py -{RECOMMENDED_PYTHON} -m venv .venv",
        )
    if platform.architecture()[0] != "64bit":
        report.warn("Đang dùng Python 32-bit", "Cài bản Python 64-bit")

    if sys.prefix == sys.base_prefix:
        report.fail(
            "Chưa kích hoạt virtual environment (đang dùng Python hệ thống)",
            r"Chạy: .\.venv\Scripts\Activate.ps1",
        )
    else:
        report.ok(f"Đang chạy trong venv: {sys.prefix}")
        if Path(sys.prefix).resolve() != (ROOT / ".venv").resolve():
            report.warn(
                "venv đang dùng không phải thư mục .venv của dự án",
                r"Kích hoạt đúng venv: .\.venv\Scripts\Activate.ps1",
            )


# ---------------------------------------------------------------------------
# 2. Thư viện
# ---------------------------------------------------------------------------
def check_packages(report):
    report.section("2. Thư viện Python")
    for file_name in REQUIREMENT_FILES:
        path = ROOT / file_name
        if not path.exists():
            report.fail(f"Không tìm thấy {file_name}")
            continue
        pins = read_pins(path)
        good = 0
        for name, wanted in pins:
            try:
                installed = metadata.version(name)
            except metadata.PackageNotFoundError:
                report.fail(f"Thiếu {name}=={wanted}", "python -m pip install -r requirements-dev.txt")
                continue
            if installed != wanted:
                report.warn(
                    f"{name} {installed} khác phiên bản đã ghim ({wanted})",
                    "python -m pip install -r requirements-dev.txt",
                )
            else:
                good += 1
        if good == len(pins):
            report.ok(f"{file_name}: {good}/{len(pins)} thư viện đúng phiên bản")

    broken = []
    for module in REQUIRED_MODULES:
        try:
            importlib.import_module(module)
        except Exception as exc:  # noqa: BLE001 - cần bắt mọi lỗi import (kể cả lỗi DLL)
            broken.append((module, exc))
    for module, exc in broken:
        hint = "python -m pip install -r requirements-dev.txt"
        if "Application Control" in str(exc):
            hint = ("Smart App Control của Windows chặn file .pyd. Chạy lại lệnh; nếu vẫn bị chặn, "
                    "xem mục 'Lỗi thường gặp' trong README")
        elif "too long" in str(exc):
            hint = r"Đường dẫn dự án quá dài - chuyển dự án về thư mục ngắn, ví dụ E:\BruteForceDetection"
        report.fail(f"Không import được '{module}': {exc}", hint)
    if not broken:
        report.ok(f"Import thành công {len(REQUIRED_MODULES)} module (kể cả module biên dịch C/Rust)")

    # Thử hash/verify thật để chắc chắn thư viện bcrypt hoạt động trên máy này.
    try:
        import bcrypt

        hashed = bcrypt.hashpw(b"phase1-selftest", bcrypt.gensalt(rounds=4))
        assert bcrypt.checkpw(b"phase1-selftest", hashed)
        assert not bcrypt.checkpw(b"wrong-password", hashed)
        report.ok("bcrypt hash + verify hoạt động đúng")
    except Exception as exc:  # noqa: BLE001
        report.fail(f"bcrypt không hoạt động: {exc}")


# ---------------------------------------------------------------------------
# 3. File cấu hình & .env
# ---------------------------------------------------------------------------
def check_files(report):
    report.section("3. File cấu hình")
    if (ROOT / ".env").exists():
        report.ok(".env tồn tại")
    else:
        report.fail("Chưa có file .env", "Copy-Item .env.example .env  rồi điền SECRET_KEY, DB_PASSWORD")

    gitignore = ROOT / ".gitignore"
    lines = gitignore.read_text(encoding="utf-8").splitlines() if gitignore.exists() else []
    if ".env" in (line.strip() for line in lines):
        report.ok(".gitignore đã loại trừ .env (bí mật không bị đẩy lên Git)")
    else:
        report.warn(".gitignore chưa loại trừ .env", "Thêm dòng '.env' vào .gitignore")


def check_config(report):
    report.section("4. Nạp cấu hình (config.py)")
    try:
        import config
    except Exception as exc:  # noqa: BLE001
        report.fail(f"Không import được config.py: {exc}")
        return None
    try:
        cfg = config.get_config()
    except config.ConfigError as exc:
        report.fail(f"Cấu hình không hợp lệ: {exc}")
        return None

    report.ok(f"Nạp cấu hình thành công (APP_ENV={cfg.ENV_NAME})")
    for key, value in cfg.public_summary().items():
        report.info(f"{key:<22} = {value}")

    policy = cfg.SECURITY_POLICY
    report.info(
        f"Chính sách: khoá tài khoản sau {policy.account_fail_threshold} lần sai/"
        f"{policy.account_fail_window_minutes} phút trong {policy.account_lock_minutes} phút; "
        f"IP đáng ngờ {policy.ip_suspicious_threshold}/{policy.ip_suspicious_window_minutes}p, "
        f"theo dõi {policy.ip_watch_threshold}/{policy.ip_watch_window_minutes}p, "
        f"chặn {policy.ip_block_threshold}/{policy.ip_block_window_minutes}p"
    )
    if cfg.TRUSTED_PROXY_COUNT > 0:
        report.warn(
            f"TRUSTED_PROXY_COUNT={cfg.TRUSTED_PROXY_COUNT}: app sẽ tin header X-Forwarded-For",
            "Chỉ đặt > 0 khi app thật sự chạy sau reverse proxy; nếu không, kẻ tấn công giả được IP",
        )
    if cfg.ENV_NAME == "production" and cfg.RATELIMIT_STORAGE_URI.startswith("memory://"):
        report.warn("Rate limit lưu trong RAM: mỗi process đếm riêng", "Dùng Redis khi chạy nhiều worker")
    return cfg


# ---------------------------------------------------------------------------
# 5. MySQL
# ---------------------------------------------------------------------------
_MYSQL_HINTS = {
    1044: "User chưa được cấp quyền trên database -> chạy: python scripts/setup_database.py",
    1045: "Sai DB_USER/DB_PASSWORD hoặc user chưa được tạo -> chạy: python scripts/setup_database.py",
    1049: "Database chưa tồn tại -> chạy: python scripts/setup_database.py",
    2003: "MySQL chưa chạy -> mở XAMPP Control Panel, bấm Start ở dòng MySQL",
}


def check_mysql(report, cfg):
    report.section("5. MySQL / MariaDB")
    from sqlalchemy.engine import make_url

    url = make_url(cfg.SQLALCHEMY_DATABASE_URI)
    if not url.drivername.startswith("mysql"):
        report.info(f"Không dùng MySQL ({url.drivername}) - bỏ qua")
        return
    host, port = url.host or "127.0.0.1", url.port or 3306

    try:
        with socket.create_connection((host, port), timeout=3):
            pass
        report.ok(f"MySQL đang lắng nghe tại {host}:{port}")
    except OSError as exc:
        report.fail(f"Không kết nối được tới {host}:{port} ({exc})", _MYSQL_HINTS[2003])
        return

    import pymysql

    try:
        conn = pymysql.connect(
            host=host, port=port, user=url.username, password=url.password or "",
            database=url.database, charset="utf8mb4", connect_timeout=5,
        )
    except pymysql.err.OperationalError as exc:
        code = exc.args[0] if exc.args else None
        message = exc.args[1] if len(exc.args) > 1 else str(exc)
        report.fail(f"Đăng nhập MySQL thất bại (mã {code}): {message}", _MYSQL_HINTS.get(code))
        return

    with conn, conn.cursor() as cur:
        cur.execute("SELECT VERSION(), DATABASE(), @@character_set_database, @@collation_database")
        version, database, charset, collation = cur.fetchone()
        report.ok(f"Đăng nhập bằng user '{url.username}' thành công - server {version}")
        if charset == "utf8mb4":
            report.ok(f"Database '{database}' dùng {charset} / {collation}")
        else:
            report.warn(
                f"Database '{database}' dùng {charset} (nên là utf8mb4)",
                f"ALTER DATABASE `{database}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci",
            )

        if (url.username or "").lower() == "root":
            report.warn("Ứng dụng đang dùng root (vi phạm Least Privilege)",
                        "Đặt DB_USER=bf_app và chạy python scripts/setup_database.py")
        cur.execute("SHOW GRANTS FOR CURRENT_USER()")
        grants = [_GRANT_HASH_RE.sub("IDENTIFIED BY PASSWORD '***'", row[0]) for row in cur.fetchall()]
        if any("ON *.*" in g and "USAGE" not in g for g in grants):
            report.warn("User có quyền trên TOÀN BỘ server (*.*)",
                        "Chỉ cấp quyền trên database của dự án (setup_database.py làm sẵn)")
        else:
            report.ok("User chỉ có quyền trên database của dự án (Least Privilege)")
        for grant in grants:
            report.info(grant)

        cur.execute("SHOW TABLES")
        tables = sorted(row[0] for row in cur.fetchall())
        expected = {"users", "login_attempts", "security_logs", "blocked_ips"}
        if expected.issubset(tables):
            report.ok(f"Đã có đủ bảng: {', '.join(sorted(expected))}")
        else:
            report.warn(f"Chưa đủ bảng (hiện có: {', '.join(tables) or 'không có'})",
                        "Chạy: flask --app run init-db")

        # MySQL mặc định của XAMPP nghe trên mọi card mạng -> máy khác (kể cả Kali) truy cập được.
        cur.execute("SHOW VARIABLES LIKE 'bind_address'")
        row = cur.fetchone()
        if row is None:
            report.info("Không đọc được bind_address - kiểm tra thủ công bằng: netstat -ano | findstr :3306")
        elif row[1] in ("127.0.0.1", "localhost", "::1"):
            report.ok(f"MySQL chỉ nghe trên {row[1]} (không lộ ra mạng)")
        else:
            report.warn(
                f"MySQL nghe trên '{row[1] or '*'}' - máy khác trong mạng (kể cả Kali) có thể kết nối",
                r"Thêm 'bind-address=127.0.0.1' dưới [mysqld] trong C:\xampp\mysql\bin\my.ini rồi Stop/Start MySQL",
            )


def main():
    parser = argparse.ArgumentParser(description="Kiểm tra môi trường dự án BruteForceDetection")
    parser.add_argument("--skip-db", action="store_true", help="Bỏ qua kiểm tra MySQL")
    args = parser.parse_args()

    report = Report()
    print(f"Dự án: {ROOT}")
    check_python(report)
    check_packages(report)
    check_files(report)
    cfg = check_config(report)
    if args.skip_db:
        report.section("5. MySQL / MariaDB")
        report.info("Bỏ qua theo yêu cầu (--skip-db)")
    elif cfg is not None:
        check_mysql(report, cfg)

    counts = report.counts
    print(f"\nKết quả: {counts['OK']} OK, {counts['WARN']} WARN, {counts['FAIL']} FAIL")
    if counts["FAIL"]:
        print("=> CHƯA ĐẠT: sửa các mục [FAIL] rồi chạy lại.")
        return 1
    print("=> ĐẠT: môi trường sẵn sàng.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
