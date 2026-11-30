"""
scripts/setup_database.py - Tạo database và tài khoản MySQL RIÊNG cho ứng dụng.

Chạy tại thư mục gốc dự án (trong venv), khi MySQL của XAMPP đang chạy:
    python scripts/setup_database.py              # hỏi mật khẩu root (XAMPP mặc định trống -> Enter)
    python scripts/setup_database.py --no-prompt  # lấy mật khẩu root từ biến MYSQL_ROOT_PASSWORD

* DB_HOST, DB_PORT, DB_NAME, DB_USER, DB_PASSWORD được đọc từ .env -> mật khẩu chỉ nằm ở MỘT nơi.
* Idempotent: chạy lại nhiều lần không lỗi; mỗi lần chạy sẽ đồng bộ lại mật khẩu theo .env.
* Least Privilege: ứng dụng KHÔNG dùng root. User ứng dụng chỉ có quyền trên đúng database
  của dự án - không có GRANT OPTION, FILE, SUPER, PROCESS hay quyền trên database khác.
"""

import argparse
import getpass
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

import pymysql  # noqa: E402  (import sau khi đã chỉnh sys.path)

from config import ConfigError, env_int, env_str  # noqa: E402

MIN_APP_PASSWORD_LENGTH = 12
_DB_NAME_RE = re.compile(r"[A-Za-z0-9_]{1,64}")
_DB_USER_RE = re.compile(r"[A-Za-z0-9_]{1,32}")
# Quyền tối thiểu để ứng dụng tạo bảng (flask init-db) và đọc/ghi dữ liệu.
APP_PRIVILEGES = "SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX, DROP, REFERENCES"
# Với MySQL, 'user'@'localhost' và 'user'@'127.0.0.1' là HAI tài khoản khác nhau
# -> tạo cả hai để kết nối TCP (127.0.0.1) và named pipe/socket (localhost) đều dùng được.
LOCAL_ACCOUNT_HOSTS = ("localhost", "127.0.0.1")
_LOCAL_DB_HOSTS = {"localhost", "127.0.0.1", "::1"}
_ERROR_HINTS = {
    1045: "Sai mật khẩu root. XAMPP mặc định để trống; nếu đã đặt mật khẩu thì nhập đúng mật khẩu đó.",
    2003: "MySQL chưa chạy -> mở XAMPP Control Panel và bấm Start ở dòng MySQL.",
}


def load_settings():
    """Đọc và kiểm tra thông tin DB từ biến môi trường (.env)."""
    settings = {
        "host": env_str("DB_HOST", "127.0.0.1"),
        "port": env_int("DB_PORT", 3306, min_value=1, max_value=65535),
        "name": env_str("DB_NAME", "bruteforce_db"),
        "user": env_str("DB_USER", required=True),
        "password": os.environ.get("DB_PASSWORD", ""),
    }
    if not _DB_NAME_RE.fullmatch(settings["name"]):
        raise ConfigError("DB_NAME chỉ được chứa chữ, số, dấu gạch dưới (tối đa 64 ký tự)")
    if not _DB_USER_RE.fullmatch(settings["user"]):
        raise ConfigError("DB_USER chỉ được chứa chữ, số, dấu gạch dưới (tối đa 32 ký tự)")
    if settings["user"].lower() == "root":
        raise ConfigError("DB_USER không được là root - hãy dùng tài khoản riêng, ví dụ bf_app")
    if len(settings["password"]) < MIN_APP_PASSWORD_LENGTH:
        raise ConfigError(
            f"DB_PASSWORD phải có ít nhất {MIN_APP_PASSWORD_LENGTH} ký tự. Sinh mật khẩu: "
            'python -c "import secrets; print(secrets.token_urlsafe(18))"'
        )
    if settings["host"] not in _LOCAL_DB_HOSTS:
        raise ConfigError("Script này chỉ dùng cho MySQL trên chính máy này (DB_HOST=127.0.0.1)")
    return settings


def create_database_and_user(cur, settings):
    """Tạo database + user và cấp quyền. Giá trị người dùng nhập luôn đi qua tham số %s."""
    db = settings["name"]   # đã kiểm tra bằng regex -> an toàn khi đặt trong dấu backtick
    cur.execute(
        f"CREATE DATABASE IF NOT EXISTS `{db}` "
        "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
    )
    print(f"[ OK ] Database `{db}` (utf8mb4_unicode_ci)")

    for account_host in LOCAL_ACCOUNT_HOSTS:
        account = (settings["user"], account_host)
        # %s được PyMySQL escape thành chuỗi SQL hợp lệ -> không thể chèn lệnh qua giá trị .env
        cur.execute("CREATE USER IF NOT EXISTS %s@%s IDENTIFIED BY %s", (*account, settings["password"]))
        cur.execute("ALTER USER %s@%s IDENTIFIED BY %s", (*account, settings["password"]))
        cur.execute(f"GRANT {APP_PRIVILEGES} ON `{db}`.* TO %s@%s", account)
        print(f"[ OK ] User '{account[0]}'@'{account_host}' - quyền: {APP_PRIVILEGES} trên `{db}`.*")
    cur.execute("FLUSH PRIVILEGES")


def verify_app_login(settings):
    """Đăng nhập lại bằng chính user ứng dụng để chắc chắn mọi thứ hoạt động."""
    conn = pymysql.connect(
        host=settings["host"], port=settings["port"], user=settings["user"],
        password=settings["password"], database=settings["name"], charset="utf8mb4",
        connect_timeout=5,
    )
    with conn, conn.cursor() as cur:
        cur.execute("SELECT CURRENT_USER(), DATABASE(), VERSION()")
        current_user, database, version = cur.fetchone()
    print(f"[ OK ] Đăng nhập thử bằng {current_user} vào `{database}` thành công (server {version})")


def main():
    parser = argparse.ArgumentParser(description="Tạo database và user MySQL cho dự án")
    parser.add_argument("--root-user", default="root", help="Tài khoản quản trị MySQL (mặc định: root)")
    parser.add_argument(
        "--no-prompt", action="store_true",
        help="Không hỏi mật khẩu; đọc từ biến môi trường MYSQL_ROOT_PASSWORD (mặc định rỗng)",
    )
    args = parser.parse_args()

    try:
        settings = load_settings()
    except ConfigError as exc:
        print(f"[FAIL] {exc}")
        return 1

    if args.no_prompt:
        root_password = os.environ.get("MYSQL_ROOT_PASSWORD", "")
    else:
        root_password = getpass.getpass(
            f"Mật khẩu MySQL của '{args.root_user}' (XAMPP mặc định để trống -> nhấn Enter): "
        )

    try:
        admin = pymysql.connect(
            host=settings["host"], port=settings["port"], user=args.root_user,
            password=root_password, charset="utf8mb4", connect_timeout=5, autocommit=True,
        )
    except pymysql.err.OperationalError as exc:
        code = exc.args[0] if exc.args else None
        print(f"[FAIL] Không đăng nhập được bằng '{args.root_user}' (mã {code}): {exc}")
        if code in _ERROR_HINTS:
            print(f"       -> Cách sửa: {_ERROR_HINTS[code]}")
        return 1

    try:
        with admin, admin.cursor() as cur:
            create_database_and_user(cur, settings)
        verify_app_login(settings)
    except pymysql.MySQLError as exc:
        print(f"[FAIL] Lỗi MySQL: {exc}")
        return 1

    print("\nHoàn tất. Bước tiếp theo: flask --app run init-db")
    return 0


if __name__ == "__main__":
    sys.exit(main())
