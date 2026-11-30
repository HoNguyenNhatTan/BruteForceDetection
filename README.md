# BruteForce Shield

**Xây dựng website đăng nhập tích hợp hệ thống phát hiện và ngăn chặn tấn công Brute Force bằng Python Flask và MySQL**
*Development of a Web Authentication System Integrated with Brute Force Attack Detection and Prevention Using Python Flask and MySQL*

> Dự án thực hành chuyên ngành An ninh mạng. Mọi hoạt động kiểm thử tấn công chỉ thực hiện trên
> `localhost` hoặc hệ thống lab do bạn quản lý.

| Tài liệu | Nội dung |
|---|---|
| [docs/ERD.md](docs/ERD.md) | Sơ đồ ERD, quan hệ, index (Giai đoạn 2) |
| [database/schema.sql](database/schema.sql) | Câu lệnh CREATE TABLE cho MySQL/phpMyAdmin |
| [docs/TEST_PLAN.md](docs/TEST_PLAN.md) | 19 test case bảo mật, quy trình lab Kali + Burp Suite (Giai đoạn 10) |

---

## 1. Tính năng

| Nhóm | Chức năng |
|---|---|
| **Người dùng** | Đăng ký, đăng nhập, đăng xuất (POST + CSRF), ghi nhớ đăng nhập, User Dashboard (lịch sử đăng nhập của chính mình, cảnh báo lần sai), đổi mật khẩu (thu hồi mọi phiên khác) |
| **Phát hiện** | Chấm điểm rủi ro 0-100 theo 5 tiêu chí: tần suất theo IP, tốc độ/phút, số tài khoản bị thử từ 1 IP, số lần sai trên 1 tài khoản, số IP cùng nhắm 1 tài khoản. Phân loại: Brute Force, Password Spraying, Distributed Brute Force, Automated Attack |
| **Ngăn chặn** | Rate limiting theo IP, progressive delay (429 + Retry-After, không sleep), CAPTCHA tự sinh, khoá tài khoản tạm thời lũy tiến, chặn IP tạm thời, tự hết hạn, allowlist, admin mở khoá / gỡ chặn / chặn thủ công |
| **Logging** | `login_attempts` + `security_logs` (Event ID, user, IP, User-Agent, thời gian, trạng thái, lý do, loại tấn công, risk score, hành động) + file `logs/security.log` |
| **Admin SOC** | 7 KPI, 5 biểu đồ, tự làm mới 30s, cảnh báo toast thời gian thực, mức đe doạ; Security Events, Login Attempts, IP Monitoring, Blocked IPs, User Management, Policy; tìm kiếm, lọc theo thời gian/IP/trạng thái, xem chi tiết, xuất CSV |
| **Bảo vệ** | SQL Injection, XSS (+CSP), CSRF, Account Enumeration, Session Hijacking, Session Fixation, IP Spoofing, Race Condition, Open Redirect, Clickjacking, CSV Injection, DoS do khoá tài khoản |

## 2. Kiến trúc

```
Trình duyệt ──HTTP──► Flask (Application Factory)
                        │  before_request: Rate Limit → Session Guard → (auth) IP Block → CSRF
                        ▼
   ┌──────────── Blueprints ─────────────┐
   │ auth/  (login, register, captcha)   │──► auth/service.py ─┐
   │ main/  (user dashboard, profile)    │                     │
   │ admin/ (SOC dashboard, quản trị)    │──► admin/services.py│
   └─────────────────────────────────────┘                     ▼
                                   security/ ─ detection.py  (chấm điểm rủi ro)
                                               prevention.py (khoá, chặn, delay, CAPTCHA)
                                               audit_log.py  (ghi log)
                                               captcha.py, passwords.py, session_guard.py,
                                               network.py (IP an toàn), headers.py (CSP...)
                                                     │ SQLAlchemy ORM (bound parameters)
                                                     ▼
                                  MySQL/MariaDB  bruteforce_db (InnoDB, utf8mb4)
```

### Cấu trúc thư mục

```
BruteForceDetection/
├── app/
│   ├── __init__.py            Application Factory (create_app)
│   ├── extensions.py          db, bcrypt, login_manager, csrf, limiter
│   ├── models.py              User, LoginAttempt, SecurityLog, BlockedIP + hằng số
│   ├── timeutil.py            Thời gian UTC / giờ hiển thị
│   ├── errors.py              Trang lỗi + log CSRF / 429
│   ├── cli.py                 Lệnh quản trị (init-db, create-admin, unlock-user...)
│   ├── template_helpers.py    Filter Jinja (giờ địa phương, màu mức độ)
│   ├── auth/                  forms.py, service.py (luồng đăng nhập), routes.py
│   ├── main/                  User Dashboard, Profile
│   ├── admin/                 routes.py, services.py (thống kê, CSV), forms.py
│   ├── security/              detection, prevention, audit_log, captcha, passwords,
│   │                          session_guard, network, headers
│   ├── templates/             base, auth_base, _macros, auth/, main/, admin/, errors/
│   └── static/                css/app.css, js/app.js, js/dashboard.js, images/logo.svg
├── database/schema.sql        Sinh tự động từ models.py
├── docs/                      ERD.md, TEST_PLAN.md
├── scripts/                   check_env.py, setup_database.py
├── tests/                     113 test (pytest)
├── config.py                  Cấu hình tập trung + SecurityPolicy (ngưỡng BF_*)
├── run.py                     Điểm chạy ứng dụng
├── requirements.txt / requirements-dev.txt
├── .env.example               Mẫu cấu hình  (.env thật không commit)
└── pytest.ini, .gitignore, .vscode/settings.json
```

**Các điểm khác so với cấu trúc đề xuất ban đầu (kèm lý do):**

* `init.py` trong đề bài là `__init__.py`, do Markdown làm mất dấu gạch dưới.
* `security/logging.py` đổi thành `security/audit_log.py`, vì tên cũ trùng module `logging` có sẵn của Python.
* Thêm blueprint `main/` cho trang của người dùng thường, tách khỏi `auth/` (xác thực) và `admin/` (quản trị).
* Thêm `auth/service.py`, `admin/services.py`: tách nghiệp vụ khỏi route, giúp test dễ hơn.
* Thêm thư viện: **Flask-WTF** (CSRF + validate form), **PyMySQL** (driver), **captcha + Pillow** (CAPTCHA offline), **pytest**.

## 3. Cài đặt (Giai đoạn 1-3)

**Yêu cầu**: Python **3.13** 64-bit (python.org), XAMPP (MariaDB + phpMyAdmin), VS Code.
Đặt dự án ở **đường dẫn ngắn**, ví dụ `E:\BruteForceDetection`.

Chạy trong PowerShell tại thư mục dự án:

```powershell
# 1. Tạo venv bằng Python chính thức (KHÔNG dùng lệnh "python" nếu nó trỏ sang MSYS2)
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Cài thư viện
python -m pip install --upgrade pip
python -m pip install -r requirements-dev.txt

# 3. (Máy bật Smart App Control) cài SQLAlchemy bản thuần Python để không bị chặn file .pyd
$env:DISABLE_SQLALCHEMY_CEXT = "1"
python -m pip install --force-reinstall --no-deps --no-binary sqlalchemy SQLAlchemy==2.1.9

# 4. Tạo .env và sinh bí mật
Copy-Item .env.example .env
python -c "import secrets; print(secrets.token_hex(32))"       # dán vào SECRET_KEY=
python -c "import secrets; print(secrets.token_urlsafe(18))"   # dán vào DB_PASSWORD=

# 5. XAMPP Control Panel -> Start MySQL. Tạo database + user riêng bf_app
python scripts/setup_database.py

# 6. Tạo bảng, tạo tài khoản admin
python -m flask --app run init-db
python -m flask --app run create-admin

# 7. Kiểm tra môi trường và chạy test
python scripts/check_env.py
python -m pytest -v

# 8. Chạy website
python run.py        # mở http://127.0.0.1:5000
```

**Tạo database bằng phpMyAdmin** (thay cho bước 5): vào tab *SQL* chạy lệnh dưới, thay `<MẬT_KHẨU>` bằng `DB_PASSWORD` trong `.env`. Sau đó vào tab *Import* chọn [database/schema.sql](database/schema.sql), hoặc chạy `init-db`.

```sql
CREATE DATABASE IF NOT EXISTS `bruteforce_db` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS 'bf_app'@'localhost' IDENTIFIED BY '<MẬT_KHẨU>';
CREATE USER IF NOT EXISTS 'bf_app'@'127.0.0.1' IDENTIFIED BY '<MẬT_KHẨU>';
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX, DROP, REFERENCES ON `bruteforce_db`.* TO 'bf_app'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX, DROP, REFERENCES ON `bruteforce_db`.* TO 'bf_app'@'127.0.0.1';
FLUSH PRIVILEGES;
```

**Gia cố MySQL của XAMPP (làm trước khi đưa Kali vào lab)**: mở `C:\xampp\mysql\bin\my.ini`, thêm `bind-address=127.0.0.1` dưới `[mysqld]`, rồi Stop/Start MySQL. Kiểm tra bằng `netstat -ano | findstr :3306`.

### Lệnh quản trị (CLI)

| Lệnh | Tác dụng |
|---|---|
| `python -m flask --app run init-db` | Tạo bảng (không xoá dữ liệu) |
| `python -m flask --app run create-admin` | Tạo admin / đặt lại mật khẩu admin (nhập ẩn) |
| `python -m flask --app run unlock-user <username>` | Mở khoá tài khoản khi chính admin bị khoá |
| `python -m flask --app run unblock-ip <ip>` | Gỡ chặn IP khi IP của admin bị chặn |
| `python -m flask --app run export-schema` | Sinh lại `database/schema.sql` |
| `python -m flask --app run show-policy` | In chính sách Brute Force đang áp dụng |
| `python -m flask --app run purge-logs --days 90` | Xoá log cũ (có hỏi xác nhận) |

## 4. Brute Force Detection Engine (Giai đoạn 6) - `app/security/detection.py`

Sau **mỗi** lần đăng nhập thất bại hoặc bị chặn, engine thu thập số liệu từ `login_attempts`, rồi chấm điểm bằng một hàm thuần (`evaluate`, không truy cập DB, có unit test riêng):

| Tiêu chí | Điểm | Kết luận |
|---|---|---|
| Số lần thất bại của IP trong cửa sổ theo dõi | 3 điểm/lần, tối đa 30 | ≥ 5/5 phút → **SUSPICIOUS**; ≥ 10/10 phút → **WATCH** (bắt CAPTCHA); ≥ 20/10 phút → **chặn IP** |
| Tốc độ ≥ `BF_VELOCITY_PER_MINUTE` lần/phút | +20 | **AUTOMATED_ATTACK** |
| 1 IP thử ≥ 5 username khác nhau / 10 phút | +30 | **PASSWORD_SPRAYING** (credential stuffing) |
| Số lần sai mật khẩu của 1 tài khoản | 5 điểm/lần, tối đa 25 | ≥ 5/5 phút → **BRUTE_FORCE** + khoá tài khoản |
| ≥ 3 IP khác nhau cùng thử 1 tài khoản | +15 | **DISTRIBUTED_BRUTE_FORCE** |

Mức rủi ro: ≥ 40 MEDIUM, ≥ 70 HIGH, ≥ 90 CRITICAL (chặn IP ngay). Mọi ngưỡng nằm trong `SecurityPolicy` ([config.py](config.py)), đổi bằng biến `BF_*` trong `.env`. Khi nạp, chương trình kiểm tra miền giá trị và tính nhất quán giữa các ngưỡng.

Để tránh "bão log", mỗi loại cảnh báo chỉ được ghi **1 lần mỗi IP trong mỗi cửa sổ thời gian**.

## 5. Prevention Engine (Giai đoạn 7) - `app/security/prevention.py`

Thứ tự xử lý một request POST /login (`app/auth/service.py`):

1. **Rate limit** (Flask-Limiter): 10 lần/phút, 100 lần/giờ mỗi IP → 429.
2. **IP đang bị chặn?** → trang 403, hiện giờ hết hạn.
3. **CSRF token** hợp lệ?
4. **Progressive delay**: từ lần sai thứ 2 của IP phải đợi 1s, 2s, 4s... (tối đa 30s). Request đến sớm bị trả về 429 + `Retry-After`. Server **không sleep**, nên không bị chiếm worker.
5. **Khoá tài khoản?** Áp dụng cho cả "khoá ảo" với username không tồn tại.
6. **CAPTCHA** khi IP/tài khoản đã sai ≥ 3 lần hoặc tài khoản đang khoá. Đáp án giữ ở server (HMAC), dùng một lần, hết hạn sau 5 phút.
7. **Ngoại lệ IP quen**: tài khoản đang khoá nhưng IP đã từng đăng nhập thành công trong 30 ngày + đã giải CAPTCHA → được thử mật khẩu.
8. **bcrypt** kiểm tra mật khẩu. Username không tồn tại vẫn chạy bcrypt với hash giả, nên thời gian phản hồi như nhau.
9. Ghi log → Detection Engine → khoá tài khoản (5 → 10 → 20... tối đa 60 phút) / chặn IP 30 phút.

**Chống DoS người dùng hợp lệ** (yêu cầu của đề bài): khoá chỉ tạm thời và tự hết hạn. Thử tiếp trong lúc khoá **không** kéo dài thời gian khoá. Delay tính theo IP kẻ tấn công. IP quen của nạn nhân vẫn đăng nhập được.

**Chống Race Condition**: khi sai mật khẩu, dòng `users` được khoá bằng `SELECT ... FOR UPDATE` (InnoDB) với mức cô lập `READ COMMITTED`. Các request song song phải xếp hàng, nên bộ đếm không mất lượt. Test `test_concurrent_failures_are_counted_exactly` gửi 10 request đồng thời trên MariaDB → `failed_attempts = 10`.

## 6. Bảng đối chiếu mối đe doạ → biện pháp

| Mối đe doạ | Biện pháp trong dự án |
|---|---|
| Brute Force / Password Spraying | Detection Engine + khoá tài khoản + chặn IP + delay + CAPTCHA + rate limit |
| Account Enumeration | Một thông báo lỗi chung; khoá ảo; bcrypt giả cho user không tồn tại; đăng ký trả lời "không khả dụng" |
| SQL Injection | 100% ORM với bound parameters; tên DB/user trong DDL được kiểm tra bằng regex; user MySQL chỉ có quyền trên `bruteforce_db` |
| XSS | Jinja2 auto-escape; regex username; CSP không có `unsafe-inline`; cookie `HttpOnly` |
| CSRF | Flask-WTF `CSRFProtect` cho mọi POST; `SameSite=Lax`; logout chỉ nhận POST |
| Session Hijacking / Fixation | Phiên gắn với IP + User-Agent (`session_guard.py`); `session.clear()` khi đăng nhập; phiên hết hạn sau 30 phút; `session_version` để thu hồi phiên khi đổi mật khẩu / đổi quyền / vô hiệu hoá |
| IP Spoofing | Không đọc `X-Forwarded-For`; chỉ bật `ProxyFix` khi `TRUSTED_PROXY_COUNT > 0` |
| Lộ bí mật | `.env` + `.gitignore`; `SECRET_KEY` yếu bị từ chối; không log mật khẩu; che mật khẩu khi in cấu hình |
| RCE qua debugger | Từ chối khởi động nếu `APP_DEBUG=true` mà `APP_HOST` không phải loopback |
| Open Redirect / Clickjacking / CSV Injection | Kiểm tra `next`; `X-Frame-Options: DENY`; thêm `'` trước ô bắt đầu bằng `= + - @` |

## 7. Lỗi thường gặp

| Triệu chứng | Nguyên nhân | Cách sửa |
|---|---|---|
| `python --version` ra 3.14 của `C:\msys64` | Python MSYS2 đứng trước trong PATH | Luôn tạo venv bằng `py -3.13 -m venv .venv` |
| `Activate.ps1 cannot be loaded` | Execution Policy | `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` (chỉ cửa sổ hiện tại) |
| `DLL load failed ... An Application Control policy has blocked this file` | Smart App Control chặn file `.pyd` | Chạy lại lệnh; với SQLAlchemy làm bước 3 ở mục Cài đặt. Không cần tắt Smart App Control |
| `DLL load failed ... filename or extension is too long` | Đường dẫn dự án quá dài | Chuyển dự án về `E:\BruteForceDetection` |
| `create-admin` báo thành công nhưng đăng nhập sai | Pipe từ PowerShell chèn BOM | Đã xử lý trong code; hoặc chạy `create-admin` không kèm `--password-stdin` để nhập tay |
| `ConfigError: Thiếu ... SECRET_KEY` | Chưa có `.env` | Bước 4 |
| `(2003) Can't connect to MySQL` | MySQL chưa chạy | XAMPP → Start MySQL |
| `(1045) Access denied for user 'bf_app'` | Đổi `DB_PASSWORD` mà chưa đồng bộ | `python scripts/setup_database.py` |
| Chính admin bị khoá / IP bị chặn khi test | Test từ cùng máy | `python -m flask --app run unlock-user <tên>` / `unblock-ip 127.0.0.1`, hoặc đặt `IP_ALLOWLIST` |
| Biểu đồ không hiện | Máy không có Internet nên không tải được Chart.js từ CDN | Có mạng là hiện; bảng số liệu vẫn hoạt động |
| Bị đăng xuất khi đổi mạng Wi-Fi | Session Guard thấy IP đổi | Hành vi đúng thiết kế (chống Session Hijacking) |

## 8. Ảnh minh chứng nên chụp

| Giai đoạn | Ảnh |
|---|---|
| 1 | `py -0p`, terminal có `(.venv)`, kết quả `pip install`, `check_env.py` → **ĐẠT** |
| 2 | phpMyAdmin: database `bruteforce_db`, tab Structure của 4 bảng, **Designer** (ERD), User accounts có `bf_app` |
| 3 | `init-db`, `python run.py` chạy server |
| 4 | Trang Login, Register (desktop + thu nhỏ cửa sổ để thấy responsive) |
| 5 | Đăng nhập thành công, User Dashboard, Profile đổi mật khẩu, user thường vào `/admin` bị 403 |
| 6-7 | Thông báo chờ N giây (429), CAPTCHA xuất hiện, tài khoản bị khoá, trang IP bị chặn |
| 8 | Security Events có đủ cột, chi tiết sự kiện, file CSV mở bằng Excel |
| 9 | Admin Dashboard (KPI + 5 biểu đồ + banner "Phát hiện tấn công"), IP Monitoring, Blocked IPs, Users, toast cảnh báo |
| 10 | Kết quả `pytest -v`, các bước TC-01 → TC-19 trong [docs/TEST_PLAN.md](docs/TEST_PLAN.md), Burp HTTP history |

## 9. Hạn chế & hướng phát triển (Giai đoạn 11)

* Rate limit và kho CAPTCHA lưu trong RAM của 1 process. Khi chạy nhiều worker (Waitress/Gunicorn) nên chuyển sang Redis.
* Người dùng sau cùng một NAT (phòng lab, ký túc xá) chung một IP, nên có thể bị coi là một nguồn. Đã giảm thiểu bằng `IP_ALLOWLIST` và chặn có thời hạn.
* Chưa có MFA/TOTP, xác thực email, quên mật khẩu.
* Chính sách đổi qua `.env` (cần khởi động lại); có thể nâng cấp thành bảng `security_settings` để admin chỉnh trên giao diện.
* Triển khai thật cần HTTPS (`SESSION_COOKIE_SECURE=true`, `APP_ENV=production`) và reverse proxy (đặt `TRUSTED_PROXY_COUNT=1`).
