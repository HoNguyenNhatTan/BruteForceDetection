# HƯỚNG DẪN CHẠY CODE – BruteForce Shield

> File ghi nhớ cách chạy dự án. Thư mục dự án: `E:\BruteForceDetection`
> Địa chỉ website: **http://127.0.0.1:5000**

---

## A. MỖI LẦN CHẠY (dùng hằng ngày)

### Bước 1 – Bật MySQL
Mở **XAMPP Control Panel** → bấm **Start** ở dòng **MySQL**.
(Không cần bật Apache. Nếu lỡ bật Apache và thấy lỗi *Bad Image php_...dll* thì bấm OK rồi Stop Apache.)

### Bước 2 – Mở dự án trong VS Code
**File → Open Folder…** → chọn `E:\BruteForceDetection`

### Bước 3 – Mở Terminal
**Terminal → New Terminal** → đầu dòng hiện `PS E:\BruteForceDetection>`

### Bước 4 – Bật môi trường ảo (venv)
```powershell
.\.venv\Scripts\Activate.ps1
```
=> Đúng khi đầu dòng có thêm chữ **`(.venv)`**

### Bước 5 – Chạy website
```powershell
python run.py
```
=> Đúng khi thấy dòng `Running on http://127.0.0.1:5000`
⚠ **Không đóng** cửa sổ terminal này trong lúc dùng website.

### Bước 6 – Mở trình duyệt
Vào **http://127.0.0.1:5000** → đăng nhập bằng tài khoản admin bạn đã tạo.

### Tắt
1. Trong terminal đang chạy website: bấm **Ctrl + C**
2. XAMPP Control Panel → **Stop** MySQL

---

## B. LỆNH CHỈ DÙNG KHI CẦN

Chạy trong **một terminal khác** (bấm dấu **+** trên khung Terminal), nhớ gõ lại lệnh ở Bước 4 trước.

| Khi nào | Lệnh |
|---|---|
| Tạo tài khoản admin / quên mật khẩu admin | `python -m flask --app run create-admin` |
| Tài khoản bị khoá do nhập sai nhiều lần | `python -m flask --app run unlock-user <tên-tài-khoản>` |
| IP máy mình bị chặn (trang báo "IP đang bị tạm chặn") | `python -m flask --app run unblock-ip 127.0.0.1` |
| Xem chính sách chống Brute Force đang dùng | `python -m flask --app run show-policy` |
| Chạy bộ test tự động | `python -m pytest -v` |
| Kiểm tra môi trường có đủ chưa | `python scripts/check_env.py` |

Khi `create-admin` hỏi mật khẩu: gõ vào **không hiện ký tự** là bình thường.
Mật khẩu cần ≥ 8 ký tự, có cả chữ và số, không chứa tên đăng nhập.

---

## C. CÀI LẠI TỪ ĐẦU (máy mới / tải code từ GitHub về)

Làm **một lần duy nhất**, trong terminal tại thư mục dự án (đặt ở đường dẫn ngắn, ví dụ `E:\BruteForceDetection`):

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
$env:DISABLE_SQLALCHEMY_CEXT = "1"
python -m pip install --force-reinstall --no-deps --no-binary sqlalchemy SQLAlchemy==2.1.9
Copy-Item .env.example .env
```

Mở file `.env`, điền 2 dòng (sinh giá trị ngẫu nhiên bằng 2 lệnh dưới, copy kết quả dán vào):
```powershell
python -c "import secrets; print(secrets.token_hex(32))"
python -c "import secrets; print(secrets.token_urlsafe(18))"
```
- Kết quả lệnh 1 → dán sau `SECRET_KEY=`
- Kết quả lệnh 2 → dán sau `DB_PASSWORD=`

Bật MySQL trong XAMPP rồi chạy:
```powershell
python scripts/setup_database.py
python -m flask --app run init-db
python -m flask --app run create-admin
python run.py
```
(`setup_database.py` hỏi mật khẩu root MySQL: XAMPP mặc định để trống → nhấn **Enter**.)

---

## D. LỖI HAY GẶP

| Thấy lỗi | Cách sửa |
|---|---|
| `Activate.ps1 cannot be loaded because running scripts is disabled` | Chạy `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` rồi chạy lại Bước 4 |
| `No module named 'flask'` | Chưa làm Bước 4 (chưa có chữ `(.venv)`) |
| `Can't connect to MySQL server` (2003) | Chưa Start MySQL trong XAMPP |
| `Access denied for user 'bf_app'` (1045) | Chạy `python scripts/setup_database.py` |
| `Address already in use` / cổng 5000 bận | Website đang chạy ở terminal khác → dùng luôn, hoặc Ctrl + C ở terminal đó |
| `DLL load failed ... Application Control policy has blocked this file` | Chạy lại lệnh; nếu lỗi ở SQLAlchemy thì chạy 2 dòng `DISABLE_SQLALCHEMY_CEXT` ở mục C |
| Popup *httpd.exe – Bad Image php_...dll* | Do Apache, dự án không cần Apache → OK và Stop Apache |
| Đăng nhập đúng mật khẩu mà vẫn báo sai | Tài khoản đang bị khoá 5 phút → đợi hoặc dùng lệnh `unlock-user` |
| Bị đăng xuất khi đổi mạng Wi-Fi | Bình thường – cơ chế chống đánh cắp phiên |

---

## E. NHỚ KỸ

- `.env` chứa mật khẩu → **không bao giờ** upload lên GitHub.
- Tài khoản đăng ký trên web luôn là **user**; admin chỉ tạo bằng lệnh `create-admin`.
- Thử tấn công (nhập sai nhiều lần) nên dùng **cửa sổ ẩn danh**, còn tab admin để xem Dashboard.
- Chỉ kiểm thử trên máy của bạn hoặc lab do bạn quản lý.
