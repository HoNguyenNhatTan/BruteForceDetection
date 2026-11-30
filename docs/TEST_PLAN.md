# Kế hoạch & kết quả kiểm thử bảo mật (Giai đoạn 10)

Kiểm thử gồm hai phần:

1. **Tự động (pytest)**: 113 test, chạy trên SQLite và trên MariaDB của XAMPP. Kết quả khi chạy trên máy phát triển ngày 30/11/2026:
   * SQLite: `112 passed, 1 skipped`. Test race condition cần MySQL nên bị bỏ qua.
   * MariaDB 10.11.16: `113 passed`.
2. **Thủ công trong lab**: máy Windows chạy ứng dụng, máy Kali Linux (VirtualBox/VMware, card **Host-Only**) truy cập bằng trình duyệt và Burp Suite Proxy. **Chỉ thực hiện trên lab do bạn quản lý.**

## Chuẩn bị lab

1. Xem IP card Host-Only của Windows bằng `ipconfig` (ví dụ `192.168.56.1`).
2. Sửa `.env`: `APP_HOST=192.168.56.1`, `APP_DEBUG=false`. Config sẽ **từ chối chạy** nếu bật debug trên IP mạng.
3. Cho phép cổng 5000 trên Windows Firewall, chỉ trong mạng Private/Host-Only.
4. `python run.py`, rồi trên Kali mở Firefox vào `http://192.168.56.1:5000/login`.
5. Burp Suite Community: Proxy → Intercept / HTTP history để **quan sát** request; dùng Repeater để **gửi lại 1 request đã sửa** khi kiểm tra CSRF/IP spoofing.
6. Wireshark (tuỳ chọn): lọc `tcp.port == 5000`. Thấy được form login ở dạng rõ, đây là minh chứng vì sao production bắt buộc HTTPS (`SESSION_COOKIE_SECURE=true`).

## Bảng test case

Cột **Actual Result / Status / Screenshot** để bạn điền khi chạy thủ công. Cột **Tự động** là test pytest đã kiểm chứng cùng hành vi.

| ID | Test Scenario | Các bước (thủ công) | Expected Result | Tự động (pytest) | Actual Result | Status | Screenshot |
|---|---|---|---|---|---|---|---|
| TC-01 | Đăng nhập hợp lệ | Đăng nhập bằng tài khoản đúng | 302 → Dashboard; `login_attempts` = SUCCESS; sự kiện LOGIN_SUCCESS | `test_login_success_redirects_and_logs` | | | tc01.png |
| TC-02 | Sai mật khẩu | Nhập sai 1 lần | 401, thông báo chung chung; FAILED / INVALID_CREDENTIALS | `test_failed_login_recorded_with_reason` | | | tc02.png |
| TC-03 | Sai liên tiếp | Nhập sai nhanh 3-4 lần | Từ lần thứ 3: "Vui lòng đợi N giây" (429, header Retry-After); từ lần thứ 3 xuất hiện CAPTCHA | `test_fast_retry_is_throttled_with_retry_after`, `test_captcha_required_after_three_failures` | | | tc03.png |
| TC-04 | Nhiều tài khoản từ 1 IP | Từ Kali thử ≥ 5 username khác nhau | Sự kiện PASSWORD_SPRAYING_DETECTED; IP lên IP Monitoring với trạng thái WATCH/SUSPICIOUS | `test_ip_is_blocked_after_threshold_and_spraying_detected` | | | tc04.png |
| TC-05 | Giới hạn số lần (rate limit) | Gửi > 10 request POST /login/phút | 429 "Quá nhiều yêu cầu"; sự kiện RATE_LIMITED | `test_rate_limit_rejects_burst` | | | tc05.png |
| TC-06 | Khoá tài khoản tạm thời | Sai 5 lần trên cùng tài khoản | ACCOUNT_LOCKED + BRUTE_FORCE_DETECTED; mật khẩu đúng từ IP lạ vẫn bị từ chối; trang Users hiện "Khoá đến ..." | `test_account_locks_after_five_wrong_passwords` | | | tc06.png |
| TC-07 | IP bị chặn | Tiếp tục sai đến ≥ 20 lần / 10 phút. Muốn demo nhanh thì tạm đặt `BF_IP_BLOCK_THRESHOLD=8`, `BF_IP_WATCH_THRESHOLD=6` trong `.env` | Trang "Địa chỉ IP đang bị tạm chặn" (403); IP_BLOCKED; xuất hiện ở Blocked IPs | `test_ip_is_blocked_after_threshold_and_spraying_detected` | | | tc07.png |
| TC-08 | Tự hết hạn khoá | Đợi 5 phút (tài khoản) / 30 phút (IP), hoặc giảm `BF_*_MINUTES` trong `.env` | Đăng nhập lại được; IP_BLOCK_EXPIRED | `test_lock_expires_automatically`, `test_ip_block_expires_automatically` | | | tc08.png |
| TC-09 | Ghi Security Logs | Mở Security Events, lọc theo IP Kali, xuất CSV | Đủ trường: Event ID, user, IP, User-Agent, thời gian, risk, attack type, action; không có mật khẩu | `test_passwords_are_never_written_to_logs`, `test_csv_export_neutralises_formulas` | | | tc09.png |
| TC-10 | Phân quyền User/Admin | Đăng nhập user thường, vào `/admin/` | 403; sự kiện ACCESS_DENIED | `test_normal_user_gets_403_and_is_logged` | | | tc10.png |
| TC-11 | SQL Injection | Username `admin' OR '1'='1' -- ` | 401 như sai mật khẩu; không lỗi 500; bảng `users` nguyên vẹn | `test_sql_injection_payload_is_treated_as_plain_text` | | | tc11.png |
| TC-12a | XSS | Đăng nhập với username `<script>alert(1)</script>`; admin mở Login Attempts | Hiển thị dạng chữ `&lt;script&gt;`, không chạy script; CSP chặn script inline | `test_stored_xss_payload_is_escaped`, `test_register_rejects_script_in_username` | | | tc12a.png |
| TC-12b | CSRF | Burp Repeater: xoá trường `csrf_token` rồi gửi lại POST /login | 400 "yêu cầu không hợp lệ (CSRF)"; sự kiện CSRF_VIOLATION | `test_csrf_token_is_required_when_enabled` | | | tc12b.png |
| TC-13 | Account Enumeration | So sánh phản hồi: user có thật/không có thật, sai mật khẩu/bị khoá | Cùng mã 401, cùng thông báo | `test_wrong_password_and_unknown_user_look_identical`, `test_unknown_username_gets_same_lock_response` | | | tc13.png |
| TC-14 | Giả mạo IP | Burp Repeater: thêm `X-Forwarded-For: 1.2.3.4` | Log vẫn ghi IP thật của Kali | `test_spoofed_x_forwarded_for_header_is_ignored` | | | tc14.png |
| TC-15 | Session Hijacking | Copy cookie `bfd_session` sang trình duyệt/máy khác | Phiên bị huỷ, chuyển về Login; sự kiện SESSION_ANOMALY | `test_session_protection_strong_drops_stolen_cookie` | | | tc15.png |
| TC-16 | Chống DoS khoá tài khoản | Kali làm khoá tài khoản X; chủ tài khoản đăng nhập từ máy quen + giải CAPTCHA | Chủ tài khoản vẫn vào được; Kali vẫn bị chặn | `test_trusted_ip_can_still_login_while_account_is_locked` | | | tc16.png |
| TC-17 | Race condition | 10 request sai gửi đồng thời | `failed_attempts` = đúng 10 | `test_concurrent_failures_are_counted_exactly` (MySQL) | | | tc17.png |
| TC-18 | Admin mở khoá / gỡ chặn | Users → Mở khoá; Blocked IPs → Gỡ chặn | Trạng thái đổi ngay; ACCOUNT_UNLOCKED / IP_UNBLOCKED | `test_admin_can_unlock_account`, `test_admin_can_block_and_unblock_ip` | | | tc18.png |
| TC-19 | Cookie & header bảo mật | Burp: xem response của /login | `HttpOnly`, `SameSite=Lax`, CSP, X-Frame-Options DENY | `test_security_headers_and_cookie_flags` | | | tc19.png |

## Lệnh chạy kiểm thử tự động

```powershell
python -m pytest -v
```

Chạy trên MySQL (cần một database test riêng, ví dụ `bruteforce_test`, đã cấp quyền cho `bf_app`):

```powershell
$env:TEST_DATABASE_URL = "mysql+pymysql://bf_app:<DB_PASSWORD>@127.0.0.1:3306/bruteforce_test?charset=utf8mb4"
python -m pytest -v
Remove-Item Env:TEST_DATABASE_URL
```

> ⚠ Bộ test **xoá toàn bộ bảng** sau mỗi test. Không bao giờ trỏ `TEST_DATABASE_URL` vào `bruteforce_db`.

## Phân tích kết quả (gợi ý cho Giai đoạn 11)

* **Hiệu quả phát hiện**: so sánh số lần thử của Kali với thời điểm sinh BRUTE_FORCE_DETECTED / PASSWORD_SPRAYING_DETECTED (cột thời gian trong Security Events).
* **Thời gian phản ứng**: từ lần sai đầu tiên đến IP_BLOCKED, ứng với số request.
* **Tác động lên người dùng thật**: TC-16 cho thấy cơ chế khoá không bị lợi dụng để DoS.
* **Hạn chế**: kho CAPTCHA và rate limit lưu trong RAM (1 process). Nhiều người dùng sau cùng một NAT bị coi là một IP. Không có MFA. HTTP không mã hoá trong lab.
