# Thiết kế cơ sở dữ liệu `bruteforce_db` (Giai đoạn 2)

File SQL đầy đủ: [database/schema.sql](../database/schema.sql). File này được sinh tự động từ `app/models.py`
bằng lệnh `python -m flask --app run export-schema`, nên luôn khớp với code.

## Sơ đồ ERD

```mermaid
erDiagram
    users ||--o{ login_attempts : "user_id (NULL nếu username không tồn tại)"
    users ||--o{ security_logs  : "user_id (NULL với sự kiện không gắn user)"
    users ||--o{ blocked_ips    : "blocked_by_id / unblocked_by_id (admin)"

    users {
        INT id PK
        VARCHAR(32) username UK "chữ thường"
        VARCHAR(120) email UK
        VARCHAR(128) password_hash "bcrypt"
        VARCHAR(10) role "CHECK user|admin, INDEX"
        BOOL is_active
        INT failed_attempts "CHECK >= 0"
        INT lock_count "khoá lũy tiến"
        DATETIME locked_until "INDEX"
        INT session_version "thu hồi phiên"
        DATETIME last_login_at
        VARCHAR(45) last_login_ip
        DATETIME created_at
        DATETIME updated_at
    }
    login_attempts {
        BIGINT id PK
        INT user_id FK "ON DELETE SET NULL"
        VARCHAR(64) username "username người dùng nhập"
        VARCHAR(45) source_ip
        VARCHAR(255) user_agent
        VARCHAR(10) status "SUCCESS|FAILED|BLOCKED"
        VARCHAR(32) failure_reason
        SMALLINT risk_score "0-100"
        DATETIME attempted_at
    }
    security_logs {
        BIGINT id PK
        VARCHAR(32) event_id UK "UUID"
        VARCHAR(40) event_type
        VARCHAR(10) severity "INFO..CRITICAL"
        VARCHAR(45) source_ip
        VARCHAR(64) username
        INT user_id FK "ON DELETE SET NULL"
        VARCHAR(255) user_agent
        SMALLINT risk_score
        VARCHAR(40) attack_type
        VARCHAR(500) description
        VARCHAR(255) action_taken
        DATETIME created_at "INDEX"
    }
    blocked_ips {
        INT id PK
        VARCHAR(45) ip_address UK
        VARCHAR(255) reason
        VARCHAR(10) status "ACTIVE|EXPIRED|REMOVED"
        DATETIME blocked_at
        DATETIME expires_at "NULL = vĩnh viễn"
        INT block_count
        INT blocked_by_id FK
        DATETIME unblocked_at
        INT unblocked_by_id FK
    }
```

> Xem sơ đồ: dán khối `mermaid` vào https://mermaid.live, hoặc dùng phpMyAdmin → `bruteforce_db` → **Designer** để chụp ERD.

## Giải thích quan hệ

| Quan hệ | Kiểu | Giải thích |
|---|---|---|
| `users` → `login_attempts` | 1 – N, tuỳ chọn | Một tài khoản có nhiều lần đăng nhập. `user_id` = NULL khi username **không tồn tại**: vẫn phải ghi lại để phát hiện password spraying/enumeration, nhưng không thể có khoá ngoại. Cột `username` lưu đúng giá trị người dùng nhập. |
| `users` → `security_logs` | 1 – N, tuỳ chọn | Sự kiện như IP_BLOCKED hay RATE_LIMITED không gắn với user nào. |
| `users` → `blocked_ips` | 1 – N, tuỳ chọn (2 FK) | `blocked_by_id` / `unblocked_by_id` = admin thao tác; NULL = hệ thống tự chặn hoặc lệnh CLI. |

Mọi khoá ngoại dùng `ON DELETE SET NULL`: xoá một tài khoản **không làm mất lịch sử bảo mật**, vì log là bằng chứng điều tra.

`blocked_ips.ip_address` là UNIQUE, mỗi IP chỉ có 1 dòng. Khi bị chặn lại, dòng đó được cập nhật và `block_count` tăng lên. Lịch sử từng lần chặn/gỡ chặn nằm trong `security_logs`.

## Index và truy vấn tối ưu

| Index | Phục vụ truy vấn |
|---|---|
| `login_attempts (source_ip, attempted_at)` | Detection Engine đếm số lần thất bại của **một IP trong N phút** (truy vấn chạy ở mọi lần đăng nhập). |
| `login_attempts (username, attempted_at)` | Đếm số lần sai trên **một tài khoản trong N phút** (khoá tài khoản, khoá ảo). |
| `login_attempts (status, attempted_at)` | KPI Dashboard: số lần thành công/thất bại trong 24h/7d/30d. |
| `security_logs (event_type, created_at)` | Đếm "Detected Attacks", biểu đồ theo ngày, chống ghi trùng cảnh báo. |
| `security_logs (source_ip, created_at)` | Lọc sự kiện theo IP, kiểm tra "đã cảnh báo IP này trong N phút chưa". |
| `security_logs (severity, created_at)` | Mức đe doạ hiện tại, Suspicious IPs, cảnh báo HIGH/CRITICAL. |
| `blocked_ips (status, expires_at)` | Đếm IP đang bị chặn còn hiệu lực. |
| `users.locked_until`, `users.role` | Đếm tài khoản đang khoá, lọc admin. |

Các index ghép đều có dạng **(cột lọc bằng, cột thời gian)**. MySQL dùng phần đầu để tìm đúng IP/username, rồi quét theo khoảng thời gian (range scan), không phải quét toàn bảng.

## Kiểu dữ liệu đáng chú ý

* `VARCHAR(45)` cho IP: đủ cho IPv6 dài nhất (kể cả dạng IPv4-mapped).
* `BIGINT` cho `login_attempts.id` / `security_logs.id`: hai bảng tăng nhanh nhất khi bị tấn công.
* `DATETIME` lưu **UTC**. Giao diện cộng `DISPLAY_UTC_OFFSET_HOURS` (+7) khi hiển thị.
* `utf8mb4_unicode_ci`: hỗ trợ đầy đủ tiếng Việt và emoji trong User-Agent.
* `CHECK` constraint (MariaDB 10.2+ có thực thi) cho `role`, `status`, `failed_attempts >= 0`.
* Engine **InnoDB**: cần cho khoá dòng `SELECT ... FOR UPDATE` (chống race condition) và khoá ngoại.
