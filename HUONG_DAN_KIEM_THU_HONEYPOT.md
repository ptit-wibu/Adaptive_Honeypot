# SỔ TAY HƯỚNG DẪN KIỂM THỬ ADAPTIVE WEB HONEYPOT
*(Tài liệu phục vụ thực nghiệm, bảo vệ và viết báo cáo Đồ Án Tốt Nghiệp)*

---

## 1. MÔ HÌNH THỰC NGHIỆM (TESTBED SETUP)

Hệ thống được thiết lập theo mô hình mạng 2 máy độc lập:

```text
+-----------------------------------+         +-------------------------------------+
|        ATTACKER (KALI LINUX)      |  HTTP   |        TARGET (WINDOWS HOST)        |
|           IP: 192.168.1.14        | ------> |           IP: 192.168.1.7           |
|  - Trình duyệt Firefox             | (Port   |  - Web Honeypot Gateway (Port 8080) |
|  - Terminal: curl, sqlmap, nikto  |  8080)  |  - Decoy E-Commerce (NexStore)      |
+-----------------------------------+         |  - Core Deception & Honeytokens     |
                                              +-------------------------------------+
```

* **Khởi động Honeypot trên máy Host (Windows):**
  ```powershell
  python run_all.py
  ```
* **Theo dõi hành vi và phản ứng thích ứng theo thời gian thực (Live Telemetry):**
  ```powershell
  python view_logs.py --live
  ```

---

## 2. BẢNG TỔNG HỢP CÁC KỊCH BẢN KIỂM THỬ (WEB & TERMINAL)

| STT | Kỹ thuật tấn công | Thao tác trên Web (Trình duyệt Kali) | Lệnh Terminal Kali Linux (`curl -i`) | Phản hồi của Honeypot (Deception Output) |
| :---: | :--- | :--- | :--- | :--- |
| **1** | **RCE / Command Injection**<br>*(Kiểm tra OS)* | Thanh URL:<br>`http://192.168.1.7:8080/uploads/shell.php?cmd=; uname -a` | `curl -i -G "http://192.168.1.7:8080/uploads/shell.php" --data-urlencode "cmd=; uname -a"` | `HTTP 200 OK`<br>`Linux web-server 5.15.0 x86_64 GNU/Linux` |
| **2** | **RCE / Command Injection**<br>*(Đọc file passwd)* | Thanh URL:<br>`http://192.168.1.7:8080/uploads/shell.php?cmd=; cat /etc/passwd` | `curl -i -G "http://192.168.1.7:8080/uploads/shell.php" --data-urlencode "cmd=; cat /etc/passwd"` | `HTTP 200 OK`<br>`root:x:0:0:root:/root:/bin/bash`<br>`www-data:x:33:33...` |
| **3** | **RCE / Command Injection**<br>*(Kiểm tra quyền user)* | Thanh URL:<br>`http://192.168.1.7:8080/uploads/shell.php?cmd=; whoami` | `curl -i -G "http://192.168.1.7:8080/uploads/shell.php" --data-urlencode "cmd=; whoami"` | `HTTP 200 OK`<br>`www-data` |
| **4** | **SQL Injection (Error-based)**<br>*(Thăm dò cú pháp DB)* | Ô Tìm kiếm web:<br>`' OR 1=1-- -` | `curl -i -G "http://192.168.1.7:8080/api/v1/products/search" --data-urlencode "q=' OR 1=1-- -"` | `HTTP 500 Internal Server Error`<br>`SQLSTATE[42000]: Syntax error... near '' OR 1=1-- -' at line 1` *(Mồi nhử lỗi DB)* |
| **5** | **SQL Injection (UNION Dump)**<br>*(Rút trích Honeytoken)* | Ô Tìm kiếm web:<br>`' UNION SELECT username, password FROM users-- -` | `curl -i -G "http://192.168.1.7:8080/api/v1/products/search" --data-urlencode "q=' UNION SELECT username, password FROM users-- -"` | `HTTP 200 OK`<br>**Nhả Honeytoken Credential**:<br>`admin / HoneyAdm!n2024#`<br>`db_root / R00tP@ss#Secret` |
| **6** | **XSS (Cross-Site Scripting)**<br>*(Chèn mã script)* | Ô Tìm kiếm web:<br>`<script>alert('XSS_ATTACK')</script>` | `curl -i -G "http://192.168.1.7:8080/api/v1/products/search" --data-urlencode "q=<script>alert('XSS_ATTACK')</script>"` | `HTTP 200 OK`<br>**Web:** Nảy pop-up alert.<br>**Terminal:** JSON chứa chuỗi query phản chiếu. |
| **7a**| **Path Traversal / LFI**<br>*(Đọc trộm file qua tham số)* | Thanh URL:<br>`http://192.168.1.7:8080/api/v1/documents/download?file=../../../../etc/passwd` | `curl -i -G "http://192.168.1.7:8080/api/v1/documents/download" --data-urlencode "file=../../../../etc/passwd"` | `HTTP 200 OK`<br>Giữ nguyên 100% `../../..` trên thanh URL.<br>Trả về nội dung file `/etc/passwd` mồi nhử. |
| **7b**| **Path Traversal / LFI**<br>*(Trình duyệt tự rút ngắn)* | Thanh URL gõ:<br>`http://192.168.1.7:8080/../../../../etc/passwd`<br>*(Trình duyệt tự sửa thành `/etc/passwd`)* | `curl -i "http://192.168.1.7:8080/etc/passwd"` | `HTTP 200 OK`<br>Honeypot vẫn bẫy trúng rule `PATH_TRAVERSAL` và nhả file `/etc/passwd`. |
| **7c**| **Path Traversal / LFI**<br>*(Dò file Windows)* | Thanh URL:<br>`http://192.168.1.7:8080/api/v1/documents/download?file=../../../../windows/win.ini` | `curl -i -G "http://192.168.1.7:8080/api/v1/documents/download" --data-urlencode "file=../../../../windows/win.ini"` | `HTTP 200 OK`<br>Trả về nội dung file `win.ini` giả lập. |
| **8** | **Reconnaissance**<br>*(Dò file bí mật `.env`)* | Thanh URL:<br>`http://192.168.1.7:8080/.env` | `curl -i "http://192.168.1.7:8080/.env"` | Bẫy truy cập tệp môi trường nhạy cảm. |
| **9** | **Brute-Force Auth**<br>*(Dò mật khẩu Admin)* | Form Đăng nhập web:<br>Nhập user/pass bất kỳ | `curl -i -X POST "http://192.168.1.7:8080/api/v1/auth/login" -H "Content-Type: application/json" -d "{\"username\": \"admin\", \"password\": \"123456\"}"` | `HTTP 401 Unauthorized`<br>Hệ thống ghi nhận hành vi dò mật khẩu. |
| **10**| **Khai thác tự động (sqlmap)** | *(Chỉ chạy terminal)* | `sqlmap -u "http://192.168.1.7:8080/api/v1/products/search?q=phone" --batch --dbs` | `sqlmap` tự động thử hàng loạt payload SQLi. |
| **11**| **Quét tự động (nikto)** | *(Chỉ chạy terminal)* | `nikto -h http://192.168.1.7:8080` | Quét toàn diện lỗ hổng và file ẩn của Web Server. |

---

## 3. GIẢI THÍCH CHUYÊN SÂU CÁC HIỆN TƯỢNG VÀ NGUYÊN LÝ

### 3.1. Tại sao Path Traversal trên thanh URL trình duyệt bị rút ngắn thành `/etc/passwd`?
- **Cơ chế URL Normalization (RFC 3986):** Khi người dùng nhập `http://host/../../../../etc/passwd`, trình duyệt tự động phân tích và giải quyết các dấu `..` (lùi thư mục). Do thư mục gốc `/` không thể lùi sâu hơn, chuỗi bị triệt tiêu thành `http://host/etc/passwd`.
- **Thực tế khai thác:** Lỗ hổng Path Traversal/LFI thực tế luôn nằm ở **tham số truy vấn (Query Parameter)** của các chức năng tải/xem file:
  `http://host/api/v1/documents/download?file=../../../../etc/passwd`.
  Sau dấu `?`, trình duyệt không bao giờ chuẩn hóa `..`, giúp giữ nguyên vẹn 100% payload tấn công.

### 3.2. So sánh phản hồi SQL Injection vs Command Injection
- **Command Injection (`cmd=; uname -a`):** Là lệnh cấp độ hệ điều hành Linux OS, server mô phỏng trả về text output của terminal (`Linux web-server 5.15.0...`).
- **SQL Injection (`' OR 1=1-- -`):** Là lỗi cú pháp cơ sở dữ liệu. Để đánh lừa pentester, server trả về lỗi `SQLSTATE[42000]` của MySQL để kích thích kẻ tấn công tiếp tục khai thác bước `UNION SELECT`.

### 3.3. Cơ chế nhả Honeytoken thông minh
Khi kẻ tấn công hoàn thiện câu lệnh `UNION SELECT`, Honeypot tự động kích hoạt `HoneytokenManager` trả về các cặp tài khoản và mật khẩu mồi nhử (`HoneyAdm!n2024#`). Nếu kẻ tấn công dùng tài khoản này đăng nhập vào SSH, FTP hoặc Admin Portal, hệ thống sẽ ngay lập tức phát hiện hành vi chiếm đoạt tài khoản.

---

## 4. DANH MỤC CÁC ĐIỂM CẦN TINH CHỈNH TIẾP THEO

1. **Khử trùng lặp Header Server:** 
   - Đảm bảo trong response chỉ xuất hiện duy nhất 1 dòng `Server: nginx/1.24.0 (Ubuntu)` (tránh lộ dấu hiệu proxy/honeypot).
2. **Chuẩn hóa JSON phản hồi XSS:**
   - Xóa bỏ các trường rườm rà (`message: Search completed`, `status: success`), giữ cấu trúc tự nhiên: `{"query": "...", "total": 0, "products": []}`.
3. **Bổ sung endpoint tải tài liệu mồi:**
   - Cung cấp `/api/v1/documents/download?file=...` để kiểm thử Path Traversal trực tiếp trên cả trình duyệt và terminal.

