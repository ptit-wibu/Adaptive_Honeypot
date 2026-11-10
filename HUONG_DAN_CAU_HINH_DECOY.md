# HƯỚNG DẪN THAY ĐỔI GIAO DIỆN WEB VÀ CẤU HÌNH BẪY HONEYPOT

Khi bạn muốn clone một website bất kỳ (ví dụ: web ngân hàng, trường học, thương mại điện tử, blog tin tức) để làm mồi nhử cho Honeypot, hãy làm theo 3 bước cực kỳ đơn giản sau:

---

## BƯỚC 1: Đưa giao diện vào thư mục `decoy_web`
1. Tải toàn bộ giao diện của trang web bạn muốn clone về máy.
2. Đổi tên file HTML chính thành `index.html` và đặt vào thư mục:
   `decoy_web/templates/index.html`
3. Các thư mục tĩnh đi kèm (ảnh, css, js) đặt vào:
   `decoy_web/static/`

---

## BƯỚC 2: Tìm các "Điểm Bẫy" trên file HTML vừa clone
Mở file `index.html` của trang web đó lên và tìm kiếm các thẻ `<form action="...">`:

| Loại chức năng trên Web | Cách tìm trên HTML | Ví dụ đường dẫn tìm được |
| :--- | :--- | :--- |
| **Ô Tìm kiếm (Bẫy SQLi, XSS)** | Tìm `<form action="...">` quanh ô Search | `/search`, `/tim-kiem`, `/api/products` |
| **Form Đăng nhập (Bẫy Brute-force, SQLi Auth)** | Tìm form đăng nhập tài khoản / admin | `/login`, `/admin/login`, `/auth` |
| **Form Tải tệp lên (Bẫy File Upload Malicious)** | Tìm form có `<input type="file">` | `/upload`, `/api/document/upload` |
| **Đường dẫn Bẫy Webshell (Bẫy RCE)** | Thêm các đường dẫn hacker hay mò quét | `/shell.php`, `/uploads/shell.php`, `/cmd.php` |

---

## BƯỚC 3: Cập nhật file `honeypot_rules.yaml`
Mở file `honeypot_rules.yaml` và điền danh sách các đường dẫn bạn vừa tìm được ở Bước 2 vào mục `monitored_apis` (có thể ghi chú `#` thoải mái):

```yaml
# Cổng chạy Honeypot
gateway_port: 8080

# Danh sách API bẫy hacker
monitored_apis:
  - /search          # Bẫy tìm kiếm
  - /login           # Bẫy đăng nhập
  - /upload          # Bẫy upload file
  - /uploads/shell.php # Bẫy webshell
```

> **Nguyên lý hoạt động:**
> - Bất kỳ khi nào người dùng hoặc hacker gửi request vào các đường dẫn trong `monitored_apis`, **Honeypot Core sẽ lập tức bắt trọn**, phân tích loại tấn công, cập nhật thuật toán Q-Learning, ghi nhật ký vào `data/honeypot.db` và trả về dữ liệu lừa đảo thích ứng.
> - Các lượt truy cập trang chủ hoặc tải ảnh thông thường sẽ được server phục vụ tự nhiên như một website thật.

