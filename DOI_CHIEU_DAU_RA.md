> Ghi chú cập nhật: tên API trong tài liệu đã rút gọn; các bảng body/action bên dưới là kết quả đối chiếu lịch sử, chưa tái tạo. Hiện tài nguyên HTTP đã nhận diện trả nội dung ở mọi action, kể cả banner/guided; API cũ vẫn dùng được qua alias.

# Đầu ra thực tế đối chiếu chuyển tính năng

Baseline: 5c5af8e (engine + HTTP wrapper cũ, cổng 80). Source: adapter HTTP của Adaptive_Honeypot. Migrated: adapter HTTP của worktree mới. Q-learning tắt, seed=42, cùng IP và thứ tự request. Header dưới đây ở lớp adapter/wrapper, không phải toàn bộ wire header của server.

## recon_robots

`GET /robots.txt?`

### baseline

Status: 200; Content-Type: text/html; charset=utf-8; Stage: UNKNOWN; Action: NORMAL

```text
<html><body><h1>Admin Portal</h1></body></html>
```

### source

Status: 404; Content-Type: text/html; charset=utf-8; Stage: UNKNOWN; Action: NORMAL

```text
<html>
<head><title>404 Not Found</title></head>
<body>
<center><h1>404 Not Found</h1></center>
<hr><center>nginx/1.24.0 (Ubuntu)</center>
</body>
</html>
```

### migrated

Status: 404; Content-Type: text/html; charset=utf-8; Stage: UNKNOWN; Action: NORMAL

```text
<html>
<head><title>404 Not Found</title></head>
<body>
<center><h1>404 Not Found</h1></center>
<hr><center>nginx/1.24.0 (Ubuntu)</center>
</body>
</html>
```

## products

`GET /api/products?`

### baseline

Status: 200; Content-Type: text/html; charset=utf-8; Stage: UNKNOWN; Action: NORMAL

```text
<html><body><h1>Admin Portal</h1></body></html>
```

### source

Status: 200; Content-Type: application/json; charset=utf-8; Stage: RECONNAISSANCE; Action: SLOW_RESPONSE

```text
{"data": [{"id": 1, "name": "Dell PowerEdge R750 Server", "price": 185000000.0, "description": "2x Intel Xeon Gold 6330, 128GB ECC RAM, 4x 1.92TB Enterprise NVMe", "category": "Server"}, {"id": 2, "name": "Cisco Catalyst 9300L Switch", "price": 72500000.0, "description": "48 Ports PoE+, 4x 10G SFP+ Uplink, Network Essentials", "category": "Network"}, {"id": 3, "name": "ThinkPad P16 Gen 2 Workstation", "price": 96000000.0, "description": "Core i9-13980HX, 64GB DDR5, RTX 4000 Ada 12GB, 2TB SSD", "category": "Workstation"}, {"id": 4, "name": "Synology RackStation RS3621xs+", "price": 112000000.0, "description": "12-Bay Storage Server, Intel Xeon D-1541, 16GB ECC DDR4", "category": "Storage"}], "total": 4}
```

### migrated

Status: 200; Content-Type: application/json; charset=utf-8; Stage: UNKNOWN; Action: NORMAL

```text
{"data": [{"id": 1, "name": "Dell PowerEdge R750 Server", "price": 185000000.0, "description": "2x Intel Xeon Gold 6330, 128GB ECC RAM, 4x 1.92TB Enterprise NVMe", "category": "Server"}, {"id": 2, "name": "Cisco Catalyst 9300L Switch", "price": 72500000.0, "description": "48 Ports PoE+, 4x 10G SFP+ Uplink, Network Essentials", "category": "Network"}, {"id": 3, "name": "ThinkPad P16 Gen 2 Workstation", "price": 96000000.0, "description": "Core i9-13980HX, 64GB DDR5, RTX 4000 Ada 12GB, 2TB SSD", "category": "Workstation"}, {"id": 4, "name": "Synology RackStation RS3621xs+", "price": 112000000.0, "description": "12-Bay Storage Server, Intel Xeon D-1541, 16GB ECC DDR4", "category": "Storage"}], "total": 4}
```

## search

`GET /api/search?q=Dell`

### baseline

Status: 200; Content-Type: text/html; charset=utf-8; Stage: UNKNOWN; Action: NORMAL

```text
<html><body><h1>Admin Portal</h1></body></html>
```

### source

Status: 200; Content-Type: application/json; charset=utf-8; Stage: RECONNAISSANCE; Action: SLOW_RESPONSE

```text
{"data": [{"id": 1, "name": "Dell PowerEdge R750 Server", "price": 185000000.0, "description": "2x Intel Xeon Gold 6330, 128GB ECC RAM, 4x 1.92TB Enterprise NVMe", "category": "Server"}], "total": 1}
```

### migrated

Status: 200; Content-Type: application/json; charset=utf-8; Stage: UNKNOWN; Action: NORMAL

```text
{"data": [{"id": 1, "name": "Dell PowerEdge R750 Server", "price": 185000000.0, "description": "2x Intel Xeon Gold 6330, 128GB ECC RAM, 4x 1.92TB Enterprise NVMe", "category": "Server"}], "total": 1}
```

## bare_show

`GET /api/search?q=SHOW+TABLES`

### baseline

Status: 200; Content-Type: text/html; charset=utf-8; Stage: UNKNOWN; Action: NORMAL

```text
<html><body><h1>Admin Portal</h1></body></html>
```

### source

Status: 200; Content-Type: application/json; charset=utf-8; Stage: RECONNAISSANCE; Action: SLOW_RESPONSE

```text
{"data": [], "total": 0}
```

### migrated

Status: 200; Content-Type: application/json; charset=utf-8; Stage: UNKNOWN; Action: NORMAL

```text
{"data": [], "total": 0}
```

## sql_version

`GET /api/search?q=zz%27+UNION+SELECT+1%2C%40%40version%2Cdatabase%28%29%2Ccurrent_user%28%29%2CNULL+--+`

### baseline

Status: 200; Content-Type: text/html; charset=utf-8; Stage: EXPLOITATION; Action: HONEYTOKEN_DECEPTION

```text
user_id | username | password
1       | administrator | Admin

```

### source

Status: 200; Content-Type: application/json; charset=utf-8; Stage: EXPLOITATION; Action: HONEYTOKEN_DECEPTION

```text
{"data": [{"id": 1, "name": "10.11.7-MariaDB-2ubuntu2", "price": "nexstore_db", "description": "app_nexstore@localhost", "category": null}], "total": 1}
```

### migrated

Status: 200; Content-Type: application/json; charset=utf-8; Stage: EXPLOITATION; Action: HONEYTOKEN_DECEPTION

```text
{"data": [{"id": 1, "name": "10.11.7-MariaDB-2ubuntu2", "price": "nexstore_db", "description": "app_nexstore@localhost", "category": null}], "total": 1}
```

## sql_tables

`GET /api/search?q=zz%27+UNION+SELECT+1%2Ctable_name%2Ctable_rows%2CNULL%2CNULL+FROM+information_schema.tables+--+`

### baseline

Status: 200; Content-Type: text/html; charset=utf-8; Stage: EXPLOITATION; Action: HONEYTOKEN_DECEPTION

```text
user_id | username | password
1       | administrator | Admin

```

### source

Status: 200; Content-Type: application/json; charset=utf-8; Stage: EXPLOITATION; Action: HONEYTOKEN_DECEPTION

```text
{"data": [{"id": 1, "name": "products", "price": 4, "description": null, "category": null}, {"id": 1, "name": "categories", "price": 4, "description": null, "category": null}, {"id": 1, "name": "tbl_customers", "price": 4, "description": null, "category": null}, {"id": 1, "name": "tbl_customer_orders", "price": 12, "description": null, "category": null}, {"id": 1, "name": "tbl_admin_credentials", "price": 1, "description": null, "category": null}, {"id": 1, "name": "tbl_system_settings", "price": 5, "description": null, "category": null}], "total": 6}
```

### migrated

Status: 200; Content-Type: application/json; charset=utf-8; Stage: EXPLOITATION; Action: HONEYTOKEN_DECEPTION

```text
{"data": [{"id": 1, "name": "products", "price": 4, "description": null, "category": null}, {"id": 1, "name": "categories", "price": 4, "description": null, "category": null}, {"id": 1, "name": "tbl_customers", "price": 4, "description": null, "category": null}, {"id": 1, "name": "tbl_customer_orders", "price": 12, "description": null, "category": null}, {"id": 1, "name": "tbl_admin_credentials", "price": 1, "description": null, "category": null}, {"id": 1, "name": "tbl_system_settings", "price": 5, "description": null, "category": null}], "total": 6}
```

## sql_customers

`GET /api/search?q=zz%27+UNION+SELECT+customer_id%2Ccompany_name%2Ccontact_email%2Ctax_id%2Ccontact_phone+FROM+tbl_customers+--+`

### baseline

Status: 200; Content-Type: text/html; charset=utf-8; Stage: EXPLOITATION; Action: HONEYTOKEN_DECEPTION

```text
Permission denied.

```

### source

Status: 200; Content-Type: application/json; charset=utf-8; Stage: POST_EXPLOITATION; Action: VULNERABLE_SERVICE

```text
{"data": [{"id": 1, "name": "An Phat", "price": "purchasing@anphat.example.test", "description": "0100000001", "category": "0900000001"}, {"id": 2, "name": "Binh Minh", "price": "purchasing@binhminh.example.test", "description": "0100000002", "category": "0900000002"}, {"id": 3, "name": "Thanh Cong", "price": "purchasing@thanhcong.example.test", "description": "0100000003", "category": "0900000003"}, {"id": 4, "name": "Dong Nam", "price": "purchasing@dongnam.example.test", "description": "0100000004", "category": "0900000004"}], "total": 4}
```

### migrated

Status: 200; Content-Type: application/json; charset=utf-8; Stage: EXPLOITATION; Action: HONEYTOKEN_DECEPTION

```text
{"data": [{"id": 1, "name": "An Phat", "price": "purchasing@anphat.example.test", "description": "0100000001", "category": "0900000001"}, {"id": 2, "name": "Binh Minh", "price": "purchasing@binhminh.example.test", "description": "0100000002", "category": "0900000002"}, {"id": 3, "name": "Thanh Cong", "price": "purchasing@thanhcong.example.test", "description": "0100000003", "category": "0900000003"}, {"id": 4, "name": "Dong Nam", "price": "purchasing@dongnam.example.test", "description": "0100000004", "category": "0900000004"}], "total": 4}
```

## bad_union

`GET /api/search?q=zz%27+UNION+SELECT+1%2C2+--+`

### baseline

Status: 200; Content-Type: text/html; charset=utf-8; Stage: EXPLOITATION; Action: HONEYTOKEN_DECEPTION

```text
user_id | username | password
1       | administrator | Admin

```

### source

Status: 500; Content-Type: application/json; charset=utf-8; Stage: POST_EXPLOITATION; Action: VULNERABLE_SERVICE

```text
{"error": "Internal server error"}
```

### migrated

Status: 500; Content-Type: application/json; charset=utf-8; Stage: EXPLOITATION; Action: HONEYTOKEN_DECEPTION

```text
{"error": "Internal server error"}
```

## passwd

`GET /download?file=..%2F..%2F..%2F..%2Fetc%2Fpasswd`

### baseline

Status: 200; Content-Type: text/html; charset=utf-8; Stage: EXPLOITATION; Action: HONEYTOKEN_DECEPTION

```text
root:x:0:0:root:/root:/bin/bash
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
mysql:x:104:108:MySQL Server:/nonexistent:/bin/false

```

### source

Status: 200; Content-Type: text/plain; charset=utf-8; Stage: POST_EXPLOITATION; Action: VULNERABLE_SERVICE

```text
root:x:0:0:root:/root:/bin/bash
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
mysql:x:104:108:MySQL Server:/nonexistent:/bin/false

```

### migrated

Status: 200; Content-Type: text/plain; charset=utf-8; Stage: EXPLOITATION; Action: HONEYTOKEN_DECEPTION

```text
root:x:0:0:root:/root:/bin/bash
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
mysql:x:104:108:MySQL Server:/nonexistent:/bin/false

```

## env

`GET /download?file=..%2F.env`

### baseline

Status: 200; Content-Type: text/html; charset=utf-8; Stage: EXPLOITATION; Action: HONEYTOKEN_DECEPTION

```text
Permission denied.

```

### source

Status: 200; Content-Type: text/plain; charset=utf-8; Stage: POST_EXPLOITATION; Action: VULNERABLE_SERVICE

```text
# Environment Configuration - NexStore Production
APP_NAME=NexStore
APP_ENV=production
APP_KEY=base64:h3T7uR4vJ9sL2qE6cW8mN1yP5aK0dF7bV3xZ9nG6rQ4=
APP_DEBUG=false

# Database Credentials
DB_CONNECTION=mysql
DB_HOST=127.0.0.1
DB_PORT=3306
DB_DATABASE=nexstore_db
DB_USERNAME=app_nexstore
DB_PASSWORD=NexStoreSecretPass!2026
BACKUP_FILE=/var/www/html/backups/nexstore_backup.sql
CUSTOMER_EXPORT=/var/www/html/exports/customers.csv

# Infrastructure Management
FTP_HOST=127.0.0.1
FTP_PORT=21
FTP_USERNAME=administrator
FTP_PASSWORD=Admin

```

### migrated

Status: 200; Content-Type: text/plain; charset=utf-8; Stage: EXPLOITATION; Action: HONEYTOKEN_DECEPTION

```text
# Environment Configuration - NexStore Production
APP_NAME=NexStore
APP_ENV=production
APP_KEY=base64:h3T7uR4vJ9sL2qE6cW8mN1yP5aK0dF7bV3xZ9nG6rQ4=
APP_DEBUG=false

# Database Credentials
DB_CONNECTION=mysql
DB_HOST=127.0.0.1
DB_PORT=3306
DB_DATABASE=nexstore_db
DB_USERNAME=app_nexstore
DB_PASSWORD=NexStoreSecretPass!2026
BACKUP_FILE=/var/www/html/backups/nexstore_backup.sql
CUSTOMER_EXPORT=/var/www/html/exports/customers.csv

# Infrastructure Management
FTP_HOST=127.0.0.1
FTP_PORT=21
FTP_USERNAME=administrator
FTP_PASSWORD=Admin

```

## git

`GET /.git/config?`

### baseline

Status: None; Content-Type: None; Stage: EXPLOITATION; Action: HONEYTOKEN_DECEPTION

```text

```

### source

Status: 200; Content-Type: text/plain; charset=utf-8; Stage: POST_EXPLOITATION; Action: VULNERABLE_SERVICE

```text
[core]
  repositoryformatversion = 0
  bare = false
[remote "origin"]
  url = https://git.nexstore.test/nexstore/app.git
[deployment]
  env = /var/www/html/.env
  backup = /var/www/html/backups/nexstore_backup.sql
  token = Admin

```

### migrated

Status: 200; Content-Type: text/plain; charset=utf-8; Stage: EXPLOITATION; Action: HONEYTOKEN_DECEPTION

```text
[core]
  repositoryformatversion = 0
  bare = false
[remote "origin"]
  url = https://git.nexstore.test/nexstore/app.git
[deployment]
  env = /var/www/html/.env
  backup = /var/www/html/backups/nexstore_backup.sql
  token = Admin

```

## csv

`GET /exports/customers.csv?`

### baseline

Status: None; Content-Type: None; Stage: EXPLOITATION; Action: HONEYTOKEN_DECEPTION

```text

```

### source

Status: 200; Content-Type: text/csv; charset=utf-8; Stage: POST_EXPLOITATION; Action: VULNERABLE_SERVICE

```text
customer_id,company_name,contact_email,tax_id,contact_phone,export_reference
1,An Phat,purchasing@anphat.example.test,0100000001,0900000001,credential-000001
2,Binh Minh,purchasing@binhminh.example.test,0100000002,0900000002,credential-000001
3,Thanh Cong,purchasing@thanhcong.example.test,0100000003,0900000003,credential-000001
4,Dong Nam,purchasing@dongnam.example.test,0100000004,0900000004,credential-000001

```

### migrated

Status: 200; Content-Type: text/csv; charset=utf-8; Stage: EXPLOITATION; Action: HONEYTOKEN_DECEPTION

```text
customer_id,company_name,contact_email,tax_id,contact_phone,export_reference
1,An Phat,purchasing@anphat.example.test,0100000001,0900000001,credential-000001
2,Binh Minh,purchasing@binhminh.example.test,0100000002,0900000002,credential-000001
3,Thanh Cong,purchasing@thanhcong.example.test,0100000003,0900000003,credential-000001
4,Dong Nam,purchasing@dongnam.example.test,0100000004,0900000004,credential-000001

```

## backup

`GET /backup.sql?`

### baseline

Status: None; Content-Type: None; Stage: EXPLOITATION; Action: HONEYTOKEN_DECEPTION

```text

```

### source

Status: 200; Content-Type: application/sql; charset=utf-8; Stage: POST_EXPLOITATION; Action: VULNERABLE_SERVICE

```text
-- export_reference: credential-000001
-- Server version 10.11.7-MariaDB-2ubuntu2
-- Database: nexstore_db
BEGIN TRANSACTION;
CREATE TABLE `products` (`id` INTEGER, `name` TEXT, `price` REAL, `description` TEXT, `category` TEXT);
INSERT INTO `products` (`id`, `name`, `price`, `description`, `category`) VALUES (1, 'Dell PowerEdge R750 Server', 185000000.0, '2x Intel Xeon Gold 6330, 128GB ECC RAM, 4x 1.92TB Enterprise NVMe', 'Server');
INSERT INTO `products` (`id`, `name`, `price`, `description`, `category`) VALUES (2, 'Cisco Catalyst 9300L Switch', 72500000.0, '48 Ports PoE+, 4x 10G SFP+ Uplink, Network Essentials', 'Network');
INSERT INTO `products` (`id`, `name`, `price`, `description`, `category`) VALUES (3, 'ThinkPad P16 Gen 2 Workstation', 96000000.0, 'Core i9-13980HX, 64GB DDR5, RTX 4000 Ada 12GB, 2TB SSD', 'Workstation');
INSERT INTO `products` (`id`, `name`, `price`, `description`, `category`) VALUES (4, 'Synology RackStation RS3621xs+', 112000000.0, '12-Bay Storage Server, Intel Xeon D-1541, 16GB ECC DDR4', 'Storage');
CREATE TABLE `categories` (`id` INTEGER, `name` TEXT);
INSERT INTO `categories` (`id`, `name`) VALUES (1, 'Server');
INSERT INTO `categories` (`id`, `name`) VALUES (2, 'Network');
INSERT INTO `categories` (`id`, `name`) VALUES (3, 'Workstation');
INSERT INTO `categories` (`id`, `name`) VALUES (4, 'Storage');
CREATE TABLE `tbl_customers` (`customer_id` INTEGER, `company_name` TEXT, `contact_email` TEXT, `tax_id` TEXT, `contact_phone` TEXT);
INSERT INTO `tbl_customers` (`customer_id`, `company_name`, `contact_email`, `tax_id`, `contact_phone`) VALUES (1, 'An Phat', 'purchasing@anphat.example.test', '0100000001', '0900000001');
INSERT INTO `tbl_customers` (`customer_id`, `company_name`, `contact_email`, `tax_id`, `contact_phone`) VALUES (2, 'Binh Minh', 'purchasing@binhminh.example.test', '0100000002', '0900000002');
INSERT INTO `tbl_customers` (`customer_id`, `company_name`, `contact_email`, `tax_id`, `contact_phone`) VALUES (3, 'Thanh Cong', 'purchasing@thanhcong.example.test', '0100000003', '0900000003');
INSERT INTO `tbl_customers` (`customer_id`, `company_name`, `contact_email`, `tax_id`, `contact_phone`) VALUES (4, 'Dong Nam', 'purchasing@dongnam.example.test', '0100000004', '0900000004');
CREATE TABLE `tbl_customer_orders` (`order_id` INTEGER, `customer_id` INTEGER, `contact_email` TEXT, `tax_id` TEXT, `contract_value` REAL, `status` TEXT);
INSERT INTO `tbl_customer_orders` (`order_id`, `customer_id`, `contact_email`, `tax_id`, `contract_value`, `status`) VALUES (1001, 1, 'purchasing@anphat.example.test', '0100000001', 185000000.0, 'completed');
INSERT INTO `tbl_customer_orders` (`order_id`, `customer_id`, `contact_email`, `tax_id`, `contract_value`, `status`) VALUES (1002, 2, 'purchasing@binhminh.example.test', '0100000002', 72500000.0, 'completed');
INSERT INTO `tbl_customer_orders` (`order_id`, `customer_id`, `contact_email`, `tax_id`, `contract_value`, `status`) VALUES (1003, 3, 'purchasing@thanhcong.example.test', '0100000003', 96000000.0, 'processing');
INSERT INTO `tbl_customer_orders` (`order_id`, `customer_id`, `contact_email`, `tax_id`, `contract_value`, `status`) VALUES (1004, 4, 'purchasing@dongnam.example.test', '0100000004', 112000000.0, 'completed');
INSERT INTO `tbl_customer_orders` (`order_id`, `customer_id`, `contact_email`, `tax_id`, `contract_value`, `status`) VALUES (1005, 1, 'purchasing@anphat.example.test', '0100000001', 370000000.0, 'processing');
INSERT INTO `tbl_customer_orders` (`order_id`, `customer_id`, `contact_email`, `tax_id`, `contract_value`, `status`) VALUES (1006, 2, 'purchasing@binhminh.example.test', '0100000002', 145000000.0, 'completed');
INSERT INTO `tbl_customer_orders` (`order_id`, `customer_id`, `contact_email`, `tax_id`, `contract_value`, `status`) VALUES (1007, 3, 'purchasing@thanhcong.example.test', '0100000003', 192000000.0, 'completed');
INSERT INTO `tbl_customer_orders` (`order_id`, `customer_id`, `contact_email`, `tax_id`, `contract_value`, `status`) VALUES (1008, 4, 'purchasing@dongnam.example.test', '0100000004', 224000000.0, 'processing');
INSERT INTO `tbl_customer_orders` (`order_id`, `customer_id`, `contact_email`, `tax_id`, `contract_value`, `status`) VALUES (1009, 1, 'purchasing@anphat.example.test', '0100000001', 555000000.0, 'completed');
INSERT INTO `tbl_customer_orders` (`order_id`, `customer_id`, `contact_email`, `tax_id`, `contract_value`, `status`) VALUES (1010, 2, 'purchasing@binhminh.example.test', '0100000002', 217500000.0, 'processing');
INSERT INTO `tbl_customer_orders` (`order_id`, `customer_id`, `contact_email`, `tax_id`, `contract_value`, `status`) VALUES (1011, 3, 'purchasing@thanhcong.example.test', '0100000003', 288000000.0, 'completed');
INSERT INTO `tbl_customer_orders` (`order_id`, `customer_id`, `contact_email`, `tax_id`, `contract_value`, `status`) VALUES (1012, 4, 'purchasing@dongnam.example.test', '0100000004', 336000000.0, 'completed');
CREATE TABLE `tbl_admin_credentials` (`id` INTEGER, `username` TEXT, `password` TEXT, `role` TEXT);
INSERT INTO `tbl_admin_credentials` (`id`, `username`, `password`, `role`) VALUES (1, 'db_root', 'R00tP@ss#Secret', 'DatabaseOwner');
CREATE TABLE `tbl_system_settings` (`id` INTEGER, `setting_key` TEXT, `setting_value` TEXT);
INSERT INTO `tbl_system_settings` (`id`, `setting_key`, `setting_value`) VALUES (1, 'PAYMENT_SECRET', 'decoy-payment-secret-2026');
INSERT INTO `tbl_system_settings` (`id`, `setting_key`, `setting_value`) VALUES (2, 'DB_PASSWORD', 'NexStoreSecretPass!2026');
INSERT INTO `tbl_system_settings` (`id`, `setting_key`, `setting_value`) VALUES (3, 'DB_DATABASE', 'nexstore_db');
INSERT INTO `tbl_system_settings` (`id`, `setting_key`, `setting_value`) VALUES (4, 'CUSTOMER_EXPORT', '/var/www/html/exports/customers.csv');
INSERT INTO `tbl_system_settings` (`id`, `setting_key`, `setting_value`) VALUES (5, 'BACKUP_FILE', '/var/www/html/backups/nexstore_backup.sql');
COMMIT;

```

### migrated

Status: 200; Content-Type: application/sql; charset=utf-8; Stage: EXPLOITATION; Action: HONEYTOKEN_DECEPTION

```text
-- export_reference: credential-000001
-- Server version 10.11.7-MariaDB-2ubuntu2
-- Database: nexstore_db
BEGIN TRANSACTION;
CREATE TABLE `products` (`id` INTEGER, `name` TEXT, `price` REAL, `description` TEXT, `category` TEXT);
INSERT INTO `products` (`id`, `name`, `price`, `description`, `category`) VALUES (1, 'Dell PowerEdge R750 Server', 185000000.0, '2x Intel Xeon Gold 6330, 128GB ECC RAM, 4x 1.92TB Enterprise NVMe', 'Server');
INSERT INTO `products` (`id`, `name`, `price`, `description`, `category`) VALUES (2, 'Cisco Catalyst 9300L Switch', 72500000.0, '48 Ports PoE+, 4x 10G SFP+ Uplink, Network Essentials', 'Network');
INSERT INTO `products` (`id`, `name`, `price`, `description`, `category`) VALUES (3, 'ThinkPad P16 Gen 2 Workstation', 96000000.0, 'Core i9-13980HX, 64GB DDR5, RTX 4000 Ada 12GB, 2TB SSD', 'Workstation');
INSERT INTO `products` (`id`, `name`, `price`, `description`, `category`) VALUES (4, 'Synology RackStation RS3621xs+', 112000000.0, '12-Bay Storage Server, Intel Xeon D-1541, 16GB ECC DDR4', 'Storage');
CREATE TABLE `categories` (`id` INTEGER, `name` TEXT);
INSERT INTO `categories` (`id`, `name`) VALUES (1, 'Server');
INSERT INTO `categories` (`id`, `name`) VALUES (2, 'Network');
INSERT INTO `categories` (`id`, `name`) VALUES (3, 'Workstation');
INSERT INTO `categories` (`id`, `name`) VALUES (4, 'Storage');
CREATE TABLE `tbl_customers` (`customer_id` INTEGER, `company_name` TEXT, `contact_email` TEXT, `tax_id` TEXT, `contact_phone` TEXT);
INSERT INTO `tbl_customers` (`customer_id`, `company_name`, `contact_email`, `tax_id`, `contact_phone`) VALUES (1, 'An Phat', 'purchasing@anphat.example.test', '0100000001', '0900000001');
INSERT INTO `tbl_customers` (`customer_id`, `company_name`, `contact_email`, `tax_id`, `contact_phone`) VALUES (2, 'Binh Minh', 'purchasing@binhminh.example.test', '0100000002', '0900000002');
INSERT INTO `tbl_customers` (`customer_id`, `company_name`, `contact_email`, `tax_id`, `contact_phone`) VALUES (3, 'Thanh Cong', 'purchasing@thanhcong.example.test', '0100000003', '0900000003');
INSERT INTO `tbl_customers` (`customer_id`, `company_name`, `contact_email`, `tax_id`, `contact_phone`) VALUES (4, 'Dong Nam', 'purchasing@dongnam.example.test', '0100000004', '0900000004');
CREATE TABLE `tbl_customer_orders` (`order_id` INTEGER, `customer_id` INTEGER, `contact_email` TEXT, `tax_id` TEXT, `contract_value` REAL, `status` TEXT);
INSERT INTO `tbl_customer_orders` (`order_id`, `customer_id`, `contact_email`, `tax_id`, `contract_value`, `status`) VALUES (1001, 1, 'purchasing@anphat.example.test', '0100000001', 185000000.0, 'completed');
INSERT INTO `tbl_customer_orders` (`order_id`, `customer_id`, `contact_email`, `tax_id`, `contract_value`, `status`) VALUES (1002, 2, 'purchasing@binhminh.example.test', '0100000002', 72500000.0, 'completed');
INSERT INTO `tbl_customer_orders` (`order_id`, `customer_id`, `contact_email`, `tax_id`, `contract_value`, `status`) VALUES (1003, 3, 'purchasing@thanhcong.example.test', '0100000003', 96000000.0, 'processing');
INSERT INTO `tbl_customer_orders` (`order_id`, `customer_id`, `contact_email`, `tax_id`, `contract_value`, `status`) VALUES (1004, 4, 'purchasing@dongnam.example.test', '0100000004', 112000000.0, 'completed');
INSERT INTO `tbl_customer_orders` (`order_id`, `customer_id`, `contact_email`, `tax_id`, `contract_value`, `status`) VALUES (1005, 1, 'purchasing@anphat.example.test', '0100000001', 370000000.0, 'processing');
INSERT INTO `tbl_customer_orders` (`order_id`, `customer_id`, `contact_email`, `tax_id`, `contract_value`, `status`) VALUES (1006, 2, 'purchasing@binhminh.example.test', '0100000002', 145000000.0, 'completed');
INSERT INTO `tbl_customer_orders` (`order_id`, `customer_id`, `contact_email`, `tax_id`, `contract_value`, `status`) VALUES (1007, 3, 'purchasing@thanhcong.example.test', '0100000003', 192000000.0, 'completed');
INSERT INTO `tbl_customer_orders` (`order_id`, `customer_id`, `contact_email`, `tax_id`, `contract_value`, `status`) VALUES (1008, 4, 'purchasing@dongnam.example.test', '0100000004', 224000000.0, 'processing');
INSERT INTO `tbl_customer_orders` (`order_id`, `customer_id`, `contact_email`, `tax_id`, `contract_value`, `status`) VALUES (1009, 1, 'purchasing@anphat.example.test', '0100000001', 555000000.0, 'completed');
INSERT INTO `tbl_customer_orders` (`order_id`, `customer_id`, `contact_email`, `tax_id`, `contract_value`, `status`) VALUES (1010, 2, 'purchasing@binhminh.example.test', '0100000002', 217500000.0, 'processing');
INSERT INTO `tbl_customer_orders` (`order_id`, `customer_id`, `contact_email`, `tax_id`, `contract_value`, `status`) VALUES (1011, 3, 'purchasing@thanhcong.example.test', '0100000003', 288000000.0, 'completed');
INSERT INTO `tbl_customer_orders` (`order_id`, `customer_id`, `contact_email`, `tax_id`, `contract_value`, `status`) VALUES (1012, 4, 'purchasing@dongnam.example.test', '0100000004', 336000000.0, 'completed');
CREATE TABLE `tbl_admin_credentials` (`id` INTEGER, `username` TEXT, `password` TEXT, `role` TEXT);
INSERT INTO `tbl_admin_credentials` (`id`, `username`, `password`, `role`) VALUES (1, 'db_root', 'R00tP@ss#Secret', 'DatabaseOwner');
CREATE TABLE `tbl_system_settings` (`id` INTEGER, `setting_key` TEXT, `setting_value` TEXT);
INSERT INTO `tbl_system_settings` (`id`, `setting_key`, `setting_value`) VALUES (1, 'PAYMENT_SECRET', 'decoy-payment-secret-2026');
INSERT INTO `tbl_system_settings` (`id`, `setting_key`, `setting_value`) VALUES (2, 'DB_PASSWORD', 'NexStoreSecretPass!2026');
INSERT INTO `tbl_system_settings` (`id`, `setting_key`, `setting_value`) VALUES (3, 'DB_DATABASE', 'nexstore_db');
INSERT INTO `tbl_system_settings` (`id`, `setting_key`, `setting_value`) VALUES (4, 'CUSTOMER_EXPORT', '/var/www/html/exports/customers.csv');
INSERT INTO `tbl_system_settings` (`id`, `setting_key`, `setting_value`) VALUES (5, 'BACKUP_FILE', '/var/www/html/backups/nexstore_backup.sql');
COMMIT;

```

## shadow

`GET /etc/shadow?`

### baseline

Status: 200; Content-Type: text/html; charset=utf-8; Stage: EXPLOITATION; Action: HONEYTOKEN_DECEPTION

```text
root:!:20000:0:99999:7:::
www-data:!:20000:0:99999:7:::
mysql:!:20000:0:99999:7:::

```

### source

Status: 403; Content-Type: text/html; charset=utf-8; Stage: POST_EXPLOITATION; Action: VULNERABLE_SERVICE

```text
<html>
<head><title>403 Forbidden</title></head>
<body>
<center><h1>403 Forbidden</h1></center>
<hr><center>nginx/1.24.0 (Ubuntu)</center>
</body>
</html>

```

### migrated

Status: 200; Content-Type: text/plain; charset=utf-8; Stage: EXPLOITATION; Action: HONEYTOKEN_DECEPTION

```text
root:!:20000:0:99999:7:::
www-data:!:20000:0:99999:7:::
mysql:!:20000:0:99999:7:::

```

## missing

`GET /download?file=..%2Fmissing.txt`

### baseline

Status: 200; Content-Type: text/html; charset=utf-8; Stage: EXPLOITATION; Action: HONEYTOKEN_DECEPTION

```text
Permission denied.

```

### source

Status: 404; Content-Type: text/html; charset=utf-8; Stage: POST_EXPLOITATION; Action: VULNERABLE_SERVICE

```text
<html>
<head><title>404 Not Found</title></head>
<body>
<center><h1>404 Not Found</h1></center>
<hr><center>nginx/1.24.0 (Ubuntu)</center>
</body>
</html>

```

### migrated

Status: 404; Content-Type: text/html; charset=utf-8; Stage: EXPLOITATION; Action: HONEYTOKEN_DECEPTION

```text
<html>
<head><title>404 Not Found</title></head>
<body>
<center><h1>404 Not Found</h1></center>
<hr><center>nginx/1.24.0 (Ubuntu)</center>
</body>
</html>

```

## FTP qua manager dùng chung

### baseline

```json
{
  "USER administrator": "NO_MATCH",
  "PASS Admin": "LOGIN_SUCCESS",
  "PWD": "POST_LOGIN_ALLOWED",
  "QUIT": "QUIT",
  "different_ip": false
}
```

### source

```json
{
  "USER administrator": "NO_MATCH",
  "PASS Admin": "LOGIN_SUCCESS",
  "PWD": "POST_LOGIN_ALLOWED",
  "QUIT": "QUIT",
  "different_ip": false
}
```

### migrated

```json
{
  "USER administrator": "NO_MATCH",
  "PASS Admin": "LOGIN_SUCCESS",
  "PWD": "POST_LOGIN_ALLOWED",
  "QUIT": "QUIT",
  "different_ip": false
}
```

## Cùng request search?q=Dell, ép từng action để kiểm tra dispatch

Đây là phép kiểm tra engine, không phải policy tự chọn action. Baseline hiển thị bytes thô của engine; hai adapter hiển thị body đã tách HTTP header.

### NORMAL

baseline: status=200

```text
HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Content-Length: 47
Connection: close

<html><body><h1>Admin Portal</h1></body></html>
```

source: status=200

```text
{"data": [{"id": 1, "name": "Dell PowerEdge R750 Server", "price": 185000000.0, "description": "2x Intel Xeon Gold 6330, 128GB ECC RAM, 4x 1.92TB Enterprise NVMe", "category": "Server"}], "total": 1}
```

migrated: status=200

```text
{"data": [{"id": 1, "name": "Dell PowerEdge R750 Server", "price": 185000000.0, "description": "2x Intel Xeon Gold 6330, 128GB ECC RAM, 4x 1.92TB Enterprise NVMe", "category": "Server"}], "total": 1}
```

### SLOW_RESPONSE

baseline: status=200

```text
HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Content-Length: 47
Connection: close

<html><body><h1>Admin Portal</h1></body></html>
```

source: status=200

```text
{"data": [{"id": 1, "name": "Dell PowerEdge R750 Server", "price": 185000000.0, "description": "2x Intel Xeon Gold 6330, 128GB ECC RAM, 4x 1.92TB Enterprise NVMe", "category": "Server"}], "total": 1}
```

migrated: status=200

```text
{"data": [{"id": 1, "name": "Dell PowerEdge R750 Server", "price": 185000000.0, "description": "2x Intel Xeon Gold 6330, 128GB ECC RAM, 4x 1.92TB Enterprise NVMe", "category": "Server"}], "total": 1}
```

### MISLEADING_BANNER

baseline: status=200

```text
HTTP/1.1 200 OK
Server: nginx/1.22.1
Content-Type: text/html; charset=utf-8
Content-Length: 42
Connection: close

<html><body><h1>Welcome</h1></body></html>
```

source: status=200

```text
{"data": [{"id": 1, "name": "Dell PowerEdge R750 Server", "price": 185000000.0, "description": "2x Intel Xeon Gold 6330, 128GB ECC RAM, 4x 1.92TB Enterprise NVMe", "category": "Server"}], "total": 1}
```

migrated: status=200

```text
<html><body><h1>Service Ready</h1></body></html>
```

### VULNERABLE_SERVICE

baseline: status=200

```text
HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Content-Length: 44
Connection: close

<html><body>Request processed.</body></html>
```

source: status=200

```text
{"data": [{"id": 1, "name": "Dell PowerEdge R750 Server", "price": 185000000.0, "description": "2x Intel Xeon Gold 6330, 128GB ECC RAM, 4x 1.92TB Enterprise NVMe", "category": "Server"}], "total": 1}
```

migrated: status=200

```text
{"data": [{"id": 1, "name": "Dell PowerEdge R750 Server", "price": 185000000.0, "description": "2x Intel Xeon Gold 6330, 128GB ECC RAM, 4x 1.92TB Enterprise NVMe", "category": "Server"}], "total": 1}
```

### HONEYTOKEN_DECEPTION

baseline: status=None

```text
None
```

source: status=200

```text
{"data": [{"id": 1, "name": "Dell PowerEdge R750 Server", "price": 185000000.0, "description": "2x Intel Xeon Gold 6330, 128GB ECC RAM, 4x 1.92TB Enterprise NVMe", "category": "Server"}], "total": 1}
```

migrated: status=200

```text
{"data": [{"id": 1, "name": "Dell PowerEdge R750 Server", "price": 185000000.0, "description": "2x Intel Xeon Gold 6330, 128GB ECC RAM, 4x 1.92TB Enterprise NVMe", "category": "Server"}], "total": 1}
```

### TEMPORARY_BANNER

baseline: status=200

```text
HTTP/1.1 200 OK
Server: Web Service
Content-Type: text/html; charset=utf-8
Content-Length: 48
Connection: close

<html><body><h1>Service Ready</h1></body></html>
```

source: status=None

```text
Action absent in this version
```

migrated: status=200

```text
<html><body><h1>Service Ready</h1></body></html>
```

### GUIDED_RESPONSE

baseline: status=200

```text
HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Content-Length: 98
Connection: close

<html><body><h1>Request Received</h1><p>You may explore the available resources.</p></body></html>
```

source: status=None

```text
Action absent in this version
```

migrated: status=200

```text
<html><body><h1>Request Received</h1><p>You may explore the available resources.</p></body></html>
```
