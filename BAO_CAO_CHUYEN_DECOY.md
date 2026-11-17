> Cập nhật: API chính là /api/products, /api/search, /download và /view; API /api/v1 cũ vẫn là alias. HTTP hỗ trợ hậu tố khai báo trong filesystem.suffix_aliases và ưu tiên nội dung đã nhận diện ở mọi action (SLOW_RESPONSE vẫn thêm độ trễ). Parser SQL chấp nhận tiền tố khác nhau trước UNION SELECT. Các kết quả SHA256 và mô tả action bên dưới là ghi nhận trước thay đổi này.

# Báo cáo chuyển decoy và tính năng — bản hiện tại

Cập nhật: 17/11/2026. Báo cáo này thay thế báo cáo các đợt trước, đã bao gồm thay đổi `/etc/shadow` trả HTTP 200 và shadow giả.

## 1. Phạm vi hoàn thành

- Nền: commit `5c5af8e` (baseline).
- Nguồn tính năng: worktree `Adaptive_Honeypot` (source).
- Bản sau chuyển: `Adaptive_Honeypot_legacy_base`, nhánh `rebuild/ducln-base` (migrated), chưa commit/push.
- Đã chuyển khai báo decoy sang YAML; filesystem ảo, SQLite mồi, SQLi giới hạn, CSV/SQL dump và gateway HTTP chạy chung với listener qua main.
- Không chuyển frontend đã bỏ, scenario_id, scenario_outcomes, phase hoặc persistence credential qua restart.

Phần chuyển YAML giữ nội dung nền. Phần tích hợp tính năng HTTP mở rộng hành vi so với baseline; không coi toàn bộ công việc chỉ là thay vị trí khai báo.

## 2. Toàn bộ thay đổi

| File | Nội dung |
| --- | --- |
| `config/decoy_world.yaml` — mới | Credential nền, banner, phản hồi, profile/template; catalog filesystem, seed SQLite, cấu hình HTTP. Shadow đặt `readable: true`. |
| `config/decoy_world.py` — mới | Cache YAML, deepcopy, chuyển bytes, render một lượt; giao diện DecoyWorld tương thích SQL/VFS. |
| `deception/honeytoken.py` | Đọc cấu hình/template từ YAML; giữ cấp credential theo IP, token counter và xác thực RAM nền. |
| `deception/services.py` | Nạp phản hồi dịch vụ, FTP, shell và profile từ YAML; giữ nhánh xử lý nền. |
| `deception/banner.py` | Nạp banner, giữ chọn/cache và dựng HTTP header/Content-Length cũ. |
| `network/listener.py` | Chuyển 3 chuỗi phản hồi phiên FTP sang YAML; giữ các nhánh listener. |
| `deception/virtual_filesystem.py` — mới | Tái sử dụng nguyên module nguồn: normalize, alias, quyền, catalog và generator. |
| `deception/decoy_database.py` — mới | Tái sử dụng nguyên module nguồn: SQLite mồi riêng, schema/seed, đọc/export. |
| `deception/sql_deception.py` — mới | Tái sử dụng nguyên parser nguồn: tìm sản phẩm, UNION giới hạn, metadata và dữ liệu mồi. |
| `deception/http_decoy_runtime.py` — mới | Runtime nguồn bỏ scenario_id, đổi ScenarioResponse thành HttpResponse. |
| `deception/engines.py` | Thêm runtime lazy có khóa, HTTP context tùy chọn; gọi runtime sau khi chọn action phù hợp. |
| `honey_adapter.py` — mới | Nối HTTP vào rule/tracker/policy/engine/telemetry nền; ghi IP, UA và request gốc. |
| `honey_gateway.py` — mới | Gateway 8080, header và jitter từ YAML. |
| `app/main.py` | Khởi động gateway/listener cùng tiến trình, dùng chung engine/credential RAM và đóng server khi kết thúc. |
| `requirements.txt` | PyYAML>=6.0,<7; Flask>=3.0,<4. |
| `validation/` — mới | Test hồi quy, test nguồn DB/VFS, test HTTP/FTP, script chụp đầu ra và JSON kết quả. |
| Các tài liệu Markdown | Plan, báo cáo hiện tại, đầu ra đối chiếu đầy đủ. |

Đã kiểm tra SHA256: ba module VFS/SQLite/parser SQL giống nguyên bản nguồn. Không sửa detection rules, AttackStage, tracker, adaptive policy/Q-learning, storage/database.py hoặc telemetry/collector.py.

## 3. Luồng và khác biệt có chủ đích

```text
HTTP gateway → adapter → detection rule → AttackStage → AdaptiveAction
             → DeceptionEngine → runtime SQL/VFS hoặc handler/banner nền
```

- NORMAL/SLOW_RESPONSE/HONEYTOKEN_DECEPTION/VULNERABLE_SERVICE có thể phục vụ nội dung HTTP. SLOW_RESPONSE vẫn áp dụng delay.
- MISLEADING_BANNER/TEMPORARY_BANNER/GUIDED_RESPONSE giữ phản hồi nền, không bị body dựng trước ghi đè như nhánh prepared của nguồn.
- Không tự nâng POST_EXPLOITATION khi đã trả dữ liệu nhạy cảm. FTP dùng credential thành công vẫn kích hoạt honeytoken theo nền.
- HTTP có tracker/policy riêng như cách tách adapter nguồn; Web/FTP dùng chung credential RAM, không hợp nhất toàn bộ lịch sử.
- TCP 80/443 giữ handler nền; HTTP mới đi qua 8080. Cổng 443 nền không có TLS.
- Shadow đọc được theo yêu cầu mới nhất. Đây là khác biệt cố ý với nguồn đang trả 403.

## 4. Đầu ra thực tế so với baseline

Đối chiếu cùng thứ tự 15 request, IP 192.0.2.77, seed=42, tắt Q-learning. Baseline chạy engine và HTTP wrapper cũ; source/migrated chạy adapter HTTP. Không coi baseline có gateway 8080.

| Request mẫu | Baseline 5c5af8e | Migrated hiện tại |
| --- | --- | --- |
| /robots.txt | 200 HTML Admin Portal | 404 HTML nginx; catalog không có robots.txt |
| /api/products | 200 HTML Admin Portal | 200 JSON 4 sản phẩm |
| search q=Dell | 200 HTML Admin Portal | 200 JSON 1 Dell PowerEdge R750 Server |
| search q=SHOW TABLES | 200 HTML Admin Portal | 200 `{"data": [], "total": 0}` |
| UNION 5 cột lấy version/database/user | 200 bảng text credential | 200 JSON MariaDB version, database/user mồi |
| UNION liệt kê bảng | 200 bảng text credential | 200 metadata bảng trong schema sản phẩm |
| UNION lấy customers | 200 Permission denied. | 200 JSON 4 khách hàng giả |
| UNION sai 2 cột | 200 bảng text credential | 500 `{"error": "Internal server error"}` |
| download file=../../../../etc/passwd | 200 passwd giả | 200 cùng nội dung passwd giả |
| download file=../.env | 200 Permission denied. | 200 cấu hình DB/FTP, backup/export |
| /.git/config | Engine trả None trong chuỗi mẫu | 200 git config giả |
| /exports/customers.csv | Engine trả None trong chuỗi mẫu | 200 CSV khách hàng |
| /backup.sql | Engine trả None trong chuỗi mẫu | 200 SQL dump |
| /etc/shadow | 200 shadow giả | **200 cùng shadow giả** |
| download file=../missing.txt | 200 Permission denied. | 404 HTML Not Found |

Baseline trả None nghĩa là không có phản hồi HTTP ở nhánh đó, không phải 404 hay HTTP 200 rỗng.

Ví dụ SQL version:

```json
{"data": [{"id": 1, "name": "10.11.7-MariaDB-2ubuntu2", "price": "nexstore_db", "description": "app_nexstore@localhost", "category": null}], "total": 1}
```

Shadow hiện tại:

```text
root:!:20000:0:99999:7:::
www-data:!:20000:0:99999:7:::
mysql:!:20000:0:99999:7:::
```

14/15 body giống source; shadow khác theo yêu cầu. Không kết luận stage/action giống nguồn: sau lấy customers, nguồn dùng POST_EXPLOITATION/VULNERABLE_SERVICE, migrated vẫn EXPLOITATION/HONEYTOKEN_DECEPTION.

Xem [DOI_CHIEU_DAU_RA.md](DOI_CHIEU_DAU_RA.md) để đọc nguyên body của cả ba bản, kể cả CSV/dump và kết quả ép từng action. JSON tương ứng ở `validation/results/baseline.json`, `source.json`, `migrated.json` chứa request, status, content-type, headers, body, stage/action. Header là ở lớp adapter/wrapper, không phải toàn bộ wire header.

## 5. Các test đã chạy lại

```text
68 passed, 672 subtests passed in 6.87s
```

| Nhóm test | Nội dung/đầu ra xác nhận |
| --- | --- |
| test_legacy_decoy_config.py | 10 test dữ liệu, template, banner/cache, credential theo IP, manager mới, FTP, AST listener; 672 trường hợp engine nền giống baseline. |
| test_decoy_database.py | Metadata/rows, giới hạn SQL, export, seed/reopen và trường hợp không hỗ trợ; tái sử dụng test nguồn. |
| test_virtual_filesystem.py | Normalize/encoding/alias, file/thư mục/quyền và giới hạn; tái sử dụng test nguồn. |
| test_http_sql_file_and_telemetry | SQL trả 4 customers, .env đúng credential, shadow 200 đúng bytes nền, CSV/dump 200, missing 404; 9 request có 9 events và 9 adaptive responses. |
| test_actions_control_http_body | 4 action nội dung trả JSON Dell; 3 action banner/guided trả HTTP HTML không chứa Dell. |
| test_http_errors_and_head | HEAD body rỗng; thiếu tham số 400; POST file 405; UNION sai 500; request quá lớn 413. |
| test_real_http_to_ftp_socket | HTTP thật lấy .env → socket FTP USER/PASS/PWD/QUIT; telemetry và honeytoken_triggered=1. |
| test_main_starts_both_transports_and_stops | Main với cổng tạm khởi động hai transport, HTTP trả 4 sản phẩm, một Server header nginx/1.24.0 (Ubuntu), dừng listener. |
| capture_outputs.py | Chạy lại ba phiên bản trong tiến trình/database tạm riêng; ghi 15 request, FTP manager và ép action. |
| git diff --check | Exit 0; cảnh báo LF/CRLF ở requirements.txt không phải lỗi test. |

Test nội dung dùng seed cố định, delay=0 hoặc Q-learning tắt khi cần tái lập; không phải benchmark độ trễ/Q-learning. Test restart credential tạo manager mới, chưa restart tiến trình trên VM.

## 6. Luồng socket và telemetry mới nhất

Nguồn: [validation/results/socket_flow.json](validation/results/socket_flow.json).

`.env` của lần chạy ghi nhận FTP_USERNAME=db_admin, FTP_PASSWORD=Admin@123. Đây là tài khoản FTP chọn từ danh sách nền; tên có chữ db không biến nó thành credential DB.

```text
220 FileZilla Server 1.6.7 ready
331 Password required
230 User logged in successfully.
257 "/var/www/html" is the current directory
221 Goodbye.
```

| Bảng | Số dòng |
| --- | ---: |
| network_events | 6 |
| detection_results | 1 |
| attacker_states | 1 |
| adaptive_responses | 5 |

Event kết nối FTP rỗng được lưu nhưng không có adaptive response theo nền. Credential/banner là giá trị thực của lần chạy này, có thể thay đổi ở lần demo khác.

## 7. Giới hạn và việc chưa kiểm tra

- Chưa test VM 192.168.151.103, nmap/dirsearch hoặc tải dài hạn. Socket dùng loopback/cổng tạm; test main có thay thế server/cổng có kiểm soát.
- Không có frontend, auth/upload nghiệp vụ, thực thi shell, FTP data channel hoặc SQL tùy ý. Không thêm các tính năng đó khi chuyển.
- Q-learning bật mặc định: request UNKNOWN có thể nhận banner/guided, không bảo đảm luôn nhận nội dung trong bảng demo.
- HTTP/FTP có tracker riêng nhưng ghi chung telemetry; chỉ credential được chia sẻ, stage hai transport không luôn đồng bộ.
- Runtime giữ hành vi nguồn cấp credential cho file hợp lệ kể cả file không chứa tài khoản/HEAD và khi SQL nhạy cảm. Xác thực FTP theo nền, nhưng thời điểm cấp token của HTTP mới không hoàn toàn giống baseline.
- Flask chặn 413 trước adapter nên request đó chưa được ghi qua telemetry ứng dụng. Request bình thường trong bộ demo đã được kiểm tra log/DB.
- Loader cache YAML, cần restart sau sửa cấu hình; chưa full schema validation ở loader. DB/VFS kiểm tra phần cấu hình chúng dùng.
- Chưa commit/push; giữ worktree nguồn để tham khảo và đối chiếu.

## 8. Chạy lại

Từ Adaptive_Honeypot_legacy_base, sau khi kích hoạt môi trường ảo:

```powershell
python -m pip install -r requirements.txt
python app/main.py
```

Terminal kiểm thử riêng, cần có pytest:

```powershell
python -m pytest validation -q
python validation/capture_outputs.py
```

Script đối chiếu cần commit 5c5af8e và worktree nguồn còn tồn tại. Pytest là dependency kiểm thử, không nằm trong requirements chạy ứng dụng. Các JSON chứa dữ liệu mồi, không phải dữ liệu thật.
