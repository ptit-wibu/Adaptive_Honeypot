# Kế hoạch chuyển tính năng trên nền code cũ

## Đợt chuyển tính năng còn lại

1. Tái sử dụng nguyên module VFS, SQLite và parser SQL của worktree nguồn; chỉ bổ sung dữ liệu YAML mà chúng thực sự dùng.
2. Chuyển HTTP runtime, bỏ scenario_id/outcome/phase. Engine chỉ gọi runtime trong các action phục vụ nội dung (NORMAL/SLOW_RESPONSE, HONEYTOKEN_DECEPTION, VULNERABLE_SERVICE); banner/guided vẫn chạy nhánh cũ.
3. Chuyển gateway và adapter tối thiểu, dùng rule/stage/policy cũ, không tự nâng stage theo kết quả trả dữ liệu. Chia sẻ credential RAM giữa Web/FTP qua main.
4. Kiểm tra hồi quy cũ và request mới; ghi body/status/header thực tế cùng baseline 5c5af8e và nguồn đang có tính năng. Các khác biệt do bỏ bypass action phải được ghi rõ.
5. Không chuyển frontend đã bỏ, persistence credential, scenario outcome hoặc bổ sung kiểu tấn công mới. Phần tích hợp HTTP và loader tương thích là code nối cần thiết, không phải thêm tính năng ngoài phạm vi.

## Tiến độ chuyển từng phần

- Đợt 1: đã chuyển danh sách credential và các bảng phản hồi tĩnh trong `honeytoken.py`, bảng responses và danh sách profile trong `services.py` sang YAML.
- Thêm loader trả bản sao dữ liệu và chuyển chuỗi phản hồi về bytes; thêm dependency PyYAML.
- 4 nhóm kiểm tra đạt: dữ liệu/cấu trúc code so với `5c5af8e`, chọn profile, credential/đầu ra decoy, cách ly dữ liệu cấu hình. Kiểm tra cấu trúc xác nhận ngoài import/khai báo dữ liệu, các nhánh xử lý của hai file không đổi.
- Đợt 2: đã chuyển banner thường/tạm thời của HTTP/FTP/SSH/TELNET/MYSQL, phản hồi FTP trước/sau đăng nhập và guided, cùng các nội dung shell tĩnh (ls/passwd/ps/netstat). HTTP vẫn dựng header và Content-Length bằng hàm cũ.
- 7 nhóm test đạt sau đợt 2: bao gồm 672 trường hợp engine và đối chiếu toàn bộ biến thể banner, chọn/cache banner cho 5 dịch vụ qua 20 seed.
- Đợt 3: đã chuyển template động `.env`, bảng kết quả SQL chứa credential và 6 phản hồi shell theo profile. Loader thêm `render()` thay biến một lần, trả bytes UTF-8; giữ điểm gọi cấp credential và chọn profile như cũ.
- 9 nhóm test đạt: thêm đối chiếu template và trạng thái cấp credential qua 30 seed, kiểm tra giá trị chứa ngoặc nhọn không bị render lại và lỗi thiếu biến.
- Đợt 4: chuyển 3 phản hồi phiên FTP trong listener sang YAML. Chốt phần chuyển dữ liệu mồi hiện có; giữ hằng giao thức, điều kiện detection, policy, cổng và timeout trong code/cấu hình vận hành cũ.
- Kiểm tra cuối: 10 nhóm PASS, 0.663 giây; `git diff --check` đạt. Chi tiết ở `BAO_CAO_CHUYEN_DECOY.md`.
- Đợt 5: đã chuyển SQLi, SQLite, filesystem ảo, CSV/dump, HTTP runtime và gateway; main khởi động Web cùng listener, dùng chung credential RAM.
- Kiểm tra sau chuyển: 68 test và 672 subtest đạt (6.76 giây). Đã test socket loopback HTTP → đọc .env → FTP USER/PASS/PWD/QUIT, telemetry và khởi động/dừng qua main với cổng tạm. Chưa chạy lại trên VM hoặc bằng nmap/dirsearch.
- Đã chụp 15 request trên ba phiên bản; body/status/content-type của bản chuyển giống bản nguồn trong bộ mẫu. Chi tiết đầu ra nằm ở `DOI_CHIEU_DAU_RA.md`, tổng kết ở `BAO_CAO_CHUYEN_DECOY.md`.

## Phạm vi và nguyên tắc

- Nền triển khai: commit `5c5af8e`, nhánh `rebuild/ducln-base` trong worktree `Adaptive_Honeypot_legacy_base`.
- Giữ nguyên worktree `Adaptive_Honeypot` để tham khảo; không chép đè toàn bộ file từ bản hiện tại.
- Ưu tiên tái sử dụng code cũ, thay đổi nhỏ và code đơn giản.
- Không chuyển `scenario_id`, `scenario_outcomes`, cơ chế `phase` hay bộ quản lý tiến trình riêng cho kịch bản.
- Luồng quyết định chung: detection rule → AttackStage → AdaptiveAction → DeceptionEngine → phản hồi.
- Giữ cách phân loại stage, ánh xạ action, tập action Q-learning và thứ tự handler của nền cũ. Không suy ra POST_EXPLOITATION chỉ vì phản hồi đã chứa dữ liệu mồi.
- Các bước dưới đây ghi phạm vi kế hoạch; trạng thái thực hiện và các giới hạn được ghi ở phần tiến độ và báo cáo, không coi mọi đề xuất ban đầu là đã hoàn tất.

## 1. Chốt hành vi nền

- Kiểm tra đường đi request, detection, policy, engine và telemetry của commit nền.
- Ghi nhận đầu ra đặc trưng của các action và handler để đối chiếu sau mỗi bước.
- Kiểm tra FTP: tài khoản được cấp theo IP, từ chối IP khác, mất trạng thái cấp sau restart; token dạng bộ đếm như cũ.
- Giữ danh sách username/password và nội dung decoy đúng bản nền; không thêm tài khoản DB vào nguồn tài khoản FTP.

## 2. Chuyển khai báo decoy sang YAML

- Chuyển từng danh sách, chuỗi phản hồi và template phù hợp; không chuyển logic điều khiển sang cấu hình.
- Loader đơn giản, có kiểm tra các trường bắt buộc. Chỉ thêm khả năng render cần thiết.
- Giữ nguyên giá trị, kiểu dữ liệu, xuống dòng và thời điểm cấp credential; mật khẩu dạng số phải là chuỗi YAML.
- Đối chiếu phản hồi và xác thực trước/sau; không đổi cơ chế lựa chọn tài khoản, token ID hoặc lưu trạng thái.

## 3. Bổ sung path traversal và filesystem ảo

- Tích hợp qua handler path traversal của engine cũ, giữ thứ tự ưu tiên handler.
- Khai báo cây thư mục, file, alias, nội dung và quyền truy cập giả trong YAML.
- Xử lý đường dẫn tương đối/tuyệt đối, `../` và URL encoding theo quy tắc thống nhất; không đọc filesystem thật từ đường dẫn do attacker cung cấp.
- Hỗ trợ đọc file văn bản, `.env`, CSV và SQL dump; lỗi không tồn tại, thư mục, từ chối truy cập và request không hợp lệ.
- `.env` dùng credential FTP của cơ chế cấp theo IP cũ; thông tin DB tách riêng.
- Chỉ gọi cấp credential khi nội dung thực sự cần nó; kiểm tra riêng hành vi HEAD.
- Khi có HTTP gateway: hỗ trợ GET/HEAD, Content-Type, mã lỗi và Content-Disposition cho file tải xuống.
- CSV/SQL dump dùng chung dữ liệu mồi với SQLi, bổ sung sau khi bước 4 hoàn tất.
- Bổ sung detection còn thiếu dựa trên request qua rule chung; không dùng mã KB hoặc kết quả trả dữ liệu để tự thay đổi stage.

## 4. Bổ sung SQLi và SQLite dữ liệu mồi

- Tích hợp qua handler SQLi của engine cũ; không dựng sẵn body để bỏ qua action đã chọn.
- SQLite mồi tách biệt telemetry; chỉ chứa dữ liệu giả được khai báo trong YAML.
- Bổ sung bảng products/categories và các bảng nghiệp vụ cần cho demo; dữ liệu nhất quán với CSV/backup.
- Endpoint tìm sản phẩm xử lý từ khóa bình thường; câu `SHOW TABLES` hoặc `SELECT ...` đơn lẻ không tự trở thành truy vấn quản trị qua ô tìm kiếm.
- Mô phỏng các mẫu injection được hỗ trợ, gồm thoát chuỗi và UNION có số cột phù hợp; giới hạn parser và dữ liệu truy cập. Không thực thi SQL tùy ý từ request.
- Bổ sung dò phiên bản/database/user, metadata bảng/cột và trích xuất dữ liệu giả trong phạm vi parser đã xác định.
- Phản hồi HTTP giữ schema của tìm kiếm sản phẩm, không lộ trường query hay metadata nội bộ. Nếu mô phỏng metadata MariaDB thì thống nhất kiểu/cột và phiên bản.
- Giới hạn kích thước request/kết quả; xử lý payload sai hoặc không hỗ trợ theo hành vi được mô tả và kiểm thử.
- Không thêm phase, bảng outcome hoặc cơ chế tự nâng stage khi lấy dữ liệu.

## 5. HTTP gateway, main và log

- Bổ sung gateway sau khi các handler hoạt động; chỉ cần chạy main để khởi động các dịch vụ cần thiết.
- Web và FTP dùng chung bộ quản lý credential trong RAM để giữ đúng logic xác thực cũ.
- Request đi qua detection/policy/engine; action phải thực sự quyết định phản hồi, không chỉ xuất hiện trong log.
- Lưu IP, UA, request/payload gốc, detection, stage và action bằng telemetry chung; không tạo hệ thống outcome riêng.
- Kiểm tra bind cổng, trạng thái khởi động, lỗi chiếm cổng và dừng dịch vụ.
- Header/framework và jitter là phần hoàn thiện sau; không làm thay đổi delay của action một cách ngầm định.

## Kiểm thử và điều kiện hoàn tất

- Sau bước 2: chứng minh việc đổi nơi khai báo không đổi đầu ra và logic xác thực nền.
- Sau bước 3–4: kiểm tra đầu ra đúng/sai, giới hạn parser, đường dẫn, GET/HEAD, tính nhất quán giữa SQL/CSV/dump và cách từng action tác động phản hồi.
- Kiểm tra FTP bằng socket: tài khoản chưa cấp, đúng/sai IP, tài khoản DB, cấp lại cùng IP, sau restart.
- Sau bước 5: test HTTP/FTP qua main, đối chiếu terminal và database telemetry.
- Viết kịch bản demo SQLi/path traversal theo hành vi thực tế đã kiểm thử. Không cam kết mọi request lấy dữ liệu đều thành công nếu action nền chọn loại phản hồi khác.
- Ghi rõ mọi khác biệt cần thiết so với `5c5af8e`; không gộp thay đổi logic vào commit chỉ chuyển cấu hình.
