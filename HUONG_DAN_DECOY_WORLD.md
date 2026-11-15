# Cấu hình dữ liệu mồi tập trung

Nguồn dữ liệu: `config/decoy_world.yaml`. Bộ nạp: `config/decoy_world.py`.
Chỉnh YAML rồi khởi động lại các tiến trình Web/listener để nhận thay đổi. File được tìm theo vị trí module, không phụ thuộc thư mục chạy lệnh.

## Những phần đã chuyển

| Nguồn trước đây | Nội dung trong YAML |
|---|---|
| `deception/honeytoken.py` | Tập username/password mồi, credential tĩnh, phản hồi SQLi theo nhánh, XSS, command injection, nội dung file hệ thống và mẫu `.env` |
| `deception/banner.py` | Banner SSH/FTP/Telnet, nội dung và Server header HTTP, chuỗi phiên bản MySQL |
| `deception/services.py` | Các biến thể phản hồi dịch vụ, hồ sơ OS/hostname/user, output shell, nội dung FTP sau login |
| `network/listener.py` | Phản hồi login thành công, từ chối quyền và kết thúc phiên mồi |
| `honey_adapter.py` | Trang 404 thường và mẫu phản chiếu URL |
| `honey_gateway.py` | Server header ngụy trang và dữ liệu trang chủ |
| `config/decoy_world.yaml` (`web.products`, `brand`) | Danh mục sản phẩm và thông tin thương hiệu dùng bởi API của gateway |

Các nội dung được giữ nguyên trong lần tách này, bao gồm các thông tin mồi cũ; việc gom cấu hình không chứng minh các thông tin doanh nghiệp hay banner đó có thật.

## Những phần giữ lại sau rà soát

- `config/settings.py`, `honeypot_rules.yaml`: cổng bind, database telemetry, giới hạn, ngưỡng detection, bật/tắt Q-learning và route giám sát là cấu hình vận hành.
- `detection/`: regex, signature, lịch sử và thuật toán đánh giá là logic phát hiện.
- `attacker/`, `adaptive/`: phân loại stage, policy, reward, Q-table và trạng thái phiên là logic/trạng thái chạy.
- `network/`: socket, parser, handshake framing, xử lý USER/PASS và mã/phản hồi chuẩn FTP trước login vẫn thuộc giao thức.
- `storage/`, `telemetry/`: schema lưu sự kiện, SQL ghi log và truy vết không phải database mồi.
- `deception/engines.py`: dispatch và chọn cách phản hồi giữ trong Python.
- Template HTML: CSS, bố cục, nút, nhãn thao tác, URL route và JavaScript tương tác giữ trong template. Dữ liệu sản phẩm hiển thị bằng vòng lặp Jinja, cùng nguồn với API.
- Entry point, tài liệu sơ đồ, generator HTML và test: thông báo vận hành, ví dụ và test fixture không dùng làm dữ liệu mồi lúc chạy nên không chuyển.

## Cách chỉnh

Các nhóm chính: `honeytoken`, `filesystem`, `services`, `banners`, `web`, `brand`.

Ví dụ thay tài khoản tĩnh được tiết lộ qua SQLi và được nhận diện tại FTP:

```yaml
honeytoken:
  static_credential:
    username: db_root
    password: YourDecoyPassword
    token_id: credential-static-dbroot
```

Đây là đoạn minh họa; chỉnh khóa hiện có, không thay toàn bộ file bằng đoạn trên. `token_id` định danh token, không phải phần văn bản tùy ý đổi giữa một phiên chạy.

Các mẫu dùng `${query}`, `${query_preview}`, `${username}`, `${password}`, `${target}`, `${filename}`, `${order_id}` hoặc các trường profile như `${hostname}`, `${uid}`. Caller Python cung cấp giá trị tương ứng. `${static_username}`, `${static_password}`, `${server_header}` lấy từ cấu hình chung.

Thay thế chỉ thực hiện một lần; input chứa `${...}` không được thực thi hay tiếp tục nội suy. JSON vẫn được serialize bằng thư viện JSON, template HTML sản phẩm vẫn dùng autoescape của Jinja. Cơ chế phản chiếu XSS đã có trước đây được giữ nguyên trong phạm vi refactor.

Nội dung dùng chung có thể tham chiếu bằng `$ref`:

```yaml
services:
  shell:
    passwd:
      $ref: filesystem.files.passwd.content
```

LFI, command injection và shell đang dùng chung nội dung này. Tham chiếu là đường dẫn khóa YAML, không phải đường dẫn đọc file thật. Bộ nạp kiểm tra tham chiếu thiếu/vòng lặp, biến không hỗ trợ, cấu trúc chính, danh sách rỗng và header không hợp lệ. Thiếu biến tại lúc render gây lỗi rõ ràng; không dùng eval hay Jinja để thực thi mẫu phản hồi.

`web.products` dùng cho cả API và HTML. `icon` là trường hiển thị bổ sung, có thể bỏ để dùng icon mặc định. Các response được trả bản sao độc lập, tránh thay đổi dữ liệu của request khác.

## Phạm vi hiện tại

Đã triển khai KB1 và KB3 qua `deception/scenario_runtime.py`. Xem [hướng dẫn chạy và demo](HUONG_DAN_KB1_KB3.md).

- `filesystem.files`, `directories`, `aliases`, `working_directory`: cây filesystem ảo chuẩn hóa `.`/`..`, đường dẫn tuyệt đối/tương đối và mã hóa URL có giới hạn. Không đọc file thật từ đường dẫn attacker đưa vào.
- `decoy_database.tables`: nguồn schema và bản ghi chung; SQLite mồi được seed riêng tại `data/nexstore_decoy.db` mặc định (cạnh DB telemetry). Có thể đổi đường dẫn bằng `settings.storage.decoy_database_path`; không được trùng DB telemetry.
- SQLi đọc dữ liệu qua tập truy vấn giới hạn; metadata bảng/cột được sinh từ schema thực của DB mồi, không còn mẫu metadata sao chép riêng.
- CSV và SQL dump được sinh từ cùng DB. `export_reference` liên kết bản xuất với token được cấp cho từng IP; không chứng minh dữ liệu đã được dùng bên ngoài.
- Credential trong `.env` bền vững qua restart/nhiều instance và có thể được nhận diện tại FTP từ IP khác. Token được cấp không đồng nghĩa token được sử dụng.
- Gateway giữ nguyên bytes, MIME và Content-Disposition của file; stage POST_EXPLOITATION không thay nội dung download bằng phản hồi shell. HEAD không có thân và không phát DATA_EXFILTRATION.
- `scenario_outcomes` lưu prepared/served/failed cùng kịch bản, phase, tài nguyên, số dòng/byte và token. `served` là bàn giao response cho transport, chưa chứng minh client lưu đủ file.

Danh sách thư mục FTP/shell cũ vẫn là mẫu phản hồi; chưa bổ sung FTP data channel, shell filesystem đầy đủ hay các kịch bản KB2/KB4–KB10. `scenarios.enabled` điều khiển handler HTTP mới; các bẫy cũ vẫn hoạt động theo policy hiện có.

Các profile/banner hiện vẫn giữ cơ chế chọn ngẫu nhiên cũ. Việc gom dữ liệu chưa thay cơ chế đó bằng một persona thống nhất xuyên giao thức. Banner MySQL hiện là stub cũ, chưa phải một server MySQL dùng được với client chuẩn.

## Kiểm chứng

```powershell
.\.venv\Scripts\python.exe -m pytest validation/ -q
```

- Nhóm test bao phủ cấu hình, VFS, SQLite, migration/telemetry, token bền vững và HTTP end-to-end. Dùng database tạm cho các kiểm thử tích hợp.
- 59 phép đối chiếu trước–sau thuộc đợt tách cấu hình trước đây; từ đợt KB1/KB3, metadata và dữ liệu phản hồi đã chuyển sang DB mồi nên có thay đổi có chủ đích.
- `git diff --check` không báo lỗi.
- Bộ test cũ trong `tests/` chưa chạy được vì import `aggregator.aggregator`, `Detector`, `DetectionResult` không còn có trong workspace; không sửa các test/module ngoài phạm vi này.
