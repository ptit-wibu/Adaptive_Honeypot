# Adaptive Honeypot

Hệ thống Honeypot thích nghi dựa trên hành vi, có khả năng theo dõi từng attacker độc lập, suy luận giai đoạn tấn công và thay đổi phản hồi deception theo trạng thái quan sát được.

## 1. Mục tiêu dự án

Đồ án xây dựng một Honeypot thích nghi có khả năng thay đổi chiến lược phản hồi dựa trên hành vi và giai đoạn tấn công được suy luận của từng attacker.

### Luồng xử lý chính

```text
ATTACKER
   │
   ▼
Network Layer
   │
   ▼
Detection
   │
   ▼
Attacker Tracker
   │
   ▼
Attacker State
   │
   ▼
Attack Stage
   │
   ▼
Adaptive Policy
   │
   ▼
Deception Action
   │
   ▼
Deception Engine
   │
   ▼
RESPONSE
   │
   └──────── feedback ───────►
```

Telemetry là thành phần xuyên suốt:

```text
Network ───────┐
Detection ─────┤
Adaptive ──────┼──→ Telemetry Collector → Storage
Deception ─────┤
Response ──────┘
```

Telemetry không phải là một bước mới trong flow chính mà có nhiệm vụ quan sát và ghi nhận hoạt động.

## 2. Đóng góp chính

Đóng góp chính nằm ở tầng `Adaptive Policy`.

Thay vì trả về một phản hồi cố định cho mọi attacker, hệ thống duy trì một `AttackerState` riêng cho từng attacker và thay đổi deception dựa trên `Attack Stage`.

Cơ chế ban đầu là Rule-based Policy. Q-learning được xây dựng như phần mở rộng để nghiên cứu và đánh giá khả năng học chính sách.

## 3. Cấu trúc thư mục

```text
Adaptive-Honeypot/
├── app/
│   ├── __init__.py
│   └── main.py
├── network/
│   ├── __init__.py
│   ├── listener.py
│   └── events.py
├── detection/
│   ├── __init__.py
│   ├── detector.py
│   └── rules.py
├── attacker/
│   ├── __init__.py
│   ├── state.py
│   ├── tracker.py
│   └── stage.py
├── adaptive/
│   ├── __init__.py
│   ├── action.py
│   ├── policy.py
│   ├── reward.py
│   └── q_learning.py
├── deception/
│   ├── __init__.py
│   ├── engine.py
│   ├── banners.py
│   ├── services.py
│   └── honeytoken.py
├── telemetry/
│   ├── __init__.py
│   └── collector.py
├── storage/
│   ├── __init__.py
│   └── database.py
├── config/
│   ├── __init__.py
│   └── settings.py
├── tests/
├── docs/
├── requirements.txt
├── README.md
└── .gitignore
```

## 4. Mô hình hành vi tấn công

Các hành vi ban đầu:

- `PORT_SCAN` — quét cổng
- `BRUTE_FORCE` — dò mật khẩu
- `FLOOD_ATTACK` — tấn công ngập lụt
- `PATH_TRAVERSAL` — truy cập đường dẫn bất hợp lệ
- `SQL_INJECTION` — chèn SQL
- `COMMAND_INJECTION` — chèn lệnh
- `XSS_ATTACK` — tấn công XSS
-  etc...

Các giai đoạn:

```text
UNKNOWN
   ↓
RECONNAISSANCE
   ↓
INITIAL_ACCESS
   ↓
EXPLOITATION
   ↓
POST_EXPLOITATION
```

Giai đoạn được suy luận từ state và lịch sử của attacker, không chỉ từ một request.

## 5. Deception Action ban đầu

- `NORMAL` — phản hồi bình thường
- `SLOW_RESPONSE` — phản hồi chậm
- `MISLEADING_BANNER` — banner gây nhiễu
- `VULNERABLE_SERVICE` — mô phỏng dịch vụ có lỗ hổng
- `HONEYTOKEN_DECEPTION` — sử dụng honeytoken để theo dõi attacker

Ví dụ:

| Attack Stage | Deception Action |
|---|---|
| `RECONNAISSANCE` | `SLOW_RESPONSE` |
| `INITIAL_ACCESS` | `MISLEADING_BANNER` |
| `EXPLOITATION` | `VULNERABLE_SERVICE` |
| `POST_EXPLOITATION` | `HONEYTOKEN_DECEPTION` |

Đây là các luật thực nghiệm ban đầu của đồ án.

## 6. Định danh attacker

Trong MVP:

```text
attacker_id = source IP
```

Mỗi attacker có một `AttackerState` riêng. Việc xác định danh tính nâng cao trong NAT/shared-IP nằm ngoài MVP.

## 7. Q-learning

Q-learning nằm bên trong `Adaptive Policy`:

```text
Attack Stage
     ↓
Adaptive Policy
     │
     ├── Rule-based Policy
     │
     └── Q-learning Policy
             ↓
      Deception Action
             ↓
          Response
             ↓
         New State
             ↓
           Reward
             ↓
       Q-table update
```

Q-table được chia sẻ giữa các attacker, trong khi `AttackerState` vẫn độc lập.

Sử dụng Tabular Q-learning; không cần Neural Network, PyTorch hoặc TensorFlow cho phiên bản ban đầu.

## 8. MVP

MVP phải:

1. Nhận network interaction.
2. Phát hiện một tập nhỏ hành vi.
3. Theo dõi nhiều attacker độc lập.
4. Suy luận Attack Stage.
5. Chọn deception thích nghi.
6. Thực thi deception.
7. Thu thập và lưu telemetry.
8. Chứng minh các attacker khác nhau nhận được phản hồi khác nhau.

Pipeline end-to-end phải ổn định trước khi tích hợp Q-learning.

## 9. Đánh giá

Kế hoạch đánh giá:

```text
Static Baseline
      vs
Rule-based Adaptive
      vs
Q-learning Adaptive
```

Metric có thể gồm thời gian tương tác, số interaction tiếp theo, độ đa dạng hành vi, tiến triển stage, số lần tương tác honeytoken, độ trễ phản hồi và chi phí tài nguyên.

## 10. Nguyên tắc phát triển

```text
MVP Core > Telemetry/Evaluation > Q-learning
```

Không hy sinh pipeline adaptive end-to-end ổn định chỉ để hoàn thành Q-learning.
