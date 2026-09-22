# Kiến trúc hệ thống

## 1. Nguyên tắc

```text
Network
   ↓
Detection
   ↓
Attacker Tracking
   ↓
Attacker State
   ↓
Attack Stage
   ↓
Adaptive Policy
   ↓
Deception
   ↓
Response
```

Telemetry quan sát toàn bộ pipeline nhưng không phải một tầng quyết định riêng.

## 2. Trách nhiệm module

### `app/main.py`
Điểm khởi chạy. Khởi tạo component, kết nối dependency và chạy hệ thống. Không chứa nhiều business logic.

### `network/events.py`
Định nghĩa `NetworkEvent`:

```text
timestamp
attacker_id
source_port
destination_port
protocol
payload
connection_id
```

### `network/listener.py`
Nhận traffic, quản lý connection, giới hạn payload và tạo `NetworkEvent`. Không quyết định Attack Stage hoặc Policy.

### `detection/rules.py`
Chứa các luật phát hiện hành vi.

### `detection/detector.py`
`NetworkEvent → DetectionResult` với:

```text
attacker_id
connection_id
behavior
severity
evidence
```

### `attacker/state.py`
State tích lũy của một attacker:

```text
attacker_id
first_seen
last_seen
connection_count
unique_ports
behaviors
behavior_history
scan_count
brute_force_count
exploit_count
interaction_count
honeytoken_triggered
current_stage
current_action
```

### `attacker/tracker.py`
Quản lý:

```text
attacker_id → AttackerState
```

Không sử dụng global `current_attacker` hoặc `current_stage`.

### `attacker/stage.py`
Suy luận `AttackStage` từ state và lịch sử.

### `adaptive/action.py`
Định nghĩa `DeceptionAction`.

### `adaptive/policy.py`
Quyết định action. Ban đầu là Rule-based Policy; về sau có thể lựa chọn Q-learning Policy.

### `adaptive/reward.py`
Tính reward từ state transition và kết quả interaction. Không chọn action.

### `adaptive/q_learning.py`
Triển khai Tabular Q-learning:

```text
Q(s,a) ← Q(s,a) + α[r + γ max Q(s',a') - Q(s,a)]
```

### `deception/engine.py`
Thực thi action.

### `deception/banners.py`
Chứa fake service banners.

### `deception/services.py`
Chứa fake service responses.

### `deception/honeytoken.py`
Chứa username, password, API key, file hoặc tài nguyên giả.

### `telemetry/collector.py`
Thu thập event từ các tầng.

### `storage/database.py`
Lưu telemetry. SQLite là storage ban đầu.

### `config/settings.py`
Quản lý port, timeout, payload limit, detection, deception và Q-learning parameters.

## 3. Hướng phụ thuộc

```text
app
 ↓
network
 ↓
detection
 ↓
attacker
 ↓
adaptive
 ↓
deception
 ↓
telemetry / storage
```

Không import ngược `app.main` từ các tầng dưới.

## 4. Multi-attacker

```text
Attacker A
 ├── scan_count = 5
 ├── stage = RECONNAISSANCE
 └── action = SLOW_RESPONSE

Attacker B
 ├── brute_force_count = 8
 ├── stage = INITIAL_ACCESS
 └── action = MISLEADING_BANNER
```

State của A không được làm thay đổi trực tiếp state của B.

## 5. Attacker và connection

```text
attacker_id   = định danh attacker
connection_id = định danh session
```

Một attacker có thể có nhiều connection.

## 6. Cách ly lỗi

Lỗi telemetry/storage không nên làm hỏng state tracking hoặc adaptive decision nếu có thể cách ly. Payload mạng phải có giới hạn kích thước.
