# Thiết kế Telemetry

## 1. Mục đích

Telemetry phục vụ quan sát, debug, thí nghiệm, đánh giá và tái dựng interaction.

Nó không phải node mới trong flow chính.

## 2. Event chung

```text
timestamp
event_type
attacker_id
connection_id
data
```

## 3. Event type

### NETWORK

```text
source_port
destination_port
protocol
payload_length
payload_preview
```

Payload preview phải có giới hạn.

### DETECTION

```text
behavior
severity
evidence
```

### ADAPTIVE

```text
previous_stage
current_stage
action
```

### RESPONSE

```text
action
response_type
response_length
delay_ms
```

## 4. Liên kết event

```text
c001
 ├── NETWORK
 ├── DETECTION
 ├── ADAPTIVE
 └── RESPONSE
```

Event cùng `attacker_id` thể hiện hoạt động tích lũy của một attacker.

## 5. Storage

```text
SQLite
```

Mô hình event-oriented đơn giản là đủ cho MVP.

## 6. Độ tin cậy

Telemetry nên hoạt động theo hướng best-effort. Lỗi database/logging không nên làm hỏng state hoặc adaptive decision nếu có thể cách ly.

## 7. Phục vụ đánh giá

Có thể tính:

- thời gian tương tác;
- số interaction;
- độ đa dạng hành vi;
- tiến triển Attack Stage;
- số lần tương tác honeytoken;
- response latency;
- tần suất action;
- resource overhead.
