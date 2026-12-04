# Contract tích hợp giữa các module

## 1. Network → Detection

```text
NetworkEvent → DetectionResult
```

Giữ nguyên `attacker_id` và `connection_id`.

## 2. Detection → Tracker

Tracker nhận `DetectionResult` và cập nhật `AttackerState` theo `attacker_id`.

Attacker mới → tạo state mới.

Attacker cũ → cập nhật state hiện tại.

## 3. Tracker → Stage

```text
stage = classify_stage(state)
```

Stage classifier nên sử dụng thông tin tích lũy.

## 4. Stage → Policy

```text
action = policy.select(state, stage)
```

Kết quả là `DeceptionAction`.

## 5. Policy → Deception

```text
action + request/session context
→ Deception Engine
```

## 6. Feedback → Reward

```text
previous_state
+
action
+
new_state
+
interaction_outcome
→ reward
```

## 7. Telemetry

Mỗi event:

```text
timestamp
event_type
attacker_id
connection_id
data
```

Event type:

```text
NETWORK
DETECTION
ADAPTIVE
RESPONSE
```

## 8. Ví dụ

### NETWORK

```json
{
  "event_type": "NETWORK",
  "attacker_id": "10.0.0.10",
  "connection_id": "c001",
  "data": {
    "source_port": 41000,
    "destination_port": 22,
    "protocol": "TCP",
    "payload_length": 32
  }
}
```

### DETECTION

```json
{
  "event_type": "DETECTION",
  "attacker_id": "10.0.0.10",
  "connection_id": "c001",
  "data": {
    "behavior": "SCAN",
    "severity": "LOW",
    "evidence": "repeated connection attempts"
  }
}
```

### ADAPTIVE

```json
{
  "event_type": "ADAPTIVE",
  "attacker_id": "10.0.0.10",
  "connection_id": "c001",
  "data": {
    "previous_stage": "UNKNOWN",
    "current_stage": "RECONNAISSANCE",
    "action": "SLOW_RESPONSE"
  }
}
```

### RESPONSE

```json
{
  "event_type": "RESPONSE",
  "attacker_id": "10.0.0.10",
  "connection_id": "c001",
  "data": {
    "action": "SLOW_RESPONSE",
    "response_type": "TCP",
    "response_length": 128,
    "delay_ms": 500
  }
}
```
