# Đặc tả MVP

## 1. Mục tiêu

Chứng minh Honeypot có thể quan sát hành vi attacker và thay đổi deception độc lập cho nhiều attacker.

## 2. Chức năng bắt buộc

### Network
- nhận network interaction;
- tạo `connection_id`;
- chuẩn hóa event;
- giới hạn payload.

### Detection

```text
PORT_SCAN
FLOOD_ATTACK
BRUTE_FORCE
PATH_TRAVERSAL
SQL_INJECTION
COMMAND_INJECTION
XSS_ATTACK
...
```

### Attacker Tracking
- một state cho mỗi attacker;
- hỗ trợ nhiều attacker;
- cập nhật counter/history.

### Attack Stage

```text
UNKNOWN
RECONNAISSANCE
INITIAL_ACCESS
EXPLOITATION
POST_EXPLOITATION
```

### Adaptive Policy

```text
RECONNAISSANCE → SLOW_RESPONSE
INITIAL_ACCESS → MISLEADING_BANNER
EXPLOITATION → VULNERABLE_SERVICE
POST_EXPLOITATION → HONEYTOKEN_DECEPTION
```

### Deception
Có đủ fake behavior để chứng minh sự khác nhau giữa các action.

### Telemetry
Ghi `NETWORK`, `DETECTION`, `ADAPTIVE`, `RESPONSE`.

### Storage
SQLite đủ cho MVP.

## 3. Ngoài phạm vi MVP

Không bắt buộc:

- Random Forest;
- Deep Learning;
- LLM-based Detection;
- hạ tầng phân tán;
- SIEM đầy đủ;
- SSH/FTP production-grade;
- attribution nâng cao trong NAT/shared-IP;
- fingerprint attacker phức tạp;
- orchestration quy mô lớn.

## 4. Kịch bản chấp nhận

### Attacker A

```text
SCAN
 ↓
RECONNAISSANCE
 ↓
SLOW_RESPONSE
```

Sau đó:

```text
EXPLOIT
 ↓
EXPLOITATION
 ↓
VULNERABLE_SERVICE
```

### Attacker B

```text
BRUTE_FORCE
 ↓
INITIAL_ACCESS
 ↓
MISLEADING_BANNER
```

State của A không được làm thay đổi state của B.

## 5. Definition of Done

MVP hoàn thành khi:

1. Pipeline chạy end-to-end.
2. Nhiều attacker được theo dõi độc lập.
3. Stage khác nhau tạo action khác nhau.
4. Telemetry tái dựng được interaction bằng `attacker_id` và `connection_id`.
5. Core module có automated test.
6. Có demo scenario chạy lặp lại.
