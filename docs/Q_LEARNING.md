# Thiết kế Q-learning

## 1. Mục đích

Q-learning là phần mở rộng của `Adaptive Policy`, không phải điều kiện để hoàn thành pipeline MVP đầu tiên.

Thiết kế ban đầu dùng Tabular Q-learning để giữ mô hình nhỏ, dễ kiểm thử và dễ giải thích.

## 2. Vị trí trong kiến trúc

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
```

## 3. State

State cần nhỏ để Q-table không phát triển quá lớn.

State khái niệm:

```text
(
    attack_stage,
    recent_behavior,
    interaction_level
)
```

Cách encode cụ thể được chốt sau khi Rule-based Policy chạy ổn định.

## 4. Action

```text
NORMAL
SLOW_RESPONSE
MISLEADING_BANNER
VULNERABLE_SERVICE
HONEYTOKEN_DECEPTION
```

## 5. Reward

Các tín hiệu reward thực nghiệm ban đầu:

```text
continued interaction     +1
new behavior/TTP          +2
stage progression         +3
honeytoken interaction    +5
disconnect                -1
```

Đây là tham số thực nghiệm có thể điều chỉnh, không phải giá trị đúng tuyệt đối.

## 6. Công thức

```text
Q(s,a) ← Q(s,a) + α[r + γ max Q(s',a') - Q(s,a)]
```

Trong đó:

- `α`: learning rate;
- `γ`: discount factor;
- `r`: reward;
- `s`: state hiện tại;
- `a`: action;
- `s'`: state tiếp theo.

Có thể dùng epsilon-greedy để cân bằng exploration và exploitation.

## 7. Multi-attacker

```text
Attacker A → State A
Attacker B → State B
```

Q-table có thể dùng chung:

```text
Shared Q-table
     ↑       ↑
 State A   State B
```

Như vậy hệ thống học từ nhiều interaction mà không trộn lịch sử attacker.

## 8. Thứ tự tích hợp

```text
Network
→ Detection
→ Tracker
→ Stage
→ Rule-based Policy
→ Deception
→ Telemetry
→ End-to-end Test
→ Q-learning
```

## 9. Đánh giá

So sánh:

```text
Static
vs
Rule-based Adaptive
vs
Q-learning Adaptive
```

Thí nghiệm phải ghi rõ môi trường, scenario, tham số, số lần chạy và metric.
