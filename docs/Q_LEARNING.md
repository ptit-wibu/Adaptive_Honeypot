# Q-learning Design

## 1. Purpose

Q-learning is an extension to the adaptive policy layer. It is not required for the first end-to-end MVP.

The implementation is intentionally tabular and small.

## 2. Policy Placement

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

Keep the state space small enough for a table.

Initial conceptual state:

```text
(
    attack_stage,
    recent_behavior,
    interaction_level
)
```

The exact encoding should be finalized after the rule-based pipeline is working.

## 4. Action

Actions come from:

```text
NORMAL
SLOW_RESPONSE
MISLEADING_BANNER
VULNERABLE_SERVICE
HONEYTOKEN_DECEPTION
```

## 5. Reward

Initial experimental reward signals:

```text
continued interaction     +1
new behavior/TTP          +2
stage progression         +3
honeytoken interaction    +5
disconnect                -1
```

These values are tunable experimental parameters, not universal ground truth.

## 6. Update

The standard update is:

```text
Q(s,a) ← Q(s,a) + α[r + γ max Q(s',a') - Q(s,a)]
```

Where:

- `α` = learning rate
- `γ` = discount factor
- `r` = observed reward
- `s` = current state
- `a` = selected action
- `s'` = next state

An epsilon-greedy strategy may be used for exploration.

## 7. Multi-attacker Handling

Attacker states remain independent:

```text
Attacker A → State A
Attacker B → State B
```

The Q-table can be shared:

```text
Shared Q-table
     ↑       ↑
 State A   State B
```

This allows learning across interactions without merging attacker histories.

## 8. Integration Order

Do not start with Q-learning.

Required order:

```text
Network
→ Detection
→ Tracker
→ Stage
→ Rule-based Policy
→ Deception
→ Telemetry
→ End-to-end tests
→ Q-learning
```

## 9. Evaluation

Compare:

```text
Static
vs
Rule-based Adaptive
vs
Q-learning Adaptive
```

Use telemetry-derived metrics and report experimental conditions clearly.
