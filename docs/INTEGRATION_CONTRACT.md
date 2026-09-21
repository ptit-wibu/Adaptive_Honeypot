# Integration Contracts

This document defines the data contracts between modules.

## 1. Network → Detection

Input:

```text
NetworkEvent
```

Output:

```text
DetectionResult
```

The detector must preserve:

```text
attacker_id
connection_id
```

so downstream state can be updated correctly.

## 2. Detection → Tracker

The tracker receives a detection result and updates the `AttackerState` associated with `attacker_id`.

A new attacker creates a new state.

## 3. Tracker → Stage

The stage classifier receives the current `AttackerState`.

Conceptually:

```text
stage = classify_stage(state)
```

The classifier must use accumulated information where appropriate.

## 4. Stage → Policy

Policy receives the attacker state and current stage:

```text
action = policy.select(state, stage)
```

The policy returns a `DeceptionAction`.

## 5. Policy → Deception

The deception engine receives:

```text
action + request/session context
```

and executes the selected response.

## 6. Feedback → Reward

After an interaction:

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

The reward function is independent from action selection.

## 7. Telemetry Contract

Every telemetry event has:

```text
timestamp
event_type
attacker_id
connection_id
data
```

Event types:

```text
NETWORK
DETECTION
ADAPTIVE
RESPONSE
```

## 8. Event Examples

Network:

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

Detection:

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

Adaptive:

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

Response:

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
