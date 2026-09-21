# Architecture

## 1. Architectural Principle

The system is divided into independent layers with explicit contracts:

```text
Network
   ↓
Detection
   ↓
Attacker Tracking
   ↓
State
   ↓
Stage Classification
   ↓
Adaptive Policy
   ↓
Deception
   ↓
Response
```

Telemetry observes the pipeline without becoming a decision-making layer.

## 2. Components

### app/main.py
Application entry point. Creates components, connects dependencies, and starts the system. It should contain minimal business logic.

### network/events.py
Defines `NetworkEvent`.

Suggested fields:

```text
timestamp
attacker_id
source_port
destination_port
protocol
payload
connection_id
```

### network/listener.py
Accepts network traffic, manages connections, receives bounded payloads, and produces `NetworkEvent`.

The listener must not decide attack stage or deception policy.

### detection/rules.py
Contains explicit detection rules for the initial behavior set.

### detection/detector.py
Consumes a `NetworkEvent` and produces a `DetectionResult`.

Suggested fields:

```text
attacker_id
connection_id
behavior
severity
evidence
```

### attacker/state.py
Represents the accumulated state of one attacker.

Suggested fields:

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

### attacker/tracker.py
Maintains:

```text
attacker_id → AttackerState
```

It creates state for a new attacker and updates the correct state for subsequent events.

There is no global `current_attacker`.

### attacker/stage.py
Maps accumulated attacker state/history to an `AttackStage`.

### adaptive/action.py
Defines the deception action model or enum.

### adaptive/policy.py
Selects a deception action. The initial implementation is rule-based. Later it may delegate action selection to Q-learning.

### adaptive/reward.py
Calculates reward from state transition and outcome. It does not select the action.

### adaptive/q_learning.py
Implements tabular Q-learning.

Formula:

```text
Q(s,a) ← Q(s,a) + α[r + γ max Q(s',a') - Q(s,a)]
```

### deception/engine.py
Executes a selected deception action.

### deception/banners.py
Contains fake service banners.

### deception/services.py
Contains fake service responses.

### deception/honeytoken.py
Contains fake credentials, API keys, usernames, files, or similar decoys.

### telemetry/collector.py
Collects structured events from multiple layers.

### storage/database.py
Stores telemetry. SQLite is the initial storage target.

### config/settings.py
Centralizes configurable ports, timeouts, limits, detection parameters, and deception parameters.

## 3. Dependency Direction

The preferred direction is:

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
telemetry/storage
```

Lower-level components should not import `app.main`.

## 4. Multi-attacker Model

Example:

```text
Attacker A (10.0.0.10)
 ├── scan_count = 5
 ├── stage = RECONNAISSANCE
 └── action = SLOW_RESPONSE

Attacker B (10.0.0.20)
 ├── brute_force_count = 8
 ├── stage = INITIAL_ACCESS
 └── action = MISLEADING_BANNER
```

The two states are independent.

## 5. Session Identity

`attacker_id` identifies the attacker for state aggregation.

`connection_id` identifies a particular connection/session.

Therefore:

```text
attacker_id = long-lived behavioral identity
connection_id = session identity
```

This permits reconstruction of an individual interaction while still aggregating behavior over time.

## 6. Error Isolation

Telemetry/storage failures should not unnecessarily break detection, state tracking, or policy decisions.

Payloads should be bounded to avoid excessive resource use.
