# MVP Specification

## 1. MVP Objective

Demonstrate that the honeypot can observe attacker behavior and adapt its deception independently for multiple attackers.

## 2. Required Features

### Network
- Accept network interactions.
- Assign `connection_id`.
- Produce normalized events.
- Bound payload size.

### Detection
Initial behaviors:

```text
SCAN
BRUTE_FORCE
PATH_TRAVERSAL
SQL_INJECTION
COMMAND_INJECTION
POST_EXPLOITATION
```

### Attacker Tracking
- Maintain one state per attacker.
- Support simultaneous attackers.
- Update counters/history.

### Stage
Initial stages:

```text
UNKNOWN
RECONNAISSANCE
INITIAL_ACCESS
EXPLOITATION
POST_EXPLOITATION
```

### Adaptive Policy
Use deterministic rules initially.

Example:

```text
RECONNAISSANCE → SLOW_RESPONSE
INITIAL_ACCESS → MISLEADING_BANNER
EXPLOITATION → VULNERABLE_SERVICE
POST_EXPLOITATION → HONEYTOKEN_DECEPTION
```

### Deception
Provide enough fake behavior to demonstrate adaptive differences.

### Telemetry
Record network, detection, adaptive, and response events.

### Storage
SQLite is sufficient for the first implementation.

## 3. Explicitly Out of Scope

The MVP does not require:

- Random Forest
- Deep learning
- LLM-based detection
- distributed deployment
- full SIEM functionality
- production-grade SSH/FTP implementations
- advanced NAT/shared-IP attribution
- complex attacker fingerprinting
- large-scale orchestration

## 4. Acceptance Scenario

### Attacker A

```text
SCAN
 ↓
RECONNAISSANCE
 ↓
SLOW_RESPONSE
```

Later:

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

The state of A must not alter the state of B.

## 5. Definition of Done

The MVP is complete when:

1. The complete pipeline executes end-to-end.
2. Multiple attackers can be tracked independently.
3. Different stages produce different deception actions.
4. Telemetry reconstructs interactions using attacker and connection IDs.
5. Automated tests cover the core modules.
6. A repeatable demo scenario can be executed.
