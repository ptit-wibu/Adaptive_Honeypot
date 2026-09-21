# Telemetry Design

## 1. Purpose

Telemetry provides observability for debugging, experiments, and evaluation.

It is not an additional decision-making stage in the main flow.

## 2. Event Envelope

```text
timestamp
event_type
attacker_id
connection_id
data
```

## 3. Event Types

### NETWORK
Captures normalized network information.

Recommended data:

```text
source_port
destination_port
protocol
payload_length
payload_preview
```

Payload previews must be bounded.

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

## 4. Correlation

Example:

```text
c001
 ├── NETWORK
 ├── DETECTION
 ├── ADAPTIVE
 └── RESPONSE
```

Events sharing an `attacker_id` represent accumulated activity from one attacker identity.

## 5. Storage

Initial storage:

```text
SQLite
```

A simple event-oriented schema is sufficient for the MVP.

## 6. Reliability

Telemetry should be best-effort where possible.

A database or logging failure should not unnecessarily invalidate attacker state or adaptive decisions.

## 7. Evaluation Use

Telemetry can support:

- interaction duration
- interaction count
- behavior diversity
- stage progression
- honeytoken interactions
- response latency
- policy/action frequency
- resource overhead
