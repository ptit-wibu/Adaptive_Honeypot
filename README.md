# Adaptive Honeypot

Behavior-aware Adaptive Honeypot for tracking attackers independently, inferring attack stages, and dynamically selecting deception responses.

## 1. Project Goal

The project implements a lightweight adaptive honeypot whose response strategy changes according to the observed behavior and inferred attack stage of each attacker.

The core pipeline is:

```text
Attacker
   ↓
Network Layer
   ↓
Detection
   ↓
Attacker Tracker
   ↓
Attacker State
   ↓
Attack Stage
   ↓
Adaptive Policy
   ↓
Deception Action
   ↓
Deception Engine
   ↓
Response
   ↓
Attacker
   └──────── feedback ───────→
```

Telemetry is cross-cutting:

```text
Network ───────┐
Detection ─────┤
Adaptive ──────┼──→ Telemetry Collector → Storage
Deception ─────┤
Response ──────┘
```

## 2. Main Contribution

The main research contribution is the adaptive policy layer. Instead of returning one fixed response to every attacker, the system maintains an independent state for each attacker and adapts deception according to attack stage.

The initial adaptive mechanism is rule-based. Tabular Q-learning is implemented as a later extension and evaluation method.

## 3. Repository

```text
Adaptive-Honeypot/
├── app/
│   ├── __init__.py
│   └── main.py
├── network/
│   ├── __init__.py
│   ├── listener.py
│   └── events.py
├── detection/
│   ├── __init__.py
│   ├── detector.py
│   └── rules.py
├── attacker/
│   ├── __init__.py
│   ├── state.py
│   ├── tracker.py
│   └── stage.py
├── adaptive/
│   ├── __init__.py
│   ├── action.py
│   ├── policy.py
│   ├── reward.py
│   └── q_learning.py
├── deception/
│   ├── __init__.py
│   ├── engine.py
│   ├── banners.py
│   ├── services.py
│   └── honeytoken.py
├── telemetry/
│   ├── __init__.py
│   └── collector.py
├── storage/
│   ├── __init__.py
│   └── database.py
├── config/
│   ├── __init__.py
│   └── settings.py
├── tests/
├── docs/
├── requirements.txt
├── README.md
└── .gitignore
```

## 4. Initial Attack Model

Attack behaviors:

- `SCAN`
- `BRUTE_FORCE`
- `PATH_TRAVERSAL`
- `SQL_INJECTION`
- `COMMAND_INJECTION`
- `POST_EXPLOITATION`

Attack stages:

```text
UNKNOWN
   ↓
RECONNAISSANCE
   ↓
INITIAL_ACCESS
   ↓
EXPLOITATION
   ↓
POST_EXPLOITATION
```

The classifier is based on accumulated attacker state/history rather than a single packet.

## 5. Initial Deception Actions

- `NORMAL`
- `SLOW_RESPONSE`
- `MISLEADING_BANNER`
- `VULNERABLE_SERVICE`
- `HONEYTOKEN_DECEPTION`

Example mapping:

| Attack stage | Example response |
|---|---|
| RECONNAISSANCE | SLOW_RESPONSE |
| INITIAL_ACCESS | MISLEADING_BANNER |
| EXPLOITATION | VULNERABLE_SERVICE |
| POST_EXPLOITATION | HONEYTOKEN_DECEPTION |

These mappings are initial experimental rules, not universal security truths.

## 6. Attacker Identity

For the MVP:

```text
attacker_id = source IP
```

Each attacker owns an independent `AttackerState`. Multiple attackers can therefore interact concurrently without sharing stage or behavior counters.

NAT/shared-IP identity resolution is outside the MVP.

## 7. Q-learning Extension

Q-learning lives inside the Adaptive Policy layer:

```text
Attack Stage
     ↓
Adaptive Policy
     ├── Rule-based Policy
     └── Q-learning Policy
             ↓
      Deception Action
             ↓
          Response
             ↓
         New State
             ↓
           Reward
             ↓
       Q-table update
```

The Q-table is shared across attackers, while attacker state remains independent.

The implementation uses tabular Q-learning; no neural network is required.

## 8. MVP

The MVP must:

1. Receive network interactions.
2. Detect a small set of behaviors.
3. Track multiple attackers independently.
4. Infer attack stage.
5. Select adaptive deception.
6. Execute deception.
7. Collect and store telemetry.
8. Demonstrate different responses for different attacker states.

The system should be end-to-end functional before Q-learning is added.

## 9. Evaluation

The planned comparison is:

```text
Static baseline
      vs
Rule-based Adaptive
      vs
Q-learning Adaptive
```

Measurements may include interaction duration, number of subsequent interactions, behavior diversity, stage progression, deception/honeytoken interactions, and resource overhead.

## 10. Development Principle

Priority:

```text
MVP Core > Telemetry/Evaluation > Q-learning
```

Do not sacrifice the stable end-to-end adaptive pipeline to complete reinforcement learning.
