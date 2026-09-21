# Development Plan

## 10-week plan

### Week 1 — Architecture and Network
- Freeze architecture.
- Create repository structure.
- Implement `NetworkEvent`.
- Start listener.
- Write basic tests.

### Week 2 — Listener and Minimal Deception
- Connection/session handling.
- Connection IDs.
- Minimal response mechanism.
- Bound payload handling.

### Week 3 — Detection
- Implement detection rules.
- Implement detector.
- Add unit tests.
- Validate detection results.

### Week 4 — Attacker State
- Implement `AttackerState`.
- Implement `AttackerTracker`.
- Support multiple attackers.
- Test state isolation.

### Week 5 — Attack Stage
- Implement stage classifier.
- Validate transitions.
- Add stage tests.

### Week 6 — Adaptive Policy
- Implement actions.
- Implement rule-based policy.
- Connect stage → policy.
- Test action selection.

### Week 7 — Deception Engine
- Implement deception execution.
- Fake banners.
- Fake service responses.
- Honeytokens.
- End-to-end response tests.

### Week 8 — Telemetry and Storage
- Implement collector.
- Implement SQLite storage.
- Add event correlation.
- Integrate all layers.

### Week 9 — Evaluation
- Static baseline.
- Rule-based adaptive experiments.
- Metrics.
- Repeatable demo scenarios.
- Debugging and stabilization.

### Week 10 — Q-learning and Finalization
- Implement tabular Q-learning if MVP is stable.
- Integrate reward.
- Run comparison experiments.
- Finalize documentation and presentation.

## Priority

```text
MVP Core
   >
Telemetry / Evaluation
   >
Q-learning
```

If Q-learning threatens the stability of the core pipeline, finish and document the stable MVP first.
