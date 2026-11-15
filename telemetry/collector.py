
from datetime import datetime, timezone
from collections import Counter
from typing import Any

from storage.database import Database
from network.events import NetworkEvent
from detection.rules import DetectionEvidence
from attacker.state import AttackerState
from adaptive.action import AdaptiveAction


class TelemetryCollector:
    def __init__(self, database: Database):
        self.database = database


    def record_event(self, event: NetworkEvent) -> int:
        return self.database.save_network_event(event)

    def record_detection(self, evidence: DetectionEvidence) -> int:
        return self.database.save_detection(evidence)

    def record_attacker_state(self, state: AttackerState) -> None:
        self.database.save_attacker_state(state)

    def record_response(
        self,
        source_ip: str,
        connection_id: str,
        action: AdaptiveAction,
        timestamp: datetime | None = None
    ) -> int:
        if timestamp is None:
            timestamp = datetime.now(timezone.utc)

        return self.database.save_adaptive_response(
            source_ip=source_ip,
            connection_id=connection_id,
            action=action,
            timestamp=timestamp
        )


    def get_attacker_summary(self, attacker_ip: str) -> dict[str, Any]:
        events = self.database.get_attacker_events(attacker_ip)
        detections = self.database.get_attacker_detections(attacker_ip)
        state = self.database.get_attacker_state(attacker_ip)

        detection_counts = Counter(d["rule_name"] for d in detections)
        severity_counts = Counter(d["severity"] for d in detections if d["severity"])

        return {
            "attacker_ip": attacker_ip,
            "total_events": len(events),
            "total_detections": len(detections),
            "detection_counts": dict(detection_counts),
            "severity_counts": dict(severity_counts),
            "attacker_state": state,
            "scenario_outcomes": self.database.get_scenario_outcomes(attacker_ip),
        }

    def record_scenario_outcome(
        self, *, source_ip: str, connection_id: str, scenario_id: str,
        phase: str, resource: str, status_code: int, record_count: int = 0,
        byte_count: int = 0, token_id: str | None = None,
        outcome: str = "prepared", timestamp: datetime | None = None,
    ) -> int:
        return self.database.save_scenario_outcome(
            source_ip=source_ip, connection_id=connection_id, scenario_id=scenario_id,
            phase=phase, resource=resource, status_code=status_code,
            record_count=record_count, byte_count=byte_count, token_id=token_id,
            outcome=outcome, timestamp=timestamp,
        )
