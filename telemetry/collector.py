
from datetime import datetime, timezone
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

        detection_counts = {}
        severity_counts = {}

        for detection in detections:
            rule_name = detection["rule_name"]
            severity = detection["severity"]

            detection_counts[rule_name] = (
                detection_counts.get(rule_name, 0) + 1
            )

            if severity:
                severity_counts[severity] = (
                    severity_counts.get(severity, 0) + 1
                )

        return {
            "attacker_ip": attacker_ip,
            "total_events": len(events),
            "total_detections": len(detections),
            "detection_counts": detection_counts,
            "severity_counts": severity_counts,
            "attacker_state": state
        }
