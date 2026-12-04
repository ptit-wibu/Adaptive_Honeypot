import datetime
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set

from network.events import NetworkEvent
from detection.rules import BaseRule, DetectionEvidence, RuleSeverity
from detection.detector import RuleEngine

SEVERITY_ORDER: Dict[RuleSeverity, int] = {
    RuleSeverity.CRITICAL: 4,
    RuleSeverity.HIGH: 3,
    RuleSeverity.MEDIUM: 2,
    RuleSeverity.LOW: 1,
}


@dataclass
class DetectionResult:
    """Kết quả phát hiện đã được chuẩn hoá để chuyển tiếp cho Attacker Tracker và Telemetry.

    Thuộc tính:
    - attacker_id: IP nguồn của kẻ tấn công
    - connection_id: ID kết nối mạng
    - behavior: Hành vi chính có mức độ nghiêm trọng cao nhất ("SQL_INJECTION", "PORT_SCAN", "NORMAL",...)
    - severity: Mức độ nghiêm trọng cao nhất
    - evidence: Chi tiết bằng chứng của hành vi chính
    - all_evidences: Toàn bộ danh sách các DetectionEvidence phát hiện được (dùng cho Forensic/Audit)
    - timestamp: Thời điểm phân tích
    """

    attacker_id: str
    connection_id: str
    behavior: str
    severity: RuleSeverity
    evidence: Dict[str, Any] = field(default_factory=dict)
    all_evidences: List[DetectionEvidence] = field(default_factory=list)
    timestamp: datetime.datetime = field(
        default_factory=lambda: datetime.datetime.now(datetime.timezone.utc)
    )

    @classmethod
    def from_evidence(
        cls,
        evidence: DetectionEvidence,
        all_evidences: Optional[List[DetectionEvidence]] = None,
    ) -> "DetectionResult":
        return cls(
            attacker_id=evidence.source_ip,
            connection_id=evidence.connection_id,
            behavior=evidence.rule_name,
            severity=evidence.severity or RuleSeverity.LOW,
            evidence=evidence.details,
            all_evidences=all_evidences if all_evidences is not None else [evidence],
            timestamp=evidence.timestamp,
        )

    @classmethod
    def normal(cls, event: NetworkEvent) -> "DetectionResult":
        return cls(
            attacker_id=event.source_ip,
            connection_id=event.connection_id,
            behavior="NORMAL",
            severity=RuleSeverity.LOW,
            evidence={},
            all_evidences=[],
            timestamp=event.timestamp,
        )


class DetectionAggregator:
    """Bộ chuẩn hóa và phân xử mức độ nghiêm trọng giữa Detection (RuleEngine) và Attacker (Tracker).

    Nhiệm vụ:
    - Tiếp nhận danh sách bằng chứng thô (list[DetectionEvidence]) từ RuleEngine.
    - Xử lý traffic bình thường (rỗng) -> Trả về DetectionResult.normal(event).
    - Phân xử xung đột bằng chứng -> Chọn vi phạm có mức độ nghiêm trọng cao nhất (Severity Order).
    - Đóng gói toàn bộ vi phạm phụ vào all_evidences để không làm thất thoát dữ liệu.
    """

    def __init__(self, severity_order: Optional[Dict[RuleSeverity, int]] = None):
        self.severity_order = severity_order or SEVERITY_ORDER

    def aggregate(
        self,
        event: NetworkEvent,
        evidences: List[DetectionEvidence],
    ) -> DetectionResult:
        """Chuẩn hóa danh sách evidences thành DetectionResult duy nhất."""
        return self._aggregate_internal(event, evidences, self.severity_order)

    @classmethod
    def aggregate_evidences(
        cls,
        event: NetworkEvent,
        evidences: List[DetectionEvidence],
        severity_order: Optional[Dict[RuleSeverity, int]] = None,
    ) -> DetectionResult:
        """Phương thức tiện ích gọi trực tiếp ở dạng classmethod."""
        return cls._aggregate_internal(event, evidences, severity_order or SEVERITY_ORDER)

    @staticmethod
    def _aggregate_internal(
        event: NetworkEvent,
        evidences: List[DetectionEvidence],
        order: Dict[RuleSeverity, int],
    ) -> DetectionResult:
        if not evidences:
            return DetectionResult.normal(event)

        # Chọn vi phạm có mức độ nghiêm trọng cao nhất
        primary_evidence = max(
            evidences,
            key=lambda ev: order.get(ev.severity, 0)
        )

        details = dict(primary_evidence.details)
        if len(evidences) > 1:
            details["all_violations"] = [ev.rule_name for ev in evidences]

        return DetectionResult(
            attacker_id=event.source_ip,
            connection_id=event.connection_id,
            behavior=primary_evidence.rule_name,
            severity=primary_evidence.severity or RuleSeverity.LOW,
            evidence=details,
            all_evidences=evidences,
            timestamp=primary_evidence.timestamp,
        )


class Detector:
    """Bộ phát hiện tích hợp (Pipeline Component trong Aggregator):
    - Đóng gói RuleEngine (chỉ quét quy tắc) và DetectionAggregator (chuẩn hóa & phân xử).
    - Tiếp nhận NetworkEvent và trả về DetectionResult chuẩn cho toàn bộ hệ thống.
    """

    def __init__(
        self,
        rules: Optional[List[BaseRule]] = None,
        ghost_ports: Optional[Set[int]] = None,
        severity_order: Optional[Dict[RuleSeverity, int]] = None,
    ):
        self.engine = RuleEngine(rules=rules, ghost_ports=ghost_ports)
        self.aggregator = DetectionAggregator(severity_order=severity_order)

    @property
    def rules(self) -> List[BaseRule]:
        return self.engine.rules

    @property
    def ghost_ports(self) -> Set[int]:
        return self.engine.ghost_ports

    def process_event(self, event: NetworkEvent) -> DetectionResult:
        """Thực thi pipeline: RuleEngine (Raw Evidences) -> Aggregator (DetectionResult)."""
        # Bổ sung ghi nhận port_events/connection_events nếu gói tin có payload (như SSH BruteForce)
        history = self.engine._get_history(event.source_ip)
        if event.payload != b"":
            history.port_events.append((event.timestamp, event.destination_port))
            history.connection_events.append((event.timestamp, event.connection_id))

        evidences = self.engine.process_event(event)
        return self.aggregator.aggregate(event, evidences)

    def process_event_raw(self, event: NetworkEvent) -> List[DetectionEvidence]:
        """Chỉ thực thi phát hiện thô từ RuleEngine."""
        return self.engine.process_event(event)
