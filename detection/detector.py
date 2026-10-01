import datetime
import threading
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from network.events import NetworkEvent
from detection.rules import (
    AttackerHistory,
    BaseRule,
    DetectionEvidence,
    PortScanRule,
    RuleSeverity,
)

# Độ ưu tiên mức độ nghiêm trọng khi chọn kết quả phát hiện chính
SEVERITY_PRIORITY = {
    RuleSeverity.CRITICAL: 4,
    RuleSeverity.HIGH: 3,
    RuleSeverity.MEDIUM: 2,
    RuleSeverity.LOW: 1,
}


@dataclass
class DetectionResult:
    """Kết quả phát hiện trả về từ Detector theo hợp đồng kiến trúc (INTEGRATION_CONTRACT).

    Các trường bắt buộc:
    - attacker_id: định danh attacker (IP nguồn)
    - connection_id: định danh session mạng
    - behavior: hành vi phát hiện được ("PORT_SCAN", "BRUTE_FORCE", "NORMAL",...)
    - severity: mức độ nghiêm trọng (RuleSeverity)
    - evidence: chi tiết bằng chứng phát hiện
    - timestamp: thời điểm phân tích
    """

    attacker_id: str
    connection_id: str
    behavior: str
    severity: RuleSeverity
    evidence: dict[str, Any] = field(default_factory=dict)
    timestamp: datetime.datetime = field(
        default_factory=lambda: datetime.datetime.now(datetime.timezone.utc)
    )

    @classmethod
    def from_evidence(cls, evidence: DetectionEvidence) -> "DetectionResult":
        return cls(
            attacker_id=evidence.source_ip,
            connection_id=evidence.connection_id,
            behavior=evidence.rule_name,
            severity=evidence.severity or RuleSeverity.LOW,
            evidence=evidence.details,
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
            timestamp=event.timestamp,
        )


class Detector:
    """Bộ phát hiện trung tâm (Detector):
    - Tiếp nhận NetworkEvent từ NetworkListener
    - Quản lý lịch sử tương tác ngắn hạn (AttackerHistory) của từng attacker_id
    - Điều phối kiểm tra qua danh sách rules (BaseRule)
    - Sinh ra DetectionResult chuyển tiếp cho AttackerTracker và Telemetry
    """

    def __init__(
        self,
        rules: Optional[List[BaseRule]] = None,
        history_retention_seconds: int = 300,
    ):
        # Mặc định khởi tạo PortScanRule nếu không truyền rules tùy chỉnh
        self.rules: List[BaseRule] = rules if rules is not None else [PortScanRule()]
        self.history_retention_seconds = history_retention_seconds
        self.histories: Dict[str, AttackerHistory] = {}
        self.lock = threading.Lock()

    def register_rule(self, rule: BaseRule) -> None:
        """Đăng ký thêm quy tắc phát hiện mới."""
        with self.lock:
            self.rules.append(rule)

    def _get_or_create_history(self, attacker_id: str) -> AttackerHistory:
        """Lấy hoặc khởi tạo AttackerHistory cho attacker_id."""
        if attacker_id not in self.histories:
            self.histories[attacker_id] = AttackerHistory()
        return self.histories[attacker_id]

    def _update_history(
        self, history: AttackerHistory, event: NetworkEvent
    ) -> None:
        """Cập nhật các sự kiện gần đây và cắt tỉa (prune) các bản ghi quá hạn."""
        history.port_events.append((event.timestamp, event.destination_port))
        history.connection_events.append((event.timestamp, event.connection_id))

        cutoff = event.timestamp - datetime.timedelta(
            seconds=self.history_retention_seconds
        )
        while history.port_events and history.port_events[0][0] < cutoff:
            history.port_events.popleft()
        while (
            history.connection_events
            and history.connection_events[0][0] < cutoff
        ):
            history.connection_events.popleft()

    def process_event(self, event: NetworkEvent) -> DetectionResult:
        """Xử lý 1 NetworkEvent và trả về kết quả phát hiện có độ nghiêm trọng cao nhất."""
        results = self.process_event_all(event)
        if not results:
            return DetectionResult.normal(event)

        # Chọn kết quả có mức độ nghiêm trọng (severity) cao nhất
        return max(
            results,
            key=lambda r: SEVERITY_PRIORITY.get(r.severity, 0),
        )

    def process_event_all(self, event: NetworkEvent) -> List[DetectionResult]:
        """Chạy event qua tất cả các rules và trả về danh sách tất cả các kết quả vi phạm."""
        attacker_id = event.source_ip
        evidences: List[DetectionEvidence] = []

        with self.lock:
            history = self._get_or_create_history(attacker_id)
            self._update_history(history, event)
            # Tạo snapshot rules để evaluate an toàn
            active_rules = list(self.rules)

        for rule in active_rules:
            try:
                evidence = rule.evaluate(event, history)
                if evidence is not None:
                    evidences.append(evidence)
            except Exception as e:
                print(f"[Detector] Error evaluating rule {rule.__class__.__name__}: {e}")

        return [DetectionResult.from_evidence(ev) for ev in evidences]

    def clear_history(self, attacker_id: Optional[str] = None) -> None:
        """Xóa lịch sử của một attacker cụ thể hoặc toàn bộ (dùng cho test/reset)."""
        with self.lock:
            if attacker_id is not None:
                self.histories.pop(attacker_id, None)
            else:
                self.histories.clear()
