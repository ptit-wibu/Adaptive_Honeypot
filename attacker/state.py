from collections import deque
from dataclasses import dataclass, field
import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Set

from adaptive.action import DeceptionAction
from attacker.stage import AttackStage
from detection.detector import DetectionResult
from network.events import NetworkEvent


@dataclass
class CurrentState:
    """Trạng thái tức thời của attacker tại thời điểm hiện tại."""

    stage: AttackStage = AttackStage.UNKNOWN
    action: DeceptionAction = DeceptionAction.NORMAL
    last_seen: datetime.datetime = field(
        default_factory=lambda: datetime.datetime.now(datetime.timezone.utc)
    )
    last_behavior: str = "NORMAL"
    last_connection_id: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "stage": self.stage.value if isinstance(self.stage, Enum) else str(self.stage),
            "action": self.action.value if isinstance(self.action, Enum) else str(self.action),
            "last_seen": self.last_seen.isoformat(),
            "last_behavior": self.last_behavior,
            "last_connection_id": self.last_connection_id,
        }


@dataclass
class StateSnapshot:
    """Ghi lại một lần chuyển dịch trạng thái (stage/action) của attacker."""

    timestamp: datetime.datetime = field(
        default_factory=lambda: datetime.datetime.now(datetime.timezone.utc)
    )
    stage: AttackStage = AttackStage.UNKNOWN
    action: DeceptionAction = DeceptionAction.NORMAL
    trigger_behavior: str = ""
    connection_id: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "timestamp": self.timestamp.isoformat(),
            "stage": self.stage.value if isinstance(self.stage, Enum) else str(self.stage),
            "action": self.action.value if isinstance(self.action, Enum) else str(self.action),
            "trigger_behavior": self.trigger_behavior,
            "connection_id": self.connection_id,
        }


@dataclass
class HistoricalState:
    """Lịch sử tích lũy của attacker gồm bộ đếm, dấu vết mạng và dòng thời gian."""

    # Bộ đếm (Counters)
    total_connections: int = 0
    total_interactions: int = 0
    scan_count: int = 0
    brute_force_count: int = 0
    exploit_count: int = 0
    honeytoken_hits: int = 0
    flood_count: int = 0
    ghost_port_hits: int = 0
    anomaly_count: int = 0
    is_bot: bool = False

    # Dấu vết mạng (Footprint)
    unique_ports: Set[int] = field(default_factory=set)
    observed_behaviors: Set[str] = field(default_factory=set)

    # Dòng thời gian chuyển đổi (Timeline) - Giới hạn tối đa 50 bản ghi
    transitions: deque[StateSnapshot] = field(
        default_factory=lambda: deque(maxlen=50)
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_connections": self.total_connections,
            "total_interactions": self.total_interactions,
            "scan_count": self.scan_count,
            "brute_force_count": self.brute_force_count,
            "exploit_count": self.exploit_count,
            "honeytoken_hits": self.honeytoken_hits,
            "flood_count": self.flood_count,
            "ghost_port_hits": self.ghost_port_hits,
            "anomaly_count": self.anomaly_count,
            "is_bot": self.is_bot,
            "unique_ports": sorted(list(self.unique_ports)),
            "observed_behaviors": sorted(list(self.observed_behaviors)),
            "transitions": [t.to_dict() for t in self.transitions],
        }


@dataclass
class AttackerState:
    """Hồ sơ trạng thái đầy đủ của một kẻ tấn công độc lập.
    Kết hợp giữa trạng thái tức thời (CurrentState) và lịch sử tích lũy (HistoricalState).
    """

    attacker_id: str
    first_seen: datetime.datetime = field(
        default_factory=lambda: datetime.datetime.now(datetime.timezone.utc)
    )
    current: CurrentState = field(default_factory=CurrentState)
    history: HistoricalState = field(default_factory=HistoricalState)

    def update(
        self,
        detection_result: Optional[DetectionResult] = None,
        event: Optional[NetworkEvent] = None,
    ) -> None:
        """Cập nhật trạng thái tức thời và lịch sử tích lũy từ NetworkEvent và DetectionResult."""
        if event is not None:
            self.current.last_seen = event.timestamp
            self.current.last_connection_id = event.connection_id
            self.history.total_interactions += 1
            self.history.unique_ports.add(event.destination_port)
            if not event.payload:
                self.history.total_connections += 1
            elif self.history.total_connections == 0:
                self.history.total_connections = 1

        if detection_result is not None:
            self.current.last_behavior = detection_result.behavior
            if detection_result.connection_id:
                self.current.last_connection_id = detection_result.connection_id
            if detection_result.timestamp:
                self.current.last_seen = detection_result.timestamp

            behavior = detection_result.behavior or "NORMAL"
            if behavior != "NORMAL":
                self.history.observed_behaviors.add(behavior)
                upper = behavior.upper()
                if "PORT_SCAN" in upper or "SCAN" in upper:
                    self.history.scan_count += 1
                elif "GHOST_PORT" in upper:
                    self.history.scan_count += 1
                    self.history.ghost_port_hits += 1
                elif "TOOL" in upper or "FINGERPRINT" in upper:
                    self.history.scan_count += 1
                elif "FLOOD" in upper:
                    self.history.flood_count += 1
                elif "BRUTE_FORCE" in upper:
                    self.history.brute_force_count += 1
                elif "HONEYTOKEN" in upper:
                    self.history.honeytoken_hits += 1
                elif any(
                    kw in upper
                    for kw in [
                        "EXPLOIT",
                        "INJECTION",
                        "PATH_TRAVERSAL",
                        "SQL",
                        "COMMAND",
                        "XSS",
                        "TRAVERSAL",
                    ]
                ):
                    self.history.exploit_count += 1
                elif "ANOMALY" in upper:
                    self.history.anomaly_count += 1
                elif "BOT" in upper or "CRAWLER" in upper:
                    self.history.is_bot = True

    def transition_stage(
        self,
        new_stage: AttackStage,
        new_action: DeceptionAction,
        trigger_behavior: str = "",
        connection_id: str = "",
        timestamp: Optional[datetime.datetime] = None,
    ) -> None:
        """Ghi nhận chuyển dịch giai đoạn tấn công và lưu snapshot vào history."""
        snapshot = StateSnapshot(
            timestamp=timestamp or self.current.last_seen,
            stage=self.current.stage,
            action=self.current.action,
            trigger_behavior=trigger_behavior or self.current.last_behavior,
            connection_id=connection_id or self.current.last_connection_id,
        )
        self.history.transitions.append(snapshot)
        self.current.stage = new_stage
        self.current.action = new_action

    def to_dict(self) -> Dict[str, Any]:
        """Xuất toàn bộ trạng thái sang dictionary phục vụ Telemetry và Database."""
        return {
            "attacker_id": self.attacker_id,
            "first_seen": self.first_seen.isoformat(),
            "stage": self.current.stage.value if isinstance(self.current.stage, Enum) else str(self.current.stage),
            "action": self.current.action.value if isinstance(self.current.action, Enum) else str(self.current.action),
            "last_seen": self.current.last_seen.isoformat(),
            "last_behavior": self.current.last_behavior,
            "last_connection_id": self.current.last_connection_id,
            "total_connections": self.history.total_connections,
            "total_interactions": self.history.total_interactions,
            "scan_count": self.history.scan_count,
            "brute_force_count": self.history.brute_force_count,
            "exploit_count": self.history.exploit_count,
            "honeytoken_hits": self.history.honeytoken_hits,
            "flood_count": self.history.flood_count,
            "ghost_port_hits": self.history.ghost_port_hits,
            "anomaly_count": self.history.anomaly_count,
            "is_bot": self.history.is_bot,
            "unique_ports": sorted(list(self.history.unique_ports)),
            "observed_behaviors": sorted(list(self.history.observed_behaviors)),
            "current": self.current.to_dict(),
            "history": self.history.to_dict(),
        }
