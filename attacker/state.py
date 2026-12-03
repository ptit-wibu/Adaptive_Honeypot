from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

#from adaptive.action import DeceptionAction
#from attacker.stage import AttackStage


@dataclass
class AttackerState:
    attacker_id: str
    first_seen: datetime = field(default_factory= lambda: datetime.now(timezone.utc))
    #last_seen: datetime = field(default_factory= lambda: datetime.now(timezone.utc))
    last_seen: datetime | None = None  # Cho phép last_seen được khởi tạo là None, sẽ được set trong __post_init__
    connection_count: int = 0
    unique_ports: set[int] = field(default_factory=set)

    behaviors: set[str] = field(default_factory=set)
    behavior_history: list[dict[str, Any]] = field(default_factory=list)

    scan_count: int = 0
    brute_force_count: int = 0
    exploit_count: int = 0
    interaction_count: int = 0

    honeytoken_triggered: bool = False
    honeytoken_triggered_at: datetime | None = None

    seen_connection_ids: set[str] = field(default_factory=set) #hỗ trợ theo dõi các connection_id đã thấy để tránh trùng lặp trong việc ghi nhận sự kiện
    current_stage: str = "UNKNOWN"
    
    def __post_init__(self) -> None:
        if self.last_seen is None:
            self.last_seen = self.first_seen