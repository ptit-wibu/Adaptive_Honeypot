from typing import Any, Dict, List, Optional
from collections import abc, deque
from dataclasses import dataclass, field
import datetime
from abc import ABC, abstractmethod
from enum import Enum
from network.events import NetworkEvent

class RuleSeverity(Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass
class DetectionEvidence:
    rule_name: str
    severity: RuleSeverity | None

    source_ip: str 
    timestamp: datetime.datetime 
    connection_id: str

    details: dict[str, Any] = field(default_factory=dict) 
    #ngăn nguy cơ object chia sẻ cùng object mutable

@dataclass
class AttackerHistory:
    port_events: deque = field(default_factory=deque) #(timpestamp, port)
    connection_events: deque = field(default_factory=deque)


#đảm bảo quy tắc đều tuân theo khuôn mẫu
class BaseRule(ABC):
    #mọi class kế thừa BaseRule đều phải implement evaluate()
    @abstractmethod
    def evaluate(
        self,
        event: NetworkEvent,
        history: AttackerHistory
    ) -> DetectionEvidence | None:
        pass


class PortScanRule(BaseRule):
    def __init__(self, sequence_threshold: int = 5, unique_port_threshold: int = 15, time_window: int = 120):
        self.sequence_threshold = sequence_threshold
        self.unique_port_threshold = unique_port_threshold
        self.time_window = time_window

    def evaluate(
        self,
        event: NetworkEvent,
        history: AttackerHistory
    ) -> DetectionEvidence | None:
        # Lọc các sự kiện trong cửa sổ thời gian
        current_time = event.timestamp

        ports = [port for timestamp, port in history.port_events 
        if (current_time - timestamp).total_seconds() <= self.time_window]
        sorted_ports = sorted(ports)

        if len(sorted_ports) == 0:
            return None 

        if len(set(sorted_ports)) >= self.unique_port_threshold:
            return DetectionEvidence(
                rule_name="PORT_SCAN",
                severity=RuleSeverity.HIGH,
                source_ip=event.source_ip,
                timestamp=current_time,
                connection_id=event.connection_id,
                details={
                    "detected_ports": sorted_ports,
                    "time_window": self.time_window,
                    "sequence_threshold": self.sequence_threshold,
                    "unique_port_threshold": self.unique_port_threshold
                }
            )

        previous_port = sorted_ports[0]
        sequence_count = 1

        for port in sorted_ports:
            if port == previous_port + 1:
                sequence_count += 1
            elif port == previous_port:
                continue
            else:
                sequence_count = 1

            if sequence_count >= self.sequence_threshold:
                return DetectionEvidence(
                    rule_name="PORT_SCAN",
                    severity=RuleSeverity.HIGH,
                    source_ip=event.source_ip,
                    timestamp=current_time,
                    connection_id=event.connection_id,
                    details={
                        "detected_ports": sorted_ports,
                        "time_window": self.time_window,
                        "sequence_threshold": self.sequence_threshold,
                        "unique_port_threshold": self.unique_port_threshold
                    }
                )

            previous_port = port