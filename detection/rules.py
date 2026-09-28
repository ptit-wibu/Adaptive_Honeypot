from dataclasses import dataclass
import datetime
from enum import Enum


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

    details: dict