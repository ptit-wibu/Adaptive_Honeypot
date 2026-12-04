from dataclasses import dataclass
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

@dataclass
class NetworkEvent:
    timestamp: datetime
    source_ip: str
    source_port: int
    destination_port: int
    protocol: str
    payload: bytes
    connection_id: str