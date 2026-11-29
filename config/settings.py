
from dataclasses import dataclass, field

@dataclass
class AdaptiveSettings:
    enable_q_learning: bool = True



@dataclass
class NetworkSettings:
    """Network listener configuration."""

    host: str = "0.0.0.0"

    service_ports: tuple[int, ...] = (21, 22, 80, 443)

    database_ghost_ports: tuple[int, ...] = (
        1433, 1521, 3306, 5432, 6379, 27017
    )

    infrastructure_ghost_ports: tuple[int, ...] = (
        445, 5900, 9200, 11211, 27017, 5000, 8443
    )

    selected_database_ports: int = 2
    selected_infrastructure_ports: int = 4

    random_ghost_port_count: int = 10
    random_ghost_port_min: int = 1024
    random_ghost_port_max: int = 65535

    event_queue_maxsize: int = 10000
    receive_buffer_size: int = 4096

    response_timeout: float = 5.0
    select_timeout: float = 0.5
    socket_backlog: int = 5


@dataclass
class DetectionSettings:
    """Detection rule thresholds."""

    # Port scan
    port_scan_sequence_threshold: int = 3
    port_scan_unique_ports_threshold: int = 5
    port_scan_time_window: float = 120.0

    # Flood attack
    flood_connection_threshold: int = 20
    flood_time_window: float = 1.0

    # Brute force
    brute_force_attempt_threshold: int = 6
    brute_force_time_window: float = 45.0

    # Payload anomaly
    max_payload_size: int = 8192
    non_printable_threshold: float = 0.30
    null_byte_threshold: int = 4


@dataclass
class Settings:
    """Central application settings."""

    network: NetworkSettings = field(default_factory=NetworkSettings)
    detection: DetectionSettings = field(default_factory=DetectionSettings)
    adaptive: AdaptiveSettings = field(default_factory=AdaptiveSettings)


# Global application settings instance
settings = Settings()
