
import os
from dataclasses import dataclass, field
from pathlib import Path


def _load_dotenv() -> None:
    """Load key=value pairs from project .env without overriding existing env vars."""
    env_path = Path(__file__).resolve().parents[1] / ".env"
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


_load_dotenv()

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
        445, 5900, 9200, 11211, 27017 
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
    socket_backlog: int = 1024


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
class ReportingSettings:
    """AI telemetry analysis and email alerting configuration."""

    enable_ai_reporting: bool = True
    ai_provider: str = "gemini"
    ai_api_base: str = "https://generativelanguage.googleapis.com/v1beta/openai"
    ai_api_key_env: str = "GEMINI_API_KEY"
    ai_model: str = "gemini-3.5-flash-lite"
    ai_timeout_seconds: float = 30.0

    report_interval_seconds: int = 120
    alert_cooldown_seconds: int = 1800

    telegram_bot_token_env: str = "HONEYPOT_TELEGRAM_BOT_TOKEN"
    telegram_chat_id_env: str = "HONEYPOT_TELEGRAM_CHAT_ID"

    enable_dashboard: bool = True
    dashboard_host: str = "127.0.0.1"
    dashboard_port: int = 8081


@dataclass
class Settings:
    """Central application settings."""

    network: NetworkSettings = field(default_factory=NetworkSettings)
    detection: DetectionSettings = field(default_factory=DetectionSettings)
    adaptive: AdaptiveSettings = field(default_factory=AdaptiveSettings)
    reporting: ReportingSettings = field(default_factory=ReportingSettings)


# Global application settings instance
settings = Settings()
