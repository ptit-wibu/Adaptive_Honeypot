import re
from typing import Any, Dict, List, Optional, Set
from collections import abc, deque
from dataclasses import dataclass, field
import datetime
import codecs
from abc import ABC, abstractmethod
from enum import Enum
from network.events import NetworkEvent
from urllib.parse import unquote_plus
from config.settings import settings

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
    port_events: deque = field(default_factory=deque) #(timestamp, port)
    connection_events: deque = field(default_factory=deque)
    # (timestamp, service, success, connection_id)
    auth_attempt_events: deque = field(default_factory=deque)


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
    def __init__(self, sequence_threshold: int | None = None, unique_ports_threshold: int | None = None, time_window: int | None = None):
        config = settings.detection

        self.sequence_threshold = (
            sequence_threshold
            if sequence_threshold is not None
            else config.port_scan_sequence_threshold
        )

        self.unique_ports_threshold = (
            unique_ports_threshold
            if unique_ports_threshold is not None
            else config.port_scan_unique_ports_threshold
        )

        self.time_window = (
            time_window
            if time_window is not None
            else config.port_scan_time_window
        )

    def evaluate(
        self,
        event: NetworkEvent,
        history: AttackerHistory
    ) -> DetectionEvidence | None:
        # Lọc các sự kiện trong cửa sổ thời gian
        if event.payload != b"":
            return None
        current_time = event.timestamp

        ports = [port for timestamp, port in history.port_events 
        if (current_time - timestamp).total_seconds() <= self.time_window]
        sorted_ports = sorted(ports)

        if len(sorted_ports) == 0:
            return None 

        if len(set(sorted_ports)) >= self.unique_ports_threshold:
            return DetectionEvidence(
                rule_name="PORT_SCAN",
                severity=RuleSeverity.HIGH,
                source_ip=event.source_ip,
                timestamp=current_time,
                connection_id=event.connection_id,
                details={
                    "detected_ports": sorted_ports,
                    "time_window": self.time_window,
                    "sequence_threshold": self.sequence_threshold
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
                        "unique_ports_threshold": self.unique_ports_threshold
                    }
                )

            previous_port = port
        return None

class FloodAttackRule(BaseRule):
    def __init__(self,connection_threshold: int | None = None,time_window: float | None = None):
        config = settings.detection

        self.connection_threshold = (
            connection_threshold
            if connection_threshold is not None
            else config.flood_connection_threshold
        )

        self.time_window = (
            time_window
            if time_window is not None
            else config.flood_time_window
        )

    def evaluate(
        self,
        event: NetworkEvent,
        history: AttackerHistory
    ) -> DetectionEvidence | None:
        current_time = event.timestamp
        recent_connections = [timestamp for timestamp, connection_id in history.connection_events
        if (current_time - timestamp).total_seconds() <= self.time_window]

        if len(recent_connections) >= self.connection_threshold:
            return DetectionEvidence(
                rule_name="FLOOD_ATTACK",
                severity=RuleSeverity.HIGH,
                source_ip=event.source_ip,
                timestamp=current_time,
                connection_id=event.connection_id,
                details={
                    "connection_count": len(recent_connections),
                    "time_window": self.time_window,
                    "connection_threshold": self.connection_threshold
                }
            )
        return None

class BruteForceRule(BaseRule):
    def __init__(
        self,
        attempt_threshold: int | None = None,
        time_window: float | None = None,
    ):
        config = settings.detection
        self.attempt_threshold = (
            attempt_threshold
            if attempt_threshold is not None
            else config.brute_force_attempt_threshold
        )
        self.time_window = (
            time_window
            if time_window is not None
            else config.brute_force_time_window
        )

    def evaluate_auth_attempt(
        self,
        event: NetworkEvent,
        history: AttackerHistory,
        service: str,
        success: bool,
    ) -> DetectionEvidence | None:
        """Detect repeated failed logins using actual authentication results."""
        current_time = event.timestamp
        cutoff = current_time - datetime.timedelta(seconds=self.time_window)

        # Prune old attempts before adding the current result.
        while (
            history.auth_attempt_events
            and history.auth_attempt_events[0][0] < cutoff
        ):
            history.auth_attempt_events.popleft()

        service = service.strip().upper()
        previous_failures = sum(
            1
            for _, item_service, item_success, _ in history.auth_attempt_events
            if item_service == service and not item_success
        )

        history.auth_attempt_events.append((
            current_time, service, bool(success), event.connection_id
        ))

        # Successful authentication is recorded, but never counted as a failure.
        if success:
            return None

        recent_failures = [
            item for item in history.auth_attempt_events
            if item[1] == service and not item[2]
        ]

        # Emit once when the threshold is crossed, avoiding one alert per
        # subsequent failed password in the same time window.
        if (
            previous_failures < self.attempt_threshold
            and len(recent_failures) >= self.attempt_threshold
        ):
            return DetectionEvidence(
                rule_name="BRUTE_FORCE",
                severity=RuleSeverity.HIGH,
                source_ip=event.source_ip,
                timestamp=current_time,
                connection_id=event.connection_id,
                details={
                    "service": service,
                    "failed_attempts": len(recent_failures),
                    "time_window": self.time_window,
                    "attempt_threshold": self.attempt_threshold,
                    "successful_attempts": sum(
                        1 for item in history.auth_attempt_events
                        if item[1] == service and item[2]
                    ),
                },
            )

        return None

    def evaluate(
        self,
        event: NetworkEvent,
        history: AttackerHistory,
    ) -> DetectionEvidence | None:
        # Brute-force detection must receive an explicit auth result.
        # A TCP connection or a USER/PASS-looking payload alone is not enough.
        return None

class SQLInjectionRule(BaseRule):
    def __init__(self, sql_patterns: List[str] = None):
        if sql_patterns is None:
            sql_patterns = [
                r"UNION\s+(?:ALL\s+)?SELECT",
                r"OR\s+1\s*=\s*1",
                r"AND\s+1\s*=\s*0",
                r"'\s*OR\s*'[a-zA-Z0-9]+'\s*=\s*'[a-zA-Z0-9]+",
                r"WAITFOR\s+DELAY\s+'[0-9:]+'",
                r"pg_sleep\([0-9]+\)",
                r"SLEEP\([0-9]+\)",
                #r"EXEC(?:\s|\+)+(?:s|x)p_execute",
            ]
        self.sql_patterns = sql_patterns
        self.regex_patterns = [re.compile(pattern, re.IGNORECASE) for pattern in sql_patterns]

    def evaluate(
        self,
        event: NetworkEvent,
        history: AttackerHistory
    ) -> DetectionEvidence | None:

        payload = event.payload.decode("utf-8", errors="ignore")
        decoded_payload = unquote_plus(payload)

        detected_patterns = []
        detected_samples = []

        for regex in self.regex_patterns:
            for candidate in (payload, decoded_payload):
                for match in regex.finditer(candidate):
                    detected_patterns.append(regex.pattern)
                    detected_samples.append(match.group(0))

        if detected_patterns:
            return DetectionEvidence(
                rule_name="SQL_INJECTION",
                severity=RuleSeverity.CRITICAL,
                source_ip=event.source_ip,
                timestamp=event.timestamp,
                connection_id=event.connection_id,
                details={
                    "detected_patterns": detected_patterns,
                    "detected_samples": detected_samples,
                    "destination_port": event.destination_port,
                    "payload": payload,
                    "decoded_payload": decoded_payload,
                }
            )

        return None


class XSSAttackRule(BaseRule):
    def __init__(self, xss_patterns: List[str] = None):
        if xss_patterns is None:
            xss_patterns = [
                r"<\s*script\b",
                #r"<script[^>]*>.*?</script[^>]*>",
                #r"<[^>]+(?:onmous|onkey|onload|onerror|onfocus|onblur|onclick|onchange)\s*=",
                r"\bon(?:error|load|click|mouseover|focus|submit|blur|change|input)\s*=",
                #r"javascript:(?:alert|confirm|prompt|eval|setTimeout|setInterval)\(",
                r"javascript\s*:",
                r"<svg[^>]+onload",
                r"data:text/html;base64,",
            ]
        self.xss_patterns = xss_patterns
        self.regex_patterns = [re.compile(pattern, re.IGNORECASE) for pattern in xss_patterns]

    def evaluate(
        self,
        event: NetworkEvent,
        history: AttackerHistory
    ) -> DetectionEvidence | None:
        payload = event.payload.decode('utf-8', errors = 'ignore')
        decoded_payload = unquote_plus(payload)
        
        detected_patterns = []
        detected_samples = []
        for regex in self.regex_patterns:
            for candidate in (payload, decoded_payload):
                for match in regex.finditer(candidate):
                    detected_samples.append(match.group(0)) #match thực tế
                    detected_patterns.append(regex.pattern) #match regex

        if detected_patterns and detected_samples:
            return DetectionEvidence(
                rule_name="XSS_ATTACK",
                severity=RuleSeverity.CRITICAL,
                source_ip=event.source_ip,
                timestamp=event.timestamp,
                connection_id=event.connection_id,
                details={
                    "detected_patterns": detected_patterns,
                    "detected_samples": detected_samples,
                    "destination_port": event.destination_port,
                    "payload": payload
                }
            )
        return None

class PathTraversalRule(BaseRule):
    def __init__(self, traversal_patterns: List[str] = None):
        if traversal_patterns is None:
            traversal_patterns = [
                r"\.\./",
                r"\.\.\\",
                r"%2e%2e%2f",
                r"%2e%2e%5c",
                r"%252e%252e%252f",
                r"%252e%252e%255c",
                r"/etc/(?:passwd|shadow|hosts|issue|group)",
                r"[A-Za-z]:[\\/](?:Windows|WinNT|WIN32)[\\/](?:System32|repair|debug|boot\.ini)",
            ]
        self.traversal_patterns = traversal_patterns
        self.regex_patterns = [re.compile(pattern, re.IGNORECASE) for pattern in traversal_patterns]

    def evaluate(
        self,
        event: NetworkEvent,
        history: AttackerHistory
    ) -> DetectionEvidence | None:
        
        payload = event.payload.decode('utf-8', errors = 'ignore')
        decoded_payload = unquote_plus(payload)
        
        detected_patterns = []
        detected_samples = []
        for regex in self.regex_patterns:
            for candidate in (payload, decoded_payload):
                for match in regex.finditer(candidate):
                    detected_samples.append(match.group(0)) #match thực tế
                    detected_patterns.append(regex.pattern) #match regex

        if detected_patterns and detected_samples:
            return DetectionEvidence(
                rule_name="PATH_TRAVERSAL",
                severity=RuleSeverity.HIGH,
                source_ip=event.source_ip,
                timestamp=event.timestamp,
                connection_id=event.connection_id,
                details={
                    "detected_patterns": detected_patterns,
                    "detected_samples": detected_samples,
                    "destination_port": event.destination_port,
                    "payload": payload
                }
            )
        return None


class CommandInjectionRule(BaseRule):
    def __init__(self, command_patterns: List[str] = None):
        if command_patterns is None:
            command_patterns = [
                r"(?:;|\|\||&&|\||&)\s*[A-Za-z0-9_.-]+", #command chaining
                r"\$\([^)]{1,}\)", #command substitution
                r"`[^`]{1,}`", #command substitution 
                #r"\s+(?:>>|>|<)\s*[A-Za-z0-9_./\\-]+", #redirection
                r"%3b\s*[A-Za-z0-9_.-]+", #encoded command chaining
                # r"(?i)(?:^|[;&|]\s*|\$\(|`)\s*(?:cat|id|whoami|uname|pwd|ls|find|grep|awk|sed|curl|wget)(?=\s|$|[;&|`])"
                #r"\b(?:cat|id|whoami|uname|pwd|ls|find|grep|awk|sed|curl|wget)\b",
                #r"\b(?:cmd|powershell|whoami|ipconfig|systeminfo|tasklist)\b"
            ]

        self.command_patterns = command_patterns
        self.regex_patterns = [re.compile(pattern, re.IGNORECASE) for pattern in command_patterns]

    def evaluate(
        self,
        event: NetworkEvent,
        history: AttackerHistory
    ) -> DetectionEvidence | None:

        payload = event.payload.decode('utf-8', errors = 'ignore')
        decoded_payload = unquote_plus(payload)
        
        detected_patterns = []
        detected_samples = []
        for regex in self.regex_patterns:
            for candidate in (payload, decoded_payload):
                for match in regex.finditer(candidate):
                    detected_samples.append(match.group(0)) #match thực tế
                    detected_patterns.append(regex.pattern) #match regex

        if detected_patterns and detected_samples:
            return DetectionEvidence(
                rule_name="COMMAND_INJECTION",
                severity=RuleSeverity.CRITICAL,
                source_ip=event.source_ip,
                timestamp=event.timestamp,
                connection_id=event.connection_id,
                details={
                    "detected_patterns": detected_patterns,
                    "detected_samples": detected_samples,
                    "destination_port": event.destination_port,
                    "payload": payload
                }
            )
        return None

class AttackToolFingerprintRule(BaseRule):
    def __init__(self, tool_patterns: List[str] = None):
        if tool_patterns is None:
            tool_patterns = [
                r"nmap",
                r"masscan",
                r"sqlmap",
                r"hydra",
                r"nikto",
                r"dirbuster",
                r"gobuster",
                r"metasploit",
                r"burpsuite",
                r"nuclei",
                r"dirsearch",
                r"ffuf"
            ]
        self.tool_patterns = tool_patterns
        self.regex_patterns = [re.compile(pattern, re.IGNORECASE) for pattern in tool_patterns]

    def evaluate(
        self,
        event: NetworkEvent,
        history: AttackerHistory
    ) -> DetectionEvidence | None:

        payload = event.payload.decode('utf-8', errors = 'ignore')
        decoded_payload = unquote_plus(payload)
        
        detected_patterns = []
        detected_samples = []
        for regex in self.regex_patterns:
            for candidate in (payload, decoded_payload):
                for match in regex.finditer(candidate):
                    detected_samples.append(match.group(0)) #match thực tế
                    detected_patterns.append(regex.pattern) #match regex

        if detected_patterns and detected_samples:
            return DetectionEvidence(
                rule_name="ATTACK_TOOL_FINGERPRINT",
                severity=RuleSeverity.MEDIUM,
                source_ip=event.source_ip,
                timestamp=event.timestamp,
                connection_id=event.connection_id,
                details={
                    "detected_tools": detected_patterns,
                    "detected_samples": detected_samples,
                    "destination_port": event.destination_port,
                    "payload": payload
                }
            )
        return None

class GhostPortRule(BaseRule):
    def __init__(self, ghost_ports: Set[int] = None):
        if ghost_ports is None:
            ghost_ports = {1433, 1521, 3306, 5432, 6379, 27017, 445, 3389, 5900, 9200, 11211}
        self.ghost_ports = ghost_ports

    def evaluate(
        self,
        event: NetworkEvent,
        history: AttackerHistory
    ) -> DetectionEvidence | None:
        if event.destination_port in self.ghost_ports:
            return DetectionEvidence(
                rule_name="GHOST_PORT_ACCESS",
                severity=RuleSeverity.HIGH,
                source_ip=event.source_ip,
                timestamp=event.timestamp,
                connection_id=event.connection_id,
                details={
                    "destination_port": event.destination_port,
                    "ghost_ports": True,
                    "payload": event.payload.decode('utf-8', errors='ignore')
                }
            )
        return None

class BenignBotCrawlerRule(BaseRule):
    def __init__(self, benign_bot_patterns: List[str] = None):
        if benign_bot_patterns is None:
            benign_bot_patterns = [
                r"googlebot",
                r"bingbot",
                r"yandexbot",
                r"baiduspider",
                r"duckduckbot",
                r"slackbot",
                r"twitterbot",
                r"facebookexternalhit",
                r"applebot",
                r"linkedinbot",
                r"pinterestbot",
                r"discordbot",
                r"telegrambot",
                r"uptimerobot"
            ]
        self.benign_bot_patterns = benign_bot_patterns
        self.regex_patterns = [re.compile(pattern, re.IGNORECASE) for pattern in benign_bot_patterns]

    def evaluate(
        self,
        event: NetworkEvent,
        history: AttackerHistory
    ) -> DetectionEvidence | None:
        payload = event.payload.decode('utf-8', errors = 'ignore')
        decoded_payload = unquote_plus(payload)
        
        detected_patterns = []
        detected_samples = []
        for regex in self.regex_patterns:
            for candidate in (payload, decoded_payload):
                for match in regex.finditer(candidate):
                    detected_samples.append(match.group(0)) #match thực tế
                    detected_patterns.append(regex.pattern) #match regex

        if detected_patterns and detected_samples:
            return DetectionEvidence(
                rule_name="BENIGN_BOT_CRAWLER",
                severity=RuleSeverity.LOW,
                source_ip=event.source_ip,
                timestamp=event.timestamp,
                connection_id=event.connection_id,
                details={
                    "detected_bots": detected_patterns,
                    "detected_samples": detected_samples,
                    "destination_port": event.destination_port,
                    "payload": payload
                }
            )
        return None

class PayloadAnomalyRule(BaseRule):
    def __init__(self,max_payload_size: int | None = None,non_printable_threshold: float | None = None,null_byte_threshold: int | None = None,detected_anomalies: List[str] = None):
        config = settings.detection

        self.max_payload_size = (
            max_payload_size
            if max_payload_size is not None
            else config.max_payload_size
        )

        self.non_printable_threshold = (
            non_printable_threshold
            if non_printable_threshold is not None
            else config.non_printable_threshold
        )

        self.null_byte_threshold = (
            null_byte_threshold
            if null_byte_threshold is not None
            else config.null_byte_threshold
        )

        if detected_anomalies is None:
            detected_anomalies = [
                "PAYLOAD_OVERSIZE",
                "NON_PRINTABLE_RATIO_EXCEEDED",
                "NULL_BYTE_EXCEEDED"
            ]

        self.detected_anomalies = detected_anomalies

    def evaluate(
        self,
        event: NetworkEvent,
        history: AttackerHistory
    ) -> DetectionEvidence | None:
        
        payload = event.payload
        non_printable_chars = sum(1 for c in payload if c not in range(32, 127) and c not in (9, 10, 13)) 
        non_printable_ratio = non_printable_chars / len(payload) if payload else 0
        null_byte_count = payload.count(b'\x00')
        
        if len(payload) >= self.max_payload_size or non_printable_ratio >= self.non_printable_threshold or null_byte_count >= self.null_byte_threshold:
            return DetectionEvidence(
                rule_name="PAYLOAD_ANOMALY",
                severity=RuleSeverity.MEDIUM,
                source_ip=event.source_ip,
                timestamp=event.timestamp,
                connection_id=event.connection_id,
                details={
                    "detected_anomalies": [anomaly for anomaly in self.detected_anomalies if (
                        (anomaly == "PAYLOAD_OVERSIZE" and len(payload) >= self.max_payload_size) or
                        (anomaly == "NON_PRINTABLE_RATIO_EXCEEDED" and non_printable_ratio >= self.non_printable_threshold) or
                        (anomaly == "NULL_BYTE_EXCEEDED" and null_byte_count >= self.null_byte_threshold)
                    )],
                    "payload_size": len(payload),
                    "non_printable_ratio": non_printable_ratio,
                    "null_byte_count": null_byte_count,
                    "max_payload_size": self.max_payload_size,
                    "non_printable_threshold": self.non_printable_threshold,
                    "null_byte_threshold": self.null_byte_threshold,
                    "destination_port": event.destination_port,
                    "payload": payload.decode('utf-8', errors='ignore')
                }
            )

        return None