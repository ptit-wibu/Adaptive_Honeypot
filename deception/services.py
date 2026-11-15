from config.decoy_world import decoy_world
import random
import re
import threading
from typing import Any, Optional
from urllib.parse import unquote_plus

from adaptive.action import AdaptiveAction
from detection.rules import DetectionEvidence


class ServiceSimulator:
    def __init__(self) -> None:
        self.responses: dict[str, dict[str, list[bytes]]] = decoy_world.bytes_value('services.responses')

        self.assigned_responses: dict[
            tuple[str, str, str], bytes
        ] = {}

        self.attacker_profiles: dict[str, dict[str, str]] = {}

        self._lock = threading.Lock()

    @staticmethod
    def _build_http_response(body: bytes) -> bytes:
        return (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/html; charset=utf-8\r\n"
            + f"Content-Length: {len(body)}\r\n".encode("ascii")
            + b"Connection: close\r\n\r\n"
            + body
        )

    @staticmethod
    def _decode_payload(payload: bytes) -> str:
        return unquote_plus(
            payload.decode("utf-8", errors="ignore")
        ).lower()

    def _get_attacker_profile(
        self,
        source_ip: str,
    ) -> dict[str, str]:
        attacker_id = source_ip.strip()

        with self._lock:
            profile = self.attacker_profiles.get(attacker_id)

            if profile is None:
                profiles = decoy_world.value('services.profiles')
                profile = random.choice(profiles)
                self.attacker_profiles[attacker_id] = profile

            return dict(profile)

    @staticmethod
    def _get_scenario(
        service: str,
        payload: bytes,
        evidences: Optional[list[DetectionEvidence]],
    ) -> str:
        if service == "FTP":
            command_line = payload.strip()
            command = (
                command_line.split(maxsplit=1)[0].upper()
                if command_line
                else b""
            )

            if command == b"USER":
                return "USER"
            if command == b"PASS":
                return "PASS"
            return "DEFAULT"

        return "NORMAL" if service == "HTTP" else "DEFAULT"

    def build_ftp_protocol_response(self, payload: bytes) -> bytes:
        """Return the pre-authentication FTP protocol response."""
        if not isinstance(payload, bytes):
            raise TypeError("Payload must be bytes.")

        command_line = payload.strip()
        command = (
            command_line.split(maxsplit=1)[0].upper()
            if command_line
            else b""
        )

        if command == b"USER":
            return b"331 Password required\r\n"

        if command == b"PASS":
            return b"530 Login incorrect\r\n"

        if command in (b"PWD", b"CWD", b"PASV", b"EPSV"):
            return b"530 Please login with USER and PASS\r\n"

        if command == b"QUIT":
            return b"221 Goodbye\r\n"

        if command in (b"TYPE", b"FEAT", b"SYST", b"NOOP"):
            if command == b"TYPE":
                return b"200 Type set\r\n"
            if command == b"FEAT":
                return b"211-Features\r\n211 End\r\n"
            if command == b"SYST":
                return b"215 UNIX Type: L8\r\n"
            return b"200 OK\r\n"

        return b"502 Command not implemented\r\n"

    def build_ftp_post_login_response(self, payload: bytes) -> bytes:

        if not isinstance(payload, bytes):
            raise TypeError("Payload must be bytes.")

        command_line = payload.strip()
        parts = command_line.split(maxsplit=1) if command_line else []
        command = parts[0].upper() if parts else b""

        if command == b"PWD":
            return decoy_world.bytes_value('services.ftp_post_login.pwd')

        if command == b"SYST":
            return decoy_world.bytes_value('services.ftp_post_login.syst')

        if command == b"LIST":
            return (
                decoy_world.bytes_value('services.ftp_post_login.list')
            )

        if command == b"NLST":
            return (
                decoy_world.bytes_value('services.ftp_post_login.nlst')
            )

        if command == b"QUIT":
            return decoy_world.bytes_value('services.ftp_post_login.quit')

        return decoy_world.bytes_value('services.ftp_post_login.unavailable')

    def _get_post_exploitation_response(
        self,
        source_ip: str,
        payload: bytes,
    ) -> Optional[bytes]:
        """
        Simulate a few read-only system information queries.
        The payload is inspected only; no command is executed.
        """
        text = self._decode_payload(payload)
        profile = self._get_attacker_profile(source_ip)

        if re.search(r"(?<![\w])whoami(?![\w])", text):
            return decoy_world.value('services.shell.whoami', username=profile['username']).encode()

        if re.search(r"(?<![\w])hostname(?![\w])", text):
            return decoy_world.value('services.shell.hostname', hostname=profile['hostname']).encode()

        if re.search(r"(?<![\w])pwd(?![\w])", text):
            return decoy_world.value('services.shell.pwd', cwd=profile['cwd']).encode()

        if re.search(r"(?<![\w])id(?![\w])", text):
            return (
                decoy_world.value('services.shell.id', uid=profile['uid'], username=profile['username'], gid=profile['gid'])
            ).encode()

        if "uname -a" in text:
            return (
                decoy_world.value('services.shell.uname', hostname=profile['hostname'], kernel=profile['kernel'])
            ).encode()

        if "cat /etc/os-release" in text:
            return (
                decoy_world.value('services.shell.os_release', os=profile['os'])
            ).encode()

        if re.search(r"(?<![\w])ls(?![\w])", text):
            return (
                decoy_world.bytes_value('services.shell.ls')
            )

        if "cat /etc/passwd" in text:
            return (
                decoy_world.bytes_value('services.shell.passwd')
            )

        if "ps aux" in text:
            return (
                decoy_world.bytes_value('services.shell.ps')
            )

        if "netstat" in text or "ss -tulpn" in text:
            return (
                decoy_world.bytes_value('services.shell.netstat')
            )

        return None

    def build_response(
        self,
        instruction: Any,
        source_ip: str,
        service: str,
        payload: bytes = b"",
        evidences: Optional[list[DetectionEvidence]] = None,
    ) -> bytes:
        # Avoid importing DeceptionInstruction and creating a circular import.
        action = getattr(instruction, "action", None)
        metadata = getattr(instruction, "metadata", {})

        if action not in (
            AdaptiveAction.NORMAL,
            AdaptiveAction.VULNERABLE_SERVICE,
        ):
            raise ValueError(
                "ServiceSimulator only handles NORMAL or "
                "VULNERABLE_SERVICE."
            )

        if not isinstance(metadata, dict):
            raise TypeError("Instruction metadata must be a dictionary.")

        if (
            action == AdaptiveAction.VULNERABLE_SERVICE
            and metadata.get("simulation_only") is not True
        ):
            raise ValueError(
                "Vulnerable service must run in simulation-only mode."
            )

        if not isinstance(source_ip, str) or not source_ip.strip():
            raise ValueError("Source IP must be a non-empty string.")

        if not isinstance(service, str) or not service.strip():
            raise ValueError("Service must be a non-empty string.")

        if not isinstance(payload, bytes):
            raise TypeError("Payload must be bytes.")

        service_key = service.strip().upper()

        if service_key not in self.responses:
            raise ValueError(f"Unsupported service: {service}")

        if service_key == "FTP":
            return self.build_ftp_protocol_response(payload)

        if action == AdaptiveAction.VULNERABLE_SERVICE:
            if service_key == "HTTP":
                simulated = self._get_post_exploitation_response(
                    source_ip=source_ip,
                    payload=payload,
                )
                if simulated is not None:
                    return self._build_http_response(simulated)

            scenario = "DEFAULT"
        else:
            scenario = "NORMAL"

        variants = self.responses[service_key]
        if scenario not in variants:
            scenario = "DEFAULT"
        if scenario not in variants:
            scenario = next(iter(variants))

        key = (source_ip.strip(), service_key, scenario)

        with self._lock:
            if key not in self.assigned_responses:
                self.assigned_responses[key] = random.choice(
                    variants[scenario]
                )
            response = self.assigned_responses[key]

        if service_key == "HTTP":
            return self._build_http_response(response)

        return response
