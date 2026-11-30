import random

from config.decoy_world import byte_values, value, render
import re
import threading
from typing import Any, Optional
from urllib.parse import unquote_plus

from adaptive.action import AdaptiveAction
from detection.rules import DetectionEvidence


class ServiceSimulator:
    def __init__(self) -> None:
        self.responses = byte_values('services', 'responses')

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
                profiles = value('services', 'profiles')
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
            return byte_values('services', 'ftp_protocol')['user']

        if command == b"PASS":
            return byte_values('services', 'ftp_protocol')['pass']

        if command in (b"PWD", b"CWD", b"PASV", b"EPSV"):
            return byte_values('services', 'ftp_protocol')['login_required']

        if command == b"QUIT":
            return byte_values('services', 'ftp_protocol')['quit']

        if command in (b"TYPE", b"FEAT", b"SYST", b"NOOP"):
            if command == b"TYPE":
                return byte_values('services', 'ftp_protocol')['type']
            if command == b"FEAT":
                return byte_values('services', 'ftp_protocol')['feat']
            if command == b"SYST":
                return byte_values('services', 'ftp_protocol')['syst']
            return byte_values('services', 'ftp_protocol')['noop']

        return byte_values('services', 'ftp_protocol')['default']

    def build_ftp_post_login_response(self, payload: bytes) -> bytes:

        if not isinstance(payload, bytes):
            raise TypeError("Payload must be bytes.")

        command_line = payload.strip()
        parts = command_line.split(maxsplit=1) if command_line else []
        command = parts[0].upper() if parts else b""

        if command == b"PWD":
            return byte_values('services', 'ftp_post_login')['pwd']

        if command == b"SYST":
            return byte_values('services', 'ftp_post_login')['syst']

        if command == b"LIST":
            return byte_values('services', 'ftp_post_login')['list']

        if command == b"NLST":
            return byte_values('services', 'ftp_post_login')['nlst']

        if command == b"QUIT":
            return byte_values('services', 'ftp_post_login')['quit']

        return byte_values('services', 'ftp_post_login')['default']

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
            return render('shell_whoami', **profile)

        if re.search(r"(?<![\w])hostname(?![\w])", text):
            return render('shell_hostname', **profile)

        if re.search(r"(?<![\w])pwd(?![\w])", text):
            return render('shell_pwd', **profile)

        if re.search(r"(?<![\w])id(?![\w])", text):
            return render('shell_id', **profile)

        if "uname -a" in text:
            return render('shell_uname', **profile)

        if "cat /etc/os-release" in text:
            return render('shell_os_release', **profile)

        if re.search(r"(?<![\w])ls(?![\w])", text):
            return byte_values('services', 'shell_output')['ls']

        if "cat /etc/passwd" in text:
            return byte_values('services', 'shell_output')['passwd']

        if "ps aux" in text:
            return byte_values('services', 'shell_output')['ps']

        if "netstat" in text or "ss -tulpn" in text:
            return byte_values('services', 'shell_output')['netstat']

        return None

    def build_guided_ftp_response(self, payload: bytes) -> bytes:
        if not isinstance(payload, bytes):
            raise TypeError("Payload must be bytes.")

        command_line = payload.strip()
        command = (
            command_line.split(maxsplit=1)[0].upper()
            if command_line
            else b""
        )

        if command == b"USER":
            return byte_values('services', 'ftp_guided')['user']

        if command == b"PASS":
            return byte_values('services', 'ftp_guided')['pass']

        if command in (b"FEAT", b"SYST", b"NOOP"):
            return self.build_ftp_protocol_response(payload)

        return byte_values('services', 'ftp_guided')['default']

    def build_ssh_shell_response(self, source_ip: str, payload: bytes) -> bytes:
        """Return a YAML-backed fake-shell result; never execute host commands."""
        if not isinstance(payload, bytes):
            raise TypeError("Payload must be bytes.")

        command = payload.strip()
        if not command:
            return b""

        simulated = self._get_post_exploitation_response(
            source_ip=source_ip,
            payload=command,
        )
        if simulated is not None:
            return simulated

        # Keep unknown commands inside the simulated environment.
        command_text = command.decode("utf-8", errors="replace").split()[0]
        return f"bash: {command_text}: command not found".encode("utf-8")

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
            AdaptiveAction.GUIDED_RESPONSE,
        ):
            raise ValueError(
                "ServiceSimulator only handles NORMAL, "
                "VULNERABLE_SERVICE or GUIDED_RESPONSE."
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

        # GUIDED_RESPONSE
        if action == AdaptiveAction.GUIDED_RESPONSE:
            if service_key == "FTP":
                return self.build_guided_ftp_response(payload)

            scenario = "GUIDED"

        # VULNERABLE_SERVICE    
        elif action == AdaptiveAction.VULNERABLE_SERVICE:
            if service_key == "FTP":
                return self.build_ftp_protocol_response(payload)

            if service_key == "HTTP":
                simulated = self._get_post_exploitation_response(
                    source_ip=source_ip,
                    payload=payload,
                )

                if simulated is not None:
                    return self._build_http_response(simulated)

            scenario = "DEFAULT"

        # NORMAL
        else:
            if service_key == "FTP":
                return self.build_ftp_protocol_response(payload)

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
