import random
import re
import threading
from typing import Any, Optional
from urllib.parse import unquote_plus

from adaptive.action import AdaptiveAction
from detection.rules import DetectionEvidence


class ServiceSimulator:
    def __init__(self) -> None:
        self.responses: dict[str, dict[str, list[bytes]]] = {
            "HTTP": {
                "NORMAL": [
                    b"<html><body><h1>Admin Portal</h1></body></html>",
                    b"<html><body><h1>Internal Dashboard</h1></body></html>",
                ],
                "DEFAULT": [
                    b"<html><body>Request processed.</body></html>",
                    b"<html><body>Service temporarily unavailable.</body></html>",
                ],
                "GUIDED": [
                    b"<html><body>"
                    b"<h1>Request Received</h1>"
                    b"<p>You may explore the available resources.</p>"
                    b"</body></html>",

                    b"<html><body>"
                    b"<h1>Service Ready</h1>"
                    b"<p>Please select an available operation.</p>"
                    b"</body></html>",
                ],
            },
            "FTP": {
                "USER": [
                    b"331 Password required\r\n",
                    b"331 Please specify the password.\r\n",
                ],
                "PASS": [
                    b"530 Login incorrect\r\n",
                    b"530 Authentication failed\r\n",
                ],
                "DEFAULT": [
                    b"500 Command not understood\r\n",
                    b"502 Command not implemented\r\n",
                ],
            },
            "SSH": {
                "DEFAULT": [
                    b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5\r\n",
                    b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n",
                ],
            },


        }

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
                profiles = [
                    {
                        "hostname": "web-server",
                        "os": "Ubuntu 22.04.3 LTS",
                        "kernel": "5.15.0-91-generic",
                        "username": "www-data",
                        "uid": "33",
                        "gid": "33",
                        "cwd": "/var/www/html",
                    },
                    {
                        "hostname": "internal-app",
                        "os": "Ubuntu 20.04.6 LTS",
                        "kernel": "5.4.0-164-generic",
                        "username": "www-data",
                        "uid": "33",
                        "gid": "33",
                        "cwd": "/var/www/html",
                    },
                    {
                        "hostname": "db-server",
                        "os": "Debian GNU/Linux 11",
                        "kernel": "5.10.0-26-amd64",
                        "username": "mysql",
                        "uid": "104",
                        "gid": "108",
                        "cwd": "/var/lib/mysql",
                    },
                ]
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
            return b'257 "/var/www/html" is the current directory\r\n'

        if command == b"SYST":
            return b"215 UNIX Type: L8\r\n"

        if command == b"LIST":
            return (
                b"150 Here comes the directory listing\r\n"
                b"-rw-r--r-- 1 www-data www-data  2048 index.php\r\n"
                b"-rw-r--r-- 1 www-data www-data  1024 config.php\r\n"
                b"drwxr-xr-x 2 www-data www-data  4096 uploads\r\n"
                b"drwxr-xr-x 2 www-data www-data  4096 assets\r\n"
                b"226 Directory listing complete\r\n"
            )

        if command == b"NLST":
            return (
                b"150 Here comes the directory listing\r\n"
                b"index.php\r\n"
                b"config.php\r\n"
                b"uploads\r\n"
                b"assets\r\n"
                b"226 Directory listing complete\r\n"
            )

        if command == b"QUIT":
            return b"221 Goodbye\r\n"

        return b"550 Command unavailable in simulated session\r\n"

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
            return f"{profile['username']}\n".encode()

        if re.search(r"(?<![\w])hostname(?![\w])", text):
            return f"{profile['hostname']}\n".encode()

        if re.search(r"(?<![\w])pwd(?![\w])", text):
            return f"{profile['cwd']}\n".encode()

        if re.search(r"(?<![\w])id(?![\w])", text):
            return (
                f"uid={profile['uid']}({profile['username']}) "
                f"gid={profile['gid']}({profile['username']}) "
                f"groups={profile['gid']}({profile['username']})\n"
            ).encode()

        if "uname -a" in text:
            return (
                f"Linux {profile['hostname']} "
                f"{profile['kernel']} x86_64 GNU/Linux\n"
            ).encode()

        if "cat /etc/os-release" in text:
            return (
                f'PRETTY_NAME="{profile["os"]}"\n'
                "ID=linux\n"
            ).encode()

        if re.search(r"(?<![\w])ls(?![\w])", text):
            return (
                b"index.php\n"
                b"config.php\n"
                b"uploads\n"
                b"assets\n"
                b"backup\n"
            )

        if "cat /etc/passwd" in text:
            return (
                b"root:x:0:0:root:/root:/bin/bash\n"
                b"www-data:x:33:33:www-data:/var/www:"
                b"/usr/sbin/nologin\n"
                b"mysql:x:104:108:MySQL Server:"
                b"/nonexistent:/bin/false\n"
            )

        if "ps aux" in text:
            return (
                b"USER       PID %CPU %MEM COMMAND\n"
                b"root         1  0.0  0.1 /sbin/init\n"
                b"www-data   412  0.1  0.5 apache2\n"
                b"mysql      528  0.2  1.2 mysqld\n"
            )

        if "netstat" in text or "ss -tulpn" in text:
            return (
                b"tcp  0  0 0.0.0.0:80    0.0.0.0:* LISTEN\n"
                b"tcp  0  0 0.0.0.0:3306  0.0.0.0:* LISTEN\n"
            )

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
            return b"331 Please provide your password\r\n"

        if command == b"PASS":
            return b"530 Authentication failed\r\n"

        if command in (b"FEAT", b"SYST", b"NOOP"):
            return self.build_ftp_protocol_response(payload)

        return (
            b"200 Request received. "
            b"Available commands: FEAT, SYST, NOOP\r\n"
        )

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
