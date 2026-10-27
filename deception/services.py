
import random
import threading
from typing import Optional

from adaptive.action import AdaptiveAction
from deception.engines import DeceptionInstruction
from detection.rules import DetectionEvidence


class ServiceSimulator:
    def __init__(self) -> None:
        self.responses: dict[str, dict[str, list[bytes]]] = {
            "HTTP": {
                "NORMAL": [
                    b"<html><body><h1>Admin Portal</h1></body></html>",
                    b"<html><body><h1>Internal Dashboard</h1></body></html>",
                ],
                "SQL_INJECTION": [
                    b"<html><body>Login failed. Invalid credentials.</body></html>",
                    b"<html><body>Database query completed.</body></html>",
                ],
                "XSS": [
                    b"<html><body>Profile updated successfully.</body></html>",
                    b"<html><body>Welcome to the user dashboard.</body></html>",
                ],
                "PATH_TRAVERSAL": [
                    b"root:x:0:0:root:/root:/bin/bash\n",
                    b"www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n",
                ],
                "COMMAND_INJECTION": [
                    b"uid=33(www-data) gid=33(www-data) groups=33(www-data)\n",
                    b"Linux honeypot 5.15.0 x86_64 GNU/Linux\n",
                ],
                "BRUTE_FORCE": [
                    b"<html><body>Authentication failed.</body></html>",
                    b"<html><body>Invalid username or password.</body></html>",
                ],
                "DEFAULT": [
                    b"<html><body>Request processed.</body></html>",
                    b"<html><body>Service temporarily unavailable.</body></html>",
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

        # Giữ response nhất quán theo attacker, service và scenario.
        self.assigned_responses: dict[
            tuple[str, str, str], bytes
        ] = {}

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
    def _get_scenario(
        service: str,
        payload: bytes,
        evidences: Optional[list[DetectionEvidence]],
    ) -> str:
        # Evidence từ RuleEngine là nguồn phân loại chính.
        evidence_to_scenario = {
            "SQL_INJECTION": "SQL_INJECTION",
            "XSS_ATTACK": "XSS",
            "PATH_TRAVERSAL": "PATH_TRAVERSAL",
            "COMMAND_INJECTION": "COMMAND_INJECTION",
            "BRUTE_FORCE": "BRUTE_FORCE",
        }

        for evidence in evidences or []:
            scenario = evidence_to_scenario.get(evidence.rule_name)
            if scenario is not None:
                return scenario

        # FTP cần xác định bước hội thoại theo lệnh giao thức.
        if service == "FTP":
            command = payload.strip().upper()

            if command.startswith(b"USER "):
                return "USER"

            if command.startswith(b"PASS "):
                return "PASS"

        return "NORMAL" if service == "HTTP" else "DEFAULT"

    def build_response(
        self,
        instruction: DeceptionInstruction,
        source_ip: str,
        service: str,
        payload: bytes = b"",
        evidences: Optional[list[DetectionEvidence]] = None,
    ) -> bytes:
        if not isinstance(instruction, DeceptionInstruction):
            raise TypeError(
                "Instruction must be a DeceptionInstruction"
            )

        if instruction.action != AdaptiveAction.VULNERABLE_SERVICE:
            raise ValueError(
                "ServiceSimulator chỉ xử lý VULNERABLE_SERVICE."
            )

        if instruction.metadata.get("simulation_only") is not True:
            raise ValueError(
                "Vulnerable service phải chạy ở chế độ mô phỏng."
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

        scenario = self._get_scenario(
            service_key,
            payload,
            evidences,
        )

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
