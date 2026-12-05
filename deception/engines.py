from dataclasses import dataclass, field
from typing import Any, Optional
import random
import time
from threading import Lock

from adaptive.action import AdaptiveAction
from deception.honeytoken import HoneytokenManager
from detection.rules import DetectionEvidence
from deception.banner import BannerProvider
from deception.services import ServiceSimulator


@dataclass
class DeceptionInstruction:
    action: AdaptiveAction
    response_type: str
    delay_ms: int = 0
    metadata: dict[str, Any] = field(default_factory=dict)


class DeceptionEngine:
    def __init__(self, slow_response_delay_ms: int | None = None) -> None:
        if (
            slow_response_delay_ms is not None
            and (
                not isinstance(slow_response_delay_ms, int)
                or isinstance(slow_response_delay_ms, bool)
                or slow_response_delay_ms < 0
            )
        ):
            raise ValueError("Slow response must be a non-negative integer")

        self.banner_provider = BannerProvider()
        self.service_simulator = ServiceSimulator()
        self.honeytoken_manager = HoneytokenManager()
        self.slow_response_delay_ms = slow_response_delay_ms
        self._http_runtime = None
        self._http_runtime_lock = Lock()

    @property
    def http_runtime(self):
        with self._http_runtime_lock:
            if self._http_runtime is None:
                from config.decoy_world import decoy_world
                from deception.http_decoy_runtime import HttpDecoyRuntime
                self._http_runtime = HttpDecoyRuntime(
                    decoy_world, decoy_world.value('http.database_path'), 'data/honeypot.db')
        return self._http_runtime

    def translate(self, action: AdaptiveAction) -> DeceptionInstruction:
        if not isinstance(action, AdaptiveAction):
            raise TypeError("Action must be an AdaptiveAction")

        if action == AdaptiveAction.NORMAL:
            return DeceptionInstruction(
                action=action,
                response_type="NORMAL_RESPONSE",
            )

        if action == AdaptiveAction.SLOW_RESPONSE:
            return DeceptionInstruction(
                action=action,
                response_type="NORMAL_RESPONSE",
                delay_ms=(
                    self.slow_response_delay_ms
                    if self.slow_response_delay_ms is not None
                    else random.randint(1, 5) * 1000
                ),
            )

        if action == AdaptiveAction.MISLEADING_BANNER:
            return DeceptionInstruction(
                action=action,
                response_type="MISLEADING_BANNER",
            )

        if action == AdaptiveAction.VULNERABLE_SERVICE:
            return DeceptionInstruction(
                action=action,
                response_type="SIMULATED_VULNERABLE_SERVICE",
                metadata={"simulation_only": True},
            )

        if action == AdaptiveAction.HONEYTOKEN_DECEPTION:
            return DeceptionInstruction(
                action=action,
                response_type="HONEYTOKEN_DECEPTION",
            )

        if action == AdaptiveAction.TEMPORARY_BANNER:
            return DeceptionInstruction(
                action=action,
                response_type="TEMPORARY_BANNER",
                metadata={"disclose_service_details": False},
            )

        if action == AdaptiveAction.GUIDED_RESPONSE:
            return DeceptionInstruction(
                action=action,
                response_type="GUIDED_RESPONSE",
                metadata={"guidance_level": "GENERAL"},
            )

        raise ValueError(f"Unsupported Action {action}")

    def apply_connection_action(
        self,
        instruction: DeceptionInstruction,
    ) -> None:
        """Apply connection-level timing deception before the first banner.

        This keeps timing behavior in DeceptionEngine rather than Detection
        rules or the TCP transport adapter.
        """
        if not isinstance(instruction, DeceptionInstruction):
            raise TypeError("Instruction must be a DeceptionInstruction")

        if instruction.action != AdaptiveAction.SLOW_RESPONSE:
            return

        delay_ms = instruction.delay_ms
        if (
            not isinstance(delay_ms, int)
            or isinstance(delay_ms, bool)
            or delay_ms < 0
        ):
            raise ValueError("Connection delay must be a non-negative integer")

        if delay_ms:
            time.sleep(delay_ms / 1000)

    def _build_honeytoken_response(
        self,
        source_ip: str,
        payload: bytes,
        evidences: Optional[list[DetectionEvidence]] = None,
    ) -> Optional[bytes]:
        if not payload:
            return None

        text = self.honeytoken_manager._decode_payload(payload)

        rule_names = {
            evidence.rule_name
            for evidence in (evidences or [])
        }

        if (
            "PATH_TRAVERSAL" in rule_names
            or "/etc/passwd" in text
            or "/etc/shadow" in text
            or "/var/www/html/.env" in text
        ):
            return self.honeytoken_manager.get_path_traversal_response(
                payload,
                source_ip=source_ip,
            )

        if (
            "COMMAND_INJECTION" in rule_names
            or any(
                marker in text
                for marker in (
                    "whoami",
                    "uname",
                    "cat /etc/passwd",
                    "pwd",
                    "id",
                )
            )
        ):
            return self.honeytoken_manager.get_command_injection_response(
                payload
            )

        if (
            "SQL_INJECTION" in rule_names
            or any(
                marker in text
                for marker in (
                    "union select",
                    "information_schema",
                    "select user",
                    "select username",
                    "select password",
                    "select passwd",
                    "show databases",
                    "sqlite_master",
                )
            )
        ):
            return self.honeytoken_manager.get_sql_injection_response(
                payload=payload,
                source_ip=source_ip,
            )

        if (
            "XSS_ATTACK" in rule_names
            or "<script" in text
            or ("<img" in text and "onerror" in text)
            or ("<svg" in text and "onload" in text)
        ):
            return self.honeytoken_manager.get_xss_response(payload)

        return None

    def build_response(
        self,
        instruction: DeceptionInstruction,
        source_ip: str,
        service: str,
        payload: bytes = b"",
        evidences: Optional[list[DetectionEvidence]] = None,
        *, http_request=None,
    ) -> Optional[bytes]:
        if not isinstance(instruction, DeceptionInstruction):
            raise TypeError("Instruction must be a DeceptionInstruction")

        if not isinstance(source_ip, str) or not source_ip.strip():
            raise ValueError("Source IP must be a non-empty string.")

        if not isinstance(service, str) or not service.strip():
            raise ValueError("Service must be a non-empty string.")

        if not isinstance(payload, bytes):
            raise TypeError("Payload must be bytes.")

        source_ip = source_ip.strip()
        service = service.strip().upper()
        action = instruction.action

        if not isinstance(action, AdaptiveAction):
            raise TypeError(
                "Instruction action must be an AdaptiveAction."
            )

        if action == AdaptiveAction.SLOW_RESPONSE:
            delay_ms = instruction.delay_ms

            if (
                not isinstance(delay_ms, int)
                or isinstance(delay_ms, bool)
                or delay_ms < 0
            ):
                raise ValueError(
                    "Instruction delay must be a non-negative integer."
                )

            if delay_ms:
                time.sleep(delay_ms / 1000)

            # Slow response changes timing, not response semantics.
            normal_instruction = self.translate(AdaptiveAction.NORMAL)
            response = self.build_response(
                instruction=normal_instruction,
                source_ip=source_ip,
                service=service,
                payload=payload,
                evidences=evidences,
                http_request=http_request,
            )
            instruction.metadata.update(normal_instruction.metadata)
            return response

        # SSH commands use the YAML-backed simulated shell. No host command runs.
        if service == "SSH":
            if action == AdaptiveAction.HONEYTOKEN_DECEPTION:
                honeytoken_response = self._build_honeytoken_response(
                    source_ip=source_ip,
                    payload=payload,
                    evidences=evidences,
                )
                if honeytoken_response is not None:
                    return honeytoken_response
            return self.service_simulator.build_ssh_shell_response(
                source_ip=source_ip,
                payload=payload,
            )

        # Recognized HTTP resources keep their content regardless of banner policy.
        if (
            service == 'HTTP'
            and http_request is not None
            # and action not in (
            #     AdaptiveAction.GUIDED_RESPONSE,
            #     AdaptiveAction.TEMPORARY_BANNER
            # )
        ):
            response = self.http_runtime.prepare(
                **http_request,
                credential_supplier=lambda: self.honeytoken_manager.get_credentials_for_attacker(source_ip))
            if response is not None:
                instruction.metadata.update(http_status=response.status_code,
                                            http_content_type=response.content_type,
                                            http_headers=response.headers,
                                            resource=response.resource,
                                            match_type=response.match_type)
                return response.body
            if action in (AdaptiveAction.NORMAL, AdaptiveAction.HONEYTOKEN_DECEPTION,
                          AdaptiveAction.VULNERABLE_SERVICE) and not any(e.rule_name in {'SQL_INJECTION', 'PATH_TRAVERSAL', 'COMMAND_INJECTION', 'XSS_ATTACK'}
                       for e in (evidences or [])):
                from config.decoy_world import decoy_world
                instruction.metadata.update(http_status=404, http_content_type='text/html; charset=utf-8')
                return decoy_world.value('web.responses.nginx_404').encode('utf-8')

        if action == AdaptiveAction.NORMAL:
            if service == "FTP":
                return (
                    self.service_simulator.build_ftp_protocol_response(payload)
                    if payload.strip()
                    else None
                )

            if service == "HTTP":
                return self.service_simulator.build_response(
                    instruction=instruction,
                    source_ip=source_ip,
                    service=service,
                    payload=payload,
                    evidences=evidences,
                )

            return None

        if action == AdaptiveAction.MISLEADING_BANNER:
            if service == "FTP":
                return (
                    self.service_simulator.build_ftp_protocol_response(payload)
                    if payload.strip()
                    else None
                )

            return self.banner_provider.build_response(
                instruction=instruction,
                source_ip=source_ip,
                service=service,
            )

        if action == AdaptiveAction.VULNERABLE_SERVICE:
            return self.service_simulator.build_response(
                instruction=instruction,
                source_ip=source_ip,
                service=service,
                payload=payload,
                evidences=evidences,
            )

        if action == AdaptiveAction.HONEYTOKEN_DECEPTION:

            if service == "FTP":
                return (
                    self.service_simulator.build_ftp_protocol_response(payload)
                    if payload.strip()
                    else None
                )

            return self._build_honeytoken_response(
                source_ip=source_ip,
                payload=payload,
                evidences=evidences,
            )

        if action == AdaptiveAction.TEMPORARY_BANNER:
            return self.banner_provider.build_response(
                instruction=instruction,
                source_ip=source_ip,
                service=service,
            )

        if action == AdaptiveAction.GUIDED_RESPONSE:
            return self.service_simulator.build_response(
                instruction=instruction,
                source_ip=source_ip,
                service=service,
                payload=payload,
                evidences=evidences,
            )

        raise ValueError(f"Unsupported action: {action}")

    def build_ftp_post_login_response(self, payload: bytes) -> bytes:
        return self.service_simulator.build_ftp_post_login_response(payload)

    def process_honeytoken_interaction(
        self,
        source_ip: str,
        service: str,
        connection_id: str,
        payload: bytes,
    ) -> str:
        if not isinstance(service, str):
            raise TypeError("Service must be a string.")

        service_name = service.strip().upper()

        if service_name == "SSH" and payload.strip() == b"SSH_LOGIN_SUCCESS":
            return "LOGIN_SUCCESS"

        if service_name != "FTP":
            return "NO_MATCH"

        return self.honeytoken_manager.process_ftp_command(
            source_ip=source_ip,
            connection_id=connection_id,
            payload=payload,
        )

    def close_honeytoken_session(
        self,
        source_ip: str,
        connection_id: str,
    ) -> None:
        self.honeytoken_manager.close_session(
            source_ip=source_ip,
            connection_id=connection_id,
        )
