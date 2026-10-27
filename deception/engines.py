from dataclasses import dataclass, field
from typing import Any, Optional
import time
import random

from adaptive.action import AdaptiveAction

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
    def __init__(self, slow_response_delay_ms: int = 1000) -> None:
        self.banner_provider = BannerProvider()
        self.service_simulator = ServiceSimulator()
        if(
            not isinstance(slow_response_delay_ms, int)
            or isinstance(slow_response_delay_ms, bool)
            or slow_response_delay_ms < 0
        ):
            raise ValueError("Slow response must be a non-negative integer")

        self.slow_response_delay_ms = slow_response_delay_ms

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
                delay_ms=self.slow_response_delay_ms,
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
                metadata={"simulation_only": True}
        )

        if action == AdaptiveAction.HONEYTOKEN_DECEPTION:
            return DeceptionInstruction(
                action=action,
                response_type="HONEYTOKEN_DECEPTION",
        )

        raise ValueError(f"Unsupported Action {action}")

    
    def build_response(
        self,
        instruction: DeceptionInstruction,
        source_ip: str,
        service: str,
        payload: bytes = b"",
        evidences: Optional[list[DetectionEvidence]] = None,
    ) -> Optional[bytes]:

        if not isinstance(instruction, DeceptionInstruction):
            raise TypeError("Instruction must be a DeceptionInstruction")

        if not isinstance(source_ip, str) or not source_ip.strip():
            raise ValueError("Source IP must be a non-empty string.")

        if not isinstance(service, str) or not service.strip():
            raise ValueError("Service must be a non-empty string.")

        if not isinstance(payload, bytes):
            raise TypeError("Payload must be bytes.")

        service = service.strip().upper()
        action = instruction.action

        if action == AdaptiveAction.SLOW_RESPONSE:
            if instruction.delay_ms > 0:
                time.sleep(instruction.delay_ms / 1000)

            action = AdaptiveAction.NORMAL

        if action == AdaptiveAction.MISLEADING_BANNER:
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

        if action == AdaptiveAction.NORMAL:
            if service == "HTTP":
                body = b"Service unavailable."
                return (
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Type: text/plain; charset=utf-8\r\n"
                    + f"Content-Length: {len(body)}\r\n".encode("ascii")
                    + b"Connection: close\r\n\r\n"
                    + body
                )

            if service == "FTP":
                command = payload.strip().upper()

                if command.startswith(b"USER "):
                    return b"530 Login unavailable\r\n"

                if command.startswith(b"PASS "):
                    return b"530 Login incorrect\r\n"

                return b"502 Command not implemented\r\n"

            if service == "SSH":
                # Trien khai ssh sau
                return None

            return None

        if action == AdaptiveAction.HONEYTOKEN_DECEPTION:
            return None

        raise ValueError(f"Unsupported action: {action}")
