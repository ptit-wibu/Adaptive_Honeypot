from dataclasses import dataclass, field
from typing import Any

from adaptive.action import AdaptiveAction

@dataclass
class DeceptionInstruction:
    action: AdaptiveAction
    response_type: str
    delay_ms: int = 0
    metadata: dict[str, Any] = field(default_factory=dict)

class DeceptionEngine:
    def __init__(self, slow_response_delay_ms: int = 1000) -> None:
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