from dataclasses import dataclass

from adaptive.action import AdaptiveAction
from attacker.state import AttackerState


@dataclass
class AttackerSnapshot:
    interaction_count: int
    behaviors: set[str]
    honeytoken_triggered: bool

    @classmethod
    def from_state(cls, state: AttackerState):
        return cls(
            interaction_count=state.interaction_count,
            behaviors=set(state.behaviors),
            honeytoken_triggered=state.honeytoken_triggered
        )


class RewardCalculator:
    def __init__(
        self,
        interaction_reward: float = 2.0,
        new_behavior_reward: float = 3.0,
        honeytoken_reward: float = 5.0,
        action_failure_penalty: float = -5.0
    ):
        self.interaction_reward = interaction_reward
        self.new_behavior_reward = new_behavior_reward
        self.honeytoken_reward = honeytoken_reward
        self.action_failure_penalty = action_failure_penalty

    def calculate_reward(
        self,
        previous_state: AttackerSnapshot,
        action: AdaptiveAction,
        next_state: AttackerSnapshot,
        action_success: bool | None = None
    ) -> float:

        if not isinstance(previous_state, AttackerSnapshot):
            raise TypeError("previous_state must be AttackerSnapshot")

        if not isinstance(next_state, AttackerSnapshot):
            raise TypeError("next_state must be AttackerSnapshot")

        if not isinstance(action, AdaptiveAction):
            raise TypeError("action must be AdaptiveAction")

        # Chỉ phạt khi có bằng chứng action thất bại
        if action_success is False:
            return self.action_failure_penalty

        reward = 0.0

        # Attacker tiếp tục tạo kết nối mới
        if next_state.interaction_count > previous_state.interaction_count:
            reward += self.interaction_reward

        # Phát hiện hành vi mới
        new_behaviors = next_state.behaviors - previous_state.behaviors

        if new_behaviors:
            reward += self.new_behavior_reward

        # Attacker kích hoạt honeytoken lần đầu
        if (
            not previous_state.honeytoken_triggered
            and next_state.honeytoken_triggered
        ):
            reward += self.honeytoken_reward

        return reward