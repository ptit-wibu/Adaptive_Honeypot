
import random
from typing import Optional

from adaptive.action import AdaptiveAction
from attacker.stage import AttackStage
from attacker.state import AttackerState


class QLearning:
    ACTIONS = [
        AdaptiveAction.NORMAL,
        AdaptiveAction.TEMPORARY_BANNER,
        AdaptiveAction.GUIDED_RESPONSE,
    ]

    def __init__(
        self,
        alpha: float = 0.1,
        gamma: float = 0.9,
        epsilon: float = 0.2,
        min_epsilon: float = 0.05,
        epsilon_decay: float = 0.995,
        seed: Optional[int] = None
    ):
        if not 0 < alpha <= 1:
            raise ValueError("alpha must be in (0, 1]")

        if not 0 <= gamma <= 1:
            raise ValueError("gamma must be in [0, 1]")

        if not 0 <= min_epsilon <= epsilon <= 1:
            raise ValueError("Invalid epsilon values")

        if not 0 < epsilon_decay <= 1:
            raise ValueError("epsilon_decay must be in (0, 1]")

        self.alpha = alpha
        self.gamma = gamma
        self.epsilon = epsilon
        self.min_epsilon = min_epsilon
        self.epsilon_decay = epsilon_decay

        self.random = random.Random(seed)

        # State -> Action -> Q-value
        self.q_table = {}

    @staticmethod
    def encode_state(
        stage: AttackStage,
        attacker_state: AttackerState
    ) -> tuple:

        if not isinstance(stage, AttackStage):
            raise TypeError("stage must be AttackStage")

        if not isinstance(attacker_state, AttackerState):
            raise TypeError("attacker_state must be AttackerState")

        # Hành vi gần nhất được phát hiện
        behavior = "OTHER"

        if attacker_state.behavior_history:
            behavior = attacker_state.behavior_history[-1]["behavior"]

        # Phân cấp số lần kết nối
        count = attacker_state.interaction_count

        if count <= 2:
            interaction_level = "LOW"
        elif count <= 5:
            interaction_level = "MEDIUM"
        else:
            interaction_level = "HIGH"

        return (
            stage.name,
            behavior,
            interaction_level
        )

    def _initialize_state(self, state: tuple):
        if state not in self.q_table:
            self.q_table[state] = {
                action: 0.0
                for action in self.ACTIONS
            }

    def select_action(self, state: tuple) -> Optional[AdaptiveAction]:
        if not isinstance(state, tuple) or len(state) != 3:
            return None

        self._initialize_state(state)

        # Exploration: thử hành động ngẫu nhiên
        if self.random.random() < self.epsilon:
            return self.random.choice(self.ACTIONS)

        # Exploitation: chọn hành động có Q-value cao nhất
        q_values = self.q_table[state]

        max_value = max(q_values.values())

        best_actions = [
            action
            for action, value in q_values.items()
            if value == max_value
        ]

        return self.random.choice(best_actions)

    def update(
        self,
        state: tuple,
        action: AdaptiveAction,
        reward: float,
        next_state: Optional[tuple]
    ) -> float:

        if not isinstance(state, tuple) or len(state) != 3:
            raise ValueError("Invalid state")

        if action not in self.ACTIONS:
            raise ValueError("Invalid action")

        self._initialize_state(state)

        if next_state is None:
            max_next_q = 0.0
        else:
            if not isinstance(next_state, tuple) or len(next_state) != 3:
                raise ValueError("Invalid next_state")

            self._initialize_state(next_state)

            max_next_q = max(
                self.q_table[next_state].values()
            )

        old_q = self.q_table[state][action]

        new_q = old_q + self.alpha * (
            reward + self.gamma * max_next_q - old_q
        )

        self.q_table[state][action] = new_q

        # Giảm xác suất exploration theo thời gian
        self.epsilon = max(
            self.min_epsilon,
            self.epsilon * self.epsilon_decay
        )

        return new_q

    def print_q_table(self):
        print("\n========== Q-LEARNING TABLE ==========")

        if not self.q_table:
            print("Q-table is empty.")
            return

        for state, actions in self.q_table.items():
            print(f"\nState: {state}")

            for action, value in actions.items():
                print(f"  {action.value:<25} Q-value: {value:.4f}")

        print("\n======================================")