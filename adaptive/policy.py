from adaptive.action import AdaptiveAction
from adaptive.reward import AttackerSnapshot, RewardCalculator
from attacker.stage import AttackStage
from attacker.state import AttackerState
from config.settings import settings

class RuleBasePolicy:
    STAGE_ACTION: dict[AttackStage, AdaptiveAction] = {
        #AttackStage.UNKNOWN: AdaptiveAction.NORMAL,
        AttackStage.INITIAL_ACCESS: AdaptiveAction.MISLEADING_BANNER,
        AttackStage.RECONNAISSANCE: AdaptiveAction.SLOW_RESPONSE,
        AttackStage.EXPLOITATION: AdaptiveAction.HONEYTOKEN_DECEPTION,
        AttackStage.POST_EXPLOITATION: AdaptiveAction.VULNERABLE_SERVICE
    }

    # def select(self, stage:AttackStage) -> AdaptiveAction:
    #     #kiểm tra có thuộc lớp nào không
    #     if not isinstance(stage, AttackStage):
    #         raise TypeError("Stage must be an AttackStage!!!")

    #     #return self.STAGE_ACTION.get(stage)
    #     return self.STAGE_ACTION[stage]

    def __init__(self, q_learning=None, reward_calculator=None):
        self.q_learning = q_learning
        self.reward_calculator = reward_calculator or RewardCalculator()

        # Pending experience được quản lý riêng theo attacker_id
        self.pending_experiences = {}

    def select_rule(self, stage: AttackStage):
        if not isinstance(stage, AttackStage):
            raise TypeError("Stage must be an AttackStage")

        return self.STAGE_ACTION.get(stage)

    def _update_pending_experience(
        self,
        stage: AttackStage,
        state: AttackerState
    ):
        attacker_id = state.attacker_id

        pending = self.pending_experiences.pop(attacker_id, None)

        if pending is None:
            return

        next_q_state = self.q_learning.encode_state(stage, state)
        next_snapshot = AttackerSnapshot.from_state(state)

        reward = self.reward_calculator.calculate_reward(
            previous_state=pending["snapshot"],
            action=pending["action"],
            next_state=next_snapshot,
            action_success=pending["action_success"]
        )

        self.q_learning.update(
            state=pending["state"],
            action=pending["action"],
            reward=reward,
            next_state=next_q_state
        )
        print(f"[Q-LEARNING UPDATE] attacker={attacker_id}, stage={stage.name}")
        self.q_learning.print_q_table()  # In bảng Q-table sau khi cập nhật

    def _store_experience(
        self,
        state: AttackerState,
        q_state: tuple,
        action: AdaptiveAction
    ):
        self.pending_experiences[state.attacker_id] = {
            "state": q_state,
            "action": action,
            "snapshot": AttackerSnapshot.from_state(state),
            "action_success": None
        }

    def select(
        self,
        stage: AttackStage,
        state: AttackerState,
        store_experience: bool = True
    ) -> AdaptiveAction:

        if not isinstance(stage, AttackStage):
            raise TypeError("Stage must be an AttackStage")

        if not isinstance(state, AttackerState):
            raise TypeError("State must be an AttackerState")

        # 1. Q-Learning OFF: xóa trải nghiệm đang chờ
        if (
            not settings.adaptive.enable_q_learning
            or self.q_learning is None
        ):
            self.pending_experiences.pop(state.attacker_id, None)

            # Rule-Based vẫn hoạt động bình thường
            rule_action = self.select_rule(stage)

            return rule_action if rule_action is not None else AdaptiveAction.NORMAL

        # 2. Cập nhật trải nghiệm Q-Learning trước đó
        self._update_pending_experience(stage, state)

        # 3. Ưu tiên Rule-Based
        rule_action = self.select_rule(stage)

        if rule_action is not None:
            return rule_action

        # 4. Không có detection thì NORMAL
        # if not state.behavior_history:
        #     return AdaptiveAction.NORMAL

        # 5. Không học từ benign crawler
        latest_behavior = (
            state.behavior_history[-1].get("behavior")
            if state.behavior_history
            else "OTHER"
        )

        if latest_behavior == "BENIGN_BOT_CRAWLER":
            return AdaptiveAction.NORMAL

        # 6. Q-Learning lựa chọn action
        q_state = self.q_learning.encode_state(stage, state)
        action = self.q_learning.select_action(q_state)

        if action is None:
            return AdaptiveAction.NORMAL

        # 7. Chỉ lưu action được Q-Learning lựa chọn
        if store_experience:
            self._store_experience(
                state=state,
                q_state=q_state,
                action=action
            )
        return action

    def update_action_result(
        self,
        attacker_id: str,
        action: AdaptiveAction,
        success: bool | None
    ) -> None:
        pending = self.pending_experiences.get(attacker_id)

        if pending is not None and pending["action"] == action:
            pending["action_success"] = success

