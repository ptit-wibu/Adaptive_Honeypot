from adaptive.action import AdaptiveAction
from attacker.stage import AttackStage

class RuleBasedPolicy:
    STAGE_ACTION: dict[AttackStage, AdaptiveAction] = {
        AttackStage.UNKNOWN: AdaptiveAction.NORMAL,
        AttackStage.INITIAL_ACCESS: AdaptiveAction.MISLEADING_BANNER,
        AttackStage.RECONNAISSANCE: AdaptiveAction.SLOW_RESPONSE,
        AttackStage.EXPLOITATION: AdaptiveAction.VULNERABLE_SERVICE,
        AttackStage.POST_EXPLOITATION: AdaptiveAction.HONEYTOKEN_DECEPTION
    }

    def select(self, stage:AttackStage) -> AdaptiveAction:
        #kiểm tra có thuộc lớp nào không
        if not isinstance(stage, AttackStage):
            raise TypeError("Stage must be an AttackStage!!!")

        #return self.STAGE_ACTION.get(stage)
        return self.STAGE_ACTION[stage]