from enum import Enum

from attacker.state import AttackerState

class AttackStage(Enum):
    UNKNOWN = "UNKNOWN"
    RECONNAISSANCE = "RECONNAISSANCE"
    INITIAL_ACCESS = "INITIAL_ACCESS"
    EXPLOITATION = "EXPLOITATION"
    POST_EXPLOITATION = "POST_EXPLOITATION"

EXPLOIT_BEHAVIORS = {
    "SQL_INJECTION",
    "XSS_ATTACK",
    "PATH_TRAVERSAL",
    "COMMAND_INJECTION",
}

def classify_stage(state: AttackerState) -> AttackStage:
    behaviors = {
        behavior.upper()
        for behavior in state.behaviors
    }

    # if state.honeytoken_triggered:
    #     return AttackStage.POST_EXPLOITATION

    # if behaviors & EXPLOIT_BEHAVIORS:
    #     return AttackStage.EXPLOITATION

    # if "BRUTE_FORCE" in behaviors:
    #     return AttackStage.INITIAL_ACCESS

    # if "PORT_SCAN" in behaviors:
    #     return AttackStage.RECONNAISSANCE

    # return AttackStage.UNKNOWN

    if state.honeytoken_triggered:
        state.current_stage = AttackStage.POST_EXPLOITATION.value
        return AttackStage.POST_EXPLOITATION

    if not state.behavior_history:
        return AttackStage(state.current_stage)

    latest_behavior = state.behavior_history[-1]["behavior"].upper()

    if latest_behavior in EXPLOIT_BEHAVIORS:
        state.current_stage = AttackStage.EXPLOITATION.value

    elif latest_behavior == "BRUTE_FORCE":
        state.current_stage = AttackStage.INITIAL_ACCESS.value

    elif latest_behavior == "PORT_SCAN":
        state.current_stage = AttackStage.RECONNAISSANCE.value

    return AttackStage(state.current_stage)