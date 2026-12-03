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

# def classify_stage(state: AttackerState) -> AttackStage:
#     behaviors = {
#         behavior.upper()
#         for behavior in state.behaviors
#     }

#     # if state.honeytoken_triggered:
#     #     return AttackStage.POST_EXPLOITATION

#     # if behaviors & EXPLOIT_BEHAVIORS:
#     #     return AttackStage.EXPLOITATION

#     # if "BRUTE_FORCE" in behaviors:
#     #     return AttackStage.INITIAL_ACCESS

#     # if "PORT_SCAN" in behaviors:
#     #     return AttackStage.RECONNAISSANCE

#     # return AttackStage.UNKNOWN

#     if state.honeytoken_triggered:
#         state.current_stage = AttackStage.POST_EXPLOITATION.value
#         return AttackStage.POST_EXPLOITATION

#     # Ưu tiên hành vi có ý nghĩa phân loại stage cao hơn
#     behaviors = {
#         item["behavior"].upper()
#         for item in state.behavior_history
#     }

#     if behaviors & EXPLOIT_BEHAVIORS:
#         state.current_stage = AttackStage.EXPLOITATION.value

#     elif "BRUTE_FORCE" in behaviors:
#         state.current_stage = AttackStage.INITIAL_ACCESS.value

#     elif "PORT_SCAN" in behaviors:
#         state.current_stage = AttackStage.RECONNAISSANCE.value

#     return AttackStage(state.current_stage)
def classify_stage(
    state: AttackerState,
    connection_id: str,
    timestamp=None,
) -> AttackStage:

    # Honeytoken chỉ ảnh hưởng đến request vừa kích hoạt nó
    if (
        state.honeytoken_triggered_at is not None
        and state.honeytoken_triggered_at == timestamp
    ):
        state.current_stage = AttackStage.POST_EXPLOITATION.value
        return AttackStage.POST_EXPLOITATION

    # Chỉ lấy hành vi thuộc request hiện tại
    behaviors = {
        item["behavior"].upper()
        for item in state.behavior_history
        if item.get("connection_id") == connection_id
    }

    if behaviors & EXPLOIT_BEHAVIORS:
        stage = AttackStage.EXPLOITATION

    elif "BRUTE_FORCE" in behaviors:
        stage = AttackStage.INITIAL_ACCESS

    elif "PORT_SCAN" in behaviors:
        stage = AttackStage.RECONNAISSANCE

    else:
        stage = AttackStage.UNKNOWN

    state.current_stage = stage.value
    return stage