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
    "CROSS_LAYER_HONEYTOKEN_USED",
    "SENSITIVE_FILE_ACCESS",
}

def classify_stage(state: AttackerState) -> AttackStage:
    behaviors = {
        behavior.upper()
        for behavior in state.behaviors
    }

    if state.honeytoken_triggered or "DATA_EXFILTRATION" in behaviors:
        return AttackStage.POST_EXPLOITATION

    if behaviors & EXPLOIT_BEHAVIORS:
        return AttackStage.EXPLOITATION

    if "BRUTE_FORCE" in behaviors:
        return AttackStage.INITIAL_ACCESS

    if "PORT_SCAN" in behaviors or "WEB_RECONNAISSANCE" in behaviors or "FILE_DISCOVERY" in behaviors:
        return AttackStage.RECONNAISSANCE

    return AttackStage.UNKNOWN
