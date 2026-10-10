from enum import Enum
from typing import TYPE_CHECKING, Dict

if TYPE_CHECKING:
    from attacker.state import AttackerState


class AttackStage(str, Enum):
    """Giai đoạn tấn công theo Cyber Kill Chain thu gọn trong Honeypot."""
    UNKNOWN = "UNKNOWN"
    RECONNAISSANCE = "RECONNAISSANCE"
    INITIAL_ACCESS = "INITIAL_ACCESS"
    EXPLOITATION = "EXPLOITATION"
    POST_EXPLOITATION = "POST_EXPLOITATION"


# Thứ tự ưu tiên để đảm bảo tính monotonic (không thụt lùi giai đoạn)
STAGE_HIERARCHY: Dict[AttackStage, int] = {
    AttackStage.UNKNOWN: 0,
    AttackStage.RECONNAISSANCE: 1,
    AttackStage.INITIAL_ACCESS: 2,
    AttackStage.EXPLOITATION: 3,
    AttackStage.POST_EXPLOITATION: 4,
}


class StageClassifier:
    """Bộ phân loại và suy luận giai đoạn tấn công dựa trên AttackerState tích lũy."""

    @staticmethod
    def classify(state: "AttackerState") -> AttackStage:
        """Suy luận giai đoạn tấn công từ lịch sử tích lũy và đảm bảo tính monotonic.

        Luật phân loại:
        - Có tương tác honeytoken -> POST_EXPLOITATION
        - Có hành vi khai thác (exploit/injection/path traversal...) -> EXPLOITATION
        - Có hành vi dò mật khẩu (brute-force) -> INITIAL_ACCESS
        - Có quét cổng, chạm ghost port, tool scanning, flood hoặc gõ >= 3 cổng khác nhau -> RECONNAISSANCE
        - Bot lành tính hoặc mặc định ban đầu -> UNKNOWN
        """
        history = state.history

        inferred = AttackStage.UNKNOWN
        if history.honeytoken_hits > 0:
            inferred = AttackStage.POST_EXPLOITATION
        elif history.exploit_count > 0:
            inferred = AttackStage.EXPLOITATION
        elif history.brute_force_count > 0:
            inferred = AttackStage.INITIAL_ACCESS
        elif (
            history.scan_count > 0
            or history.ghost_port_hits > 0
            or history.flood_count > 0
            or len(history.unique_ports) >= 3
        ):
            inferred = AttackStage.RECONNAISSANCE

        current_rank = STAGE_HIERARCHY.get(state.current.stage, 0)
        inferred_rank = STAGE_HIERARCHY.get(inferred, 0)

        # Tính monotonic: chỉ tiến lên, không thụt lùi
        if inferred_rank > current_rank:
            return inferred
        return state.current.stage
