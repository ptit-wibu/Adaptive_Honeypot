import threading
from typing import Dict, Optional

from attacker.stage import AttackStage, StageClassifier
from attacker.state import AttackerState
from detection.detector import DetectionResult
from network.events import NetworkEvent


class AttackerTracker:
    """Bộ theo dõi trung tâm quản lý danh bạ AttackerState cho từng attacker_id.
    Đảm bảo an toàn đa luồng (thread-safe) và cô lập hoàn toàn giữa các attacker.
    """

    def __init__(self) -> None:
        self.states: Dict[str, AttackerState] = {}
        self.lock = threading.Lock()

    def get_or_create_state(self, attacker_id: str) -> AttackerState:
        """Lấy hoặc khởi tạo AttackerState mới cho attacker_id."""
        with self.lock:
            if attacker_id not in self.states:
                self.states[attacker_id] = AttackerState(attacker_id=attacker_id)
            return self.states[attacker_id]

    def get_state(self, attacker_id: str) -> Optional[AttackerState]:
        """Lấy AttackerState của attacker_id nếu tồn tại."""
        with self.lock:
            return self.states.get(attacker_id)

    def update(
        self,
        detection_result: Optional[DetectionResult] = None,
        event: Optional[NetworkEvent] = None,
    ) -> AttackerState:
        """Cập nhật trạng thái của attacker từ DetectionResult và/hoặc NetworkEvent.
        Đồng thời tự động kích hoạt StageClassifier để suy luận và cập nhật giai đoạn tấn công.
        """
        attacker_id = None
        if detection_result is not None:
            attacker_id = detection_result.attacker_id
        elif event is not None:
            attacker_id = event.source_ip

        if not attacker_id:
            raise ValueError("Không thể xác định attacker_id từ detection_result hoặc event")

        with self.lock:
            if attacker_id not in self.states:
                self.states[attacker_id] = AttackerState(attacker_id=attacker_id)
            state = self.states[attacker_id]

            # Cập nhật thông số mạng và vi phạm
            state.update(detection_result=detection_result, event=event)

            # Suy luận stage mới
            new_stage = StageClassifier.classify(state)
            if new_stage != state.current.stage:
                state.transition_stage(
                    new_stage=new_stage,
                    new_action=state.current.action,
                    trigger_behavior=state.current.last_behavior,
                    connection_id=state.current.last_connection_id,
                )

            return state

    def get_all_states(self) -> Dict[str, AttackerState]:
        """Lấy bản sao từ điển tất cả AttackerState hiện tại."""
        with self.lock:
            return dict(self.states)

    def clear(self, attacker_id: Optional[str] = None) -> None:
        """Xóa trạng thái của một attacker cụ thể hoặc toàn bộ (dùng cho test/reset)."""
        with self.lock:
            if attacker_id is not None:
                self.states.pop(attacker_id, None)
            else:
                self.states.clear()
