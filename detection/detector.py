from detection.rules import (
    AttackerHistory,
    BaseRule,
    PortScanRule,
    RuleSeverity,
    FloodAttackRule,
    BruteForceRule,
    DetectionEvidence,
    SQLInjectionRule,
    XSSAttackRule,
    PathTraversalRule,
    CommandInjectionRule,
    AttackToolFingerprintRule,
    GhostPortRule,
    BenignBotCrawlerRule,
    PayloadAnomalyRule,
)
from collections import defaultdict
#defaultdict duoc su dung de tao ra 
#mot dictionary mac dinh voi gia tri la mot doi tuong moi cua AttackerHistory 
# khi truy cap vao mot key chua ton tai trong dictionary. 
# Khi truy cap vao mot key moi, 
# defaultdict se tu dong tao ra mot doi tuong AttackerHistory va gan no cho key do.
from network.events import NetworkEvent

class RuleEngine:
    def __init__(
        self,
        rules: list[BaseRule] | None = None,
        ghost_ports: set[int] | None = None,
    ):
        # Lưu trữ state lịch sử tấn công theo source_ip
        # Tự động khởi tạo AttackerHistory() mới khi truy cập IP chưa tồn tại
        self.histories: defaultdict[str, AttackerHistory] = defaultdict(AttackerHistory)
        self.ghost_ports: set[int] = (
            ghost_ports if ghost_ports is not None else set()
        )

        #Sử dụng check `is not None` để tôn trọng trường hợp user chủ động truyền rules=[]
        if rules is None:
            self.rules = [
                PortScanRule(),
                FloodAttackRule(),
                BruteForceRule(),
                SQLInjectionRule(),
                XSSAttackRule(),
                PathTraversalRule(),
                CommandInjectionRule(),
                AttackToolFingerprintRule(),
                GhostPortRule(self.ghost_ports),
                BenignBotCrawlerRule(),
                PayloadAnomalyRule(),
            ]
        else:
            self.rules = rules

    def _get_history(self, attacker_ip: str) -> AttackerHistory:
        return self.histories[attacker_ip]


    def _update_history(
            self,
            event: NetworkEvent,
            history: AttackerHistory    
        ) -> None:

        if event.payload == b"":
            history.port_events.append((event.timestamp, event.destination_port))
            history.connection_events.append((event.timestamp, event.connection_id))


    def process_auth_attempt(
        self,
        event: NetworkEvent,
        service: str,
        success: bool,
    ) -> list[DetectionEvidence]:
        """Record one confirmed authentication result and evaluate brute force."""
        history = self._get_history(event.source_ip)
        evidences: list[DetectionEvidence] = []

        for rule in self.rules:
            if isinstance(rule, BruteForceRule):
                evidence = rule.evaluate_auth_attempt(
                    event=event,
                    history=history,
                    service=service,
                    success=success,
                )
                if evidence is not None:
                    evidences.append(evidence)

        return evidences

    def process_event(
        self,
        event: NetworkEvent
    ) -> list[DetectionEvidence]:

        history = self._get_history(event.source_ip)
        self._update_history(event, history)
        evidences: list[DetectionEvidence] = []
        for rule in self.rules:
            evidence = rule.evaluate(event, history)
            if evidence is not None:
                evidences.append(evidence)

        return evidences