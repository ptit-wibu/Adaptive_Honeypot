from datetime import datetime

from attacker.state import AttackerState
from detection.rules import DetectionEvidence
from network.events import NetworkEvent


class AttackerTracker:
    def __init__(self) -> None:
        self.attackers: dict[str, AttackerState] = {}

    def get_or_create(
        self,
        attacker_id: str,
        timestamp: datetime | None = None,
    ) -> AttackerState:
        
        #if attacker_id not in self.attackers:
           # self.attackers[attacker_id] = AttackerState(attacker_id=attacker_id)
       
        attacker_state = self.attackers.get(attacker_id)

        if attacker_state is None:
            if timestamp is None:
                attacker_state = AttackerState(attacker_id=attacker_id)
            else:
                attacker_state = AttackerState(attacker_id=attacker_id, first_seen=timestamp, last_seen=timestamp)
            
            self.attackers[attacker_id] = attacker_state
        
        return attacker_state

    def get_state(self, attacker_id: str) -> AttackerState | None:
        return self.attackers.get(attacker_id)

    def update_from_event(
        self, 
        event:NetworkEvent
        ) -> AttackerState:

        attacker_id = event.source_ip

        attacker_state = self.get_or_create(attacker_id, event.timestamp)

        #first_seen là thời điểm sớm nhất
        if event.timestamp < attacker_state.first_seen:
            attacker_state.first_seen = event.timestamp

        #last_seen là thời điểm muộn nhất
        if attacker_state.last_seen is None or event.timestamp > attacker_state.last_seen:
            attacker_state.last_seen = event.timestamp

        attacker_state.unique_ports.add(event.destination_port)

        if event.connection_id not in attacker_state.seen_connection_ids:
            attacker_state.connection_count += 1
            attacker_state.interaction_count += 1
            attacker_state.seen_connection_ids.add(event.connection_id)

        return attacker_state

    def update_from_detection(
        self,
        evidence: DetectionEvidence,
    ) -> AttackerState:

        attacker_id = evidence.source_ip

        #state = self.get_or_create(attacker_id, evidence.timestamp)

        attacker_state = self.get_or_create(attacker_id, evidence.timestamp)

        #first_seen là thời điểm sớm nhất
        if evidence.timestamp < attacker_state.first_seen:
            attacker_state.first_seen = evidence.timestamp

        #last_seen là thời điểm muộn nhất
        if attacker_state.last_seen is None or evidence.timestamp > attacker_state.last_seen:
            attacker_state.last_seen = evidence.timestamp

        behavior = evidence.rule_name.upper()
        # A response may be reported by multiple pipeline steps. Count the
        # scenario outcome once per request/resource, without duplicating the
        # exploit counter if that request already produced an injection rule.
        prior_same_request = [
            item for item in attacker_state.behavior_history
            if evidence.connection_id and item["connection_id"] == evidence.connection_id
        ]
        if behavior == "DATA_EXFILTRATION" and any(
            item["behavior"] == behavior
            and item["details"].get("scenario_id") == evidence.details.get("scenario_id")
            and item["details"].get("resource") == evidence.details.get("resource")
            for item in prior_same_request
        ):
            return attacker_state
        attacker_state.behaviors.add(behavior)

        attacker_state.behavior_history.append({
            "timestamp": evidence.timestamp,
            "behavior": behavior,
            "connection_id": evidence.connection_id,
            "severity": evidence.severity.name,
            "details": evidence.details.copy()
        })

        if behavior in ("PORT_SCAN", "WEB_RECONNAISSANCE"):
            attacker_state.scan_count += 1

        elif behavior == "BRUTE_FORCE":
            attacker_state.brute_force_count += 1

        elif behavior in ("SQL_INJECTION", "XSS_ATTACK", "PATH_TRAVERSAL", "COMMAND_INJECTION", "CROSS_LAYER_HONEYTOKEN_USED"):
            attacker_state.exploit_count += 1

        elif behavior == "DATA_EXFILTRATION" and not any(
            item["behavior"] in {"SQL_INJECTION", "XSS_ATTACK", "PATH_TRAVERSAL", "COMMAND_INJECTION", "CROSS_LAYER_HONEYTOKEN_USED", "DATA_EXFILTRATION"}
            for item in prior_same_request
        ):
            attacker_state.exploit_count += 1

        return attacker_state

    def mark_honeytoken_triggered(
        self,
        attacker_id: str,
        timestamp: datetime | None = None,
    ) -> AttackerState:
        state = self.get_or_create(attacker_id, timestamp)
        state.honeytoken_triggered = True
        if timestamp is not None:
            if state.last_seen is None or timestamp > state.last_seen:
                state.last_seen = timestamp
        return state
