"""Aggregate and sanitize SQLite telemetry for AI analysis and alerting."""

from collections import Counter, defaultdict
from typing import Any

from storage.database import Database

CRITICAL_RULES = {"COMMAND_INJECTION"}
MAX_SAMPLE_PAYLOADS_PER_IP = 5
MAX_PAYLOAD_CHARS = 240


def _decode_payload(raw_payload: Any) -> str:
    """Convert raw BLOB/str payload into a compact, single-line preview."""
    if raw_payload is None:
        return ""
    if isinstance(raw_payload, bytes):
        text = raw_payload.decode("utf-8", errors="replace")
    else:
        text = str(raw_payload)
    text = " ".join(text.split())
    if len(text) > MAX_PAYLOAD_CHARS:
        return text[:MAX_PAYLOAD_CHARS] + "..."
    return text


class TelemetryAggregator:
    """Summarize raw telemetry rows into compact per-IP profiles."""

    def __init__(self, database: Database):
        self.database = database

    def collect_since(self, since_iso: str) -> dict[str, Any]:
        """Collect and aggregate events, detections, responses, and states since `since_iso`."""
        events = self.database.fetch_events_since(since_iso)
        detections = self.database.fetch_detections_since(since_iso)
        responses = self.database.fetch_responses_since(since_iso)
        states = {s["attacker_id"]: s for s in self.database.fetch_attacker_states()}

        if not events and not detections and not responses:
            return {
                "has_activity": False,
                "window_start": since_iso or "beginning",
                "window_end": since_iso or "",
                "total_events": 0,
                "total_detections": 0,
                "urgent_ips": [],
                "attackers": [],
            }

        timestamps = [
            row["timestamp"]
            for row in (*events, *detections, *responses)
            if row.get("timestamp")
        ]
        window_start = since_iso or (min(timestamps) if timestamps else "")
        window_end = max(timestamps) if timestamps else since_iso

        events_by_ip: dict[str, list[dict]] = defaultdict(list)
        for ev in events:
            events_by_ip[ev["source_ip"]].append(ev)

        detections_by_ip: dict[str, list[dict]] = defaultdict(list)
        for det in detections:
            detections_by_ip[det["source_ip"]].append(det)

        responses_by_ip: dict[str, list[dict]] = defaultdict(list)
        for resp in responses:
            responses_by_ip[resp["source_ip"]].append(resp)

        all_ips = sorted(set(events_by_ip) | set(detections_by_ip) | set(responses_by_ip))
        attackers = []
        urgent_ips = []

        for ip in all_ips:
            ip_events = events_by_ip[ip]
            ip_detections = detections_by_ip[ip]
            ip_responses = responses_by_ip[ip]
            state = states.get(ip, {})

            rule_counts = Counter(d["rule_name"] for d in ip_detections)
            severities = sorted({d.get("severity") or "UNKNOWN" for d in ip_detections})
            action_counts = Counter(r["action"] for r in ip_responses)
            ports = sorted({ev["destination_port"] for ev in ip_events})
            protocols = sorted({ev["protocol"] for ev in ip_events})

            # Deduplicate repetitive payloads (e.g., dirsearch) while keeping samples.
            seen_payloads: list[str] = []
            seen_set: set[str] = set()
            for ev in ip_events:
                preview = _decode_payload(ev.get("payload"))
                if preview and preview not in seen_set:
                    seen_set.add(preview)
                    seen_payloads.append(preview)
                if len(seen_payloads) >= MAX_SAMPLE_PAYLOADS_PER_IP:
                    break

            honeytoken_triggered = bool(state.get("honeytoken_triggered", False))
            has_critical_rule = bool(set(rule_counts) & CRITICAL_RULES)
            has_vulnerable_service = "VULNERABLE_SERVICE" in action_counts
            is_urgent = honeytoken_triggered or has_critical_rule or has_vulnerable_service
            if is_urgent:
                urgent_ips.append(ip)

            attackers.append({
                "source_ip": ip,
                "event_count": len(ip_events),
                "unique_ports": ports,
                "protocols": protocols,
                "rule_counts": dict(rule_counts),
                "severities": severities,
                "action_counts": dict(action_counts),
                "honeytoken_triggered": honeytoken_triggered,
                "is_urgent": is_urgent,
                "sample_payloads": seen_payloads,
            })

        return {
            "has_activity": True,
            "window_start": window_start,
            "window_end": window_end,
            "total_events": len(events),
            "total_detections": len(detections),
            "urgent_ips": urgent_ips,
            "attackers": attackers,
        }
