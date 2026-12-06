
import sqlite3
import json

from pathlib import Path
from datetime import datetime
from typing import Any

from network.events import NetworkEvent
from detection.rules import DetectionEvidence
from attacker.state import AttackerState
from adaptive.action import AdaptiveAction
from contextlib import contextmanager

class Database:
    def __init__(self, db_path: str = "data/honeypot.db"):
        self.db_path = db_path

        Path(db_path).parent.mkdir(parents=True, exist_ok=True)

        self.initialize()

    @contextmanager
    def _connect(self):
        conn = sqlite3.connect(
            self.db_path,
            timeout=30
        )
        conn.row_factory = sqlite3.Row

        try:
            conn.execute("PRAGMA busy_timeout = 30000")

            yield conn
            conn.commit()

        except Exception:
            conn.rollback()
            raise

        finally:
            conn.close()

    @staticmethod
    def _serialize_datetime(value: datetime | None):
        if value is None:
            return None
        return value.isoformat()

    @staticmethod
    def _serialize_json(value: Any):
        return json.dumps(value, ensure_ascii=False, default=str)

    def initialize(self):
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = NORMAL")

            conn.executescript("""
                CREATE TABLE IF NOT EXISTS network_events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    source_port INTEGER NOT NULL,
                    destination_port INTEGER NOT NULL,
                    protocol TEXT NOT NULL,
                    payload BLOB,
                    connection_id TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_events_source_ip
                ON network_events(source_ip);

                CREATE INDEX IF NOT EXISTS idx_events_timestamp
                ON network_events(timestamp);

                CREATE TABLE IF NOT EXISTS detection_results (
                    detection_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    rule_name TEXT NOT NULL,
                    severity TEXT,
                    source_ip TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    connection_id TEXT NOT NULL,
                    details TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_detection_source_ip
                ON detection_results(source_ip);

                CREATE INDEX IF NOT EXISTS idx_detection_connection
                ON detection_results(connection_id);

                CREATE TABLE IF NOT EXISTS attacker_states (
                    attacker_id TEXT PRIMARY KEY,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT,
                    connection_count INTEGER NOT NULL,
                    unique_ports TEXT,
                    behaviors TEXT,
                    behavior_history TEXT,
                    scan_count INTEGER NOT NULL,
                    brute_force_count INTEGER NOT NULL,
                    exploit_count INTEGER NOT NULL,
                    interaction_count INTEGER NOT NULL,
                    honeytoken_triggered INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS adaptive_responses (
                    response_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source_ip TEXT NOT NULL,
                    connection_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    timestamp TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_responses_source_ip
                ON adaptive_responses(source_ip);

                CREATE TABLE IF NOT EXISTS report_checkpoints (
                    checkpoint_key TEXT PRIMARY KEY,
                    last_timestamp TEXT NOT NULL
                );
            """)

    def save_network_event(self, event: NetworkEvent) -> int:
        with self._connect() as conn:
            cursor = conn.execute("""
                INSERT INTO network_events (
                    timestamp, source_ip, source_port,
                    destination_port, protocol, payload, connection_id
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                self._serialize_datetime(event.timestamp),
                event.source_ip,
                event.source_port,
                event.destination_port,
                event.protocol,
                sqlite3.Binary(event.payload),
                event.connection_id
            ))

            return cursor.lastrowid

    def save_detection(self, evidence: DetectionEvidence) -> int:
        severity = (
            evidence.severity.value
            if evidence.severity is not None
            else None
        )

        with self._connect() as conn:
            cursor = conn.execute("""
                INSERT INTO detection_results (
                    rule_name, severity, source_ip,
                    timestamp, connection_id, details
                )
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                evidence.rule_name,
                severity,
                evidence.source_ip,
                self._serialize_datetime(evidence.timestamp),
                evidence.connection_id,
                self._serialize_json(evidence.details)
            ))

            return cursor.lastrowid

    def save_attacker_state(self, state: AttackerState):
        with self._connect() as conn:
            conn.execute("""
                INSERT INTO attacker_states (
                    attacker_id, first_seen, last_seen,
                    connection_count, unique_ports, behaviors,
                    behavior_history, scan_count, brute_force_count,
                    exploit_count, interaction_count, honeytoken_triggered
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)

                ON CONFLICT(attacker_id) DO UPDATE SET
                    first_seen = excluded.first_seen,
                    last_seen = excluded.last_seen,
                    connection_count = excluded.connection_count,
                    unique_ports = excluded.unique_ports,
                    behaviors = excluded.behaviors,
                    behavior_history = excluded.behavior_history,
                    scan_count = excluded.scan_count,
                    brute_force_count = excluded.brute_force_count,
                    exploit_count = excluded.exploit_count,
                    interaction_count = excluded.interaction_count,
                    honeytoken_triggered = MAX(
                        attacker_states.honeytoken_triggered,
                        excluded.honeytoken_triggered
                    )
            """, (
                state.attacker_id,
                self._serialize_datetime(state.first_seen),
                self._serialize_datetime(state.last_seen),
                state.connection_count,
                self._serialize_json(sorted(state.unique_ports)),
                self._serialize_json(sorted(state.behaviors)),
                self._serialize_json(state.behavior_history),
                state.scan_count,
                state.brute_force_count,
                state.exploit_count,
                state.interaction_count,
                int(state.honeytoken_triggered)
            ))

    def save_adaptive_response(
        self,
        source_ip: str,
        connection_id: str,
        action: AdaptiveAction,
        timestamp: datetime
    ) -> int:
        with self._connect() as conn:
            cursor = conn.execute("""
                INSERT INTO adaptive_responses (
                    source_ip, connection_id, action, timestamp
                )
                VALUES (?, ?, ?, ?)
            """, (
                source_ip,
                connection_id,
                action.value,
                self._serialize_datetime(timestamp)
            ))

            return cursor.lastrowid

    def get_attacker_events(self, attacker_ip: str):
        with self._connect() as conn:
            rows = conn.execute("""
                SELECT * FROM network_events
                WHERE source_ip = ?
                ORDER BY timestamp ASC
            """, (attacker_ip,)).fetchall()

            return [dict(row) for row in rows]

    def get_attacker_detections(self, attacker_ip: str):
        with self._connect() as conn:
            rows = conn.execute("""
                SELECT * FROM detection_results
                WHERE source_ip = ?
                ORDER BY timestamp ASC
            """, (attacker_ip,)).fetchall()

            return [
                {
                    **dict(row),
                    "details": json.loads(row["details"])
                    if row["details"] else {}
                }
                for row in rows
            ]

    def get_attacker_state(self, attacker_ip: str):
        with self._connect() as conn:
            row = conn.execute("""
                SELECT * FROM attacker_states
                WHERE attacker_id = ?
            """, (attacker_ip,)).fetchone()

            if row is None:
                return None

            result = dict(row)

            for field in (
                "unique_ports",
                "behaviors",
                "behavior_history"
            ):
                result[field] = json.loads(result[field] or "[]")

            result["honeytoken_triggered"] = bool(
                result["honeytoken_triggered"]
            )

            return result

    def fetch_events_since(self, since_iso: str) -> list[dict]:
        """Return network events recorded strictly after `since_iso`."""
        with self._connect() as conn:
            rows = conn.execute("""
                SELECT * FROM network_events
                WHERE timestamp > ?
                ORDER BY timestamp ASC
            """, (since_iso,)).fetchall()
            return [dict(row) for row in rows]

    def fetch_detections_since(self, since_iso: str) -> list[dict]:
        """Return detection results recorded strictly after `since_iso`."""
        with self._connect() as conn:
            rows = conn.execute("""
                SELECT * FROM detection_results
                WHERE timestamp > ?
                ORDER BY timestamp ASC
            """, (since_iso,)).fetchall()
            return [
                {
                    **dict(row),
                    "details": json.loads(row["details"]) if row["details"] else {},
                }
                for row in rows
            ]

    def fetch_responses_since(self, since_iso: str) -> list[dict]:
        """Return adaptive responses recorded strictly after `since_iso`."""
        with self._connect() as conn:
            rows = conn.execute("""
                SELECT * FROM adaptive_responses
                WHERE timestamp > ?
                ORDER BY timestamp ASC
            """, (since_iso,)).fetchall()
            return [dict(row) for row in rows]

    def fetch_attacker_states(self) -> list[dict]:
        """Return all persisted attacker states with decoded JSON fields."""
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM attacker_states").fetchall()
            results = []
            for row in rows:
                item = dict(row)
                for field in ("unique_ports", "behaviors", "behavior_history"):
                    item[field] = json.loads(item[field] or "[]")
                item["honeytoken_triggered"] = bool(item["honeytoken_triggered"])
                results.append(item)
            return results

    def get_report_checkpoint(self, key: str = "ai_reporting") -> str:
        """Get last processed ISO timestamp for reporting, or empty string."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT last_timestamp FROM report_checkpoints WHERE checkpoint_key = ?",
                (key,),
            ).fetchone()
            return row["last_timestamp"] if row else ""

    def set_report_checkpoint(self, last_timestamp: str, key: str = "ai_reporting") -> None:
        """Persist last processed ISO timestamp for reporting."""
        with self._connect() as conn:
            conn.execute("""
                INSERT INTO report_checkpoints (checkpoint_key, last_timestamp)
                VALUES (?, ?)
                ON CONFLICT(checkpoint_key) DO UPDATE SET last_timestamp = excluded.last_timestamp
            """, (key, last_timestamp))

    def fetch_dashboard_stats(self) -> dict[str, Any]:
        """Return aggregated read-only statistics for the SOC dashboard."""
        with self._connect() as conn:
            total_events = conn.execute("SELECT COUNT(*) FROM network_events").fetchone()[0]
            total_detections = conn.execute("SELECT COUNT(*) FROM detection_results").fetchone()[0]
            unique_attackers = conn.execute("SELECT COUNT(*) FROM attacker_states").fetchone()[0]
            honeytoken_hits = conn.execute(
                "SELECT COUNT(*) FROM attacker_states WHERE honeytoken_triggered = 1"
            ).fetchone()[0]

            rules = [
                dict(r)
                for r in conn.execute("""
                    SELECT rule_name AS label, COUNT(*) AS count
                    FROM detection_results
                    GROUP BY rule_name
                    ORDER BY count DESC
                    LIMIT 10
                """).fetchall()
            ]
            ports = [
                {"label": str(r["destination_port"]), "count": r["count"]}
                for r in conn.execute("""
                    SELECT destination_port, COUNT(*) AS count
                    FROM network_events
                    GROUP BY destination_port
                    ORDER BY count DESC
                    LIMIT 10
                """).fetchall()
            ]
            actions = [
                dict(r)
                for r in conn.execute("""
                    SELECT action AS label, COUNT(*) AS count
                    FROM adaptive_responses
                    GROUP BY action
                    ORDER BY count DESC
                """).fetchall()
            ]
            attackers = []
            for row in conn.execute("""
                SELECT attacker_id, connection_count, honeytoken_triggered, last_seen, behaviors
                FROM attacker_states
                ORDER BY connection_count DESC
                LIMIT 15
            """).fetchall():
                item = dict(row)
                item["honeytoken_triggered"] = bool(item["honeytoken_triggered"])
                item["behaviors"] = json.loads(item["behaviors"] or "[]")
                attackers.append(item)

            recent_detections = [
                dict(r)
                for r in conn.execute("""
                    SELECT timestamp, source_ip, rule_name, severity, connection_id
                    FROM detection_results
                    ORDER BY detection_id DESC
                    LIMIT 15
                """).fetchall()
            ]

        return {
            "kpis": {
                "total_events": total_events,
                "total_detections": total_detections,
                "unique_attackers": unique_attackers,
                "honeytoken_hits": honeytoken_hits,
            },
            "rules": rules,
            "ports": ports,
            "actions": actions,
            "attackers": attackers,
            "recent_detections": recent_detections,
        }
