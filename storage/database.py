
import sqlite3
import json

from pathlib import Path
from datetime import datetime, timezone
from typing import Any

from network.events import NetworkEvent
from detection.rules import DetectionEvidence
from attacker.state import AttackerState
from adaptive.action import AdaptiveAction
from contextlib import contextmanager
from config.settings import settings

class Database:
    def __init__(self, db_path: str | None = None):
        self.db_path = db_path or settings.storage.database_path

        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)

        self.initialize()

    @contextmanager
    def _connect(self):
        conn = sqlite3.connect(
            self.db_path,
            timeout=30
        )
        conn.row_factory = sqlite3.Row

        try:
            with conn:  # sqlite3 commits on success and rolls back on failure.
                conn.execute("PRAGMA busy_timeout = 30000")
                yield conn
        finally:
            conn.close()

    def _fetch_all(self, sql, parameters=()):
        with self._connect() as conn:
            return [dict(row) for row in conn.execute(sql, parameters).fetchall()]

    def _fetch_one(self, sql, parameters=()):
        with self._connect() as conn:
            row = conn.execute(sql, parameters).fetchone()
            return dict(row) if row is not None else None

    @staticmethod
    def _serialize_datetime(value: datetime | None):
        if value is None:
            return None
        return value.isoformat()

    @staticmethod
    def _serialize_json(value: Any):
        return json.dumps(value, ensure_ascii=False, default=str)

    @staticmethod
    def _latest_honeytoken(conn, source_ip):
        return conn.execute("""
            SELECT * FROM honeytokens WHERE source_ip = ?
            ORDER BY created_at DESC, rowid DESC LIMIT 1
        """, (source_ip,)).fetchone()

    @staticmethod
    def _insert_honeytoken(conn, token_id, source_ip, username, password, created_at):
        conn.execute("""
            INSERT INTO honeytokens (token_id, source_ip, username, password, created_at, triggered)
            VALUES (?, ?, ?, ?, ?, 0)
        """, (token_id, source_ip, username, password, created_at))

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

                CREATE TABLE IF NOT EXISTS honeytokens (
                    token_id TEXT PRIMARY KEY,
                    source_ip TEXT NOT NULL,
                    username TEXT NOT NULL,
                    password TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    triggered INTEGER NOT NULL DEFAULT 0
                );

                CREATE INDEX IF NOT EXISTS idx_honeytokens_user_pass
                ON honeytokens(username, password);

                CREATE INDEX IF NOT EXISTS idx_honeytokens_source_ip
                ON honeytokens(source_ip, created_at);

                CREATE TABLE IF NOT EXISTS scenario_outcomes (
                    outcome_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    connection_id TEXT NOT NULL,
                    scenario_id TEXT NOT NULL,
                    phase TEXT NOT NULL,
                    resource TEXT NOT NULL,
                    status_code INTEGER NOT NULL,
                    record_count INTEGER NOT NULL DEFAULT 0,
                    byte_count INTEGER NOT NULL DEFAULT 0,
                    token_id TEXT,
                    outcome TEXT NOT NULL,
                    UNIQUE(source_ip, connection_id, scenario_id, resource, outcome)
                );

                CREATE INDEX IF NOT EXISTS idx_scenario_outcomes_actor_time
                ON scenario_outcomes(source_ip, timestamp);

                CREATE INDEX IF NOT EXISTS idx_scenario_outcomes_token
                ON scenario_outcomes(token_id);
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
                    honeytoken_triggered = excluded.honeytoken_triggered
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
        return self._fetch_all("""
            SELECT * FROM network_events WHERE source_ip = ? ORDER BY timestamp ASC
        """, (attacker_ip,))

    def get_attacker_detections(self, attacker_ip: str):
        rows = self._fetch_all("""
            SELECT * FROM detection_results WHERE source_ip = ? ORDER BY timestamp ASC
        """, (attacker_ip,))
        for row in rows:
            row['details'] = json.loads(row['details']) if row['details'] else {}
        return rows

    def get_attacker_state(self, attacker_ip: str):
        result = self._fetch_one("SELECT * FROM attacker_states WHERE attacker_id = ?", (attacker_ip,))
        if result is not None:
            for field in ('unique_ports', 'behaviors', 'behavior_history'):
                result[field] = json.loads(result[field] or '[]')
            result['honeytoken_triggered'] = bool(result['honeytoken_triggered'])
        return result

    def save_honeytoken(
        self,
        token_id: str,
        source_ip: str,
        username: str,
        password: str,
        created_at: datetime | None = None,
    ) -> None:
        created_str = self._serialize_datetime(created_at or datetime.now(timezone.utc))
        with self._connect() as conn:
            # Serialize issuance across Web/listener instances. Existing token IDs
            # are immutable: a collision must never reassign another actor's bait.
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute(
                "SELECT * FROM honeytokens WHERE token_id = ?", (token_id,)
            ).fetchone()
            if existing is not None:
                if any(existing[key] != value for key, value in (
                    ("source_ip", source_ip), ("username", username), ("password", password)
                )):
                    raise ValueError("Honeytoken ID already belongs to different credentials or actor")
                return
            self._insert_honeytoken(conn, token_id, source_ip, username, password, created_str)

    def get_honeytoken_for_attacker(self, source_ip: str) -> dict | None:
        """Restore the latest issued credential, independently of its use state."""
        with self._connect() as conn:
            row = self._latest_honeytoken(conn, source_ip)
            return dict(row) if row else None

    def get_or_create_honeytoken(
        self, source_ip: str, token_id: str, username: str, password: str
    ) -> dict:
        """Atomically retain one issued credential per actor across processes.

        Historical rows are kept intact; the latest is reused when upgrading an
        existing database. Caller-provided token IDs should be UUIDs.
        """
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = self._latest_honeytoken(conn, source_ip)
            if row is not None:
                return dict(row)
            if conn.execute("SELECT 1 FROM honeytokens WHERE token_id = ?", (token_id,)).fetchone():
                raise ValueError("Honeytoken ID already belongs to another actor")
            self._insert_honeytoken(conn, token_id, source_ip, username, password,
                                    datetime.now(timezone.utc).isoformat())
            return dict(conn.execute("SELECT * FROM honeytokens WHERE token_id = ?", (token_id,)).fetchone())

    def save_scenario_outcome(
        self, *, source_ip: str, connection_id: str, scenario_id: str,
        phase: str, resource: str, status_code: int, record_count: int = 0,
        byte_count: int = 0, token_id: str | None = None,
        outcome: str = "prepared", timestamp: datetime | None = None,
    ) -> int:
        """Record observable response work, never an assertion of remote storage.

        Repeated delivery of the same outcome is idempotent. `prepared` means a
        response was constructed; `served` means it was passed to the transport,
        not that a remote client saved or used its contents.
        """
        for name, value in (("source_ip", source_ip), ("connection_id", connection_id),
                            ("scenario_id", scenario_id), ("phase", phase), ("resource", resource)):
            if not isinstance(value, str) or not value:
                raise ValueError(f"{name} must be a non-empty string")
        if type(status_code) is not int or not 100 <= status_code <= 599:
            raise ValueError("status_code must be an HTTP status integer")
        if any(type(value) is not int or value < 0 for value in (record_count, byte_count)):
            raise ValueError("record_count and byte_count must be non-negative integers")
        if outcome not in {"prepared", "served", "failed"}:
            raise ValueError("outcome must be prepared, served or failed")
        if token_id is not None and (not isinstance(token_id, str) or not token_id):
            raise ValueError("token_id must be a non-empty string or None")
        with self._connect() as conn:
            conn.execute("""
                INSERT INTO scenario_outcomes (
                    timestamp, source_ip, connection_id, scenario_id, phase,
                    resource, status_code, record_count, byte_count, token_id, outcome
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(source_ip, connection_id, scenario_id, resource, outcome) DO NOTHING
            """, (self._serialize_datetime(timestamp or datetime.now(timezone.utc)),
                  source_ip, connection_id, scenario_id, phase, resource, status_code,
                  record_count, byte_count, token_id, outcome))
            row = conn.execute("""
                SELECT outcome_id FROM scenario_outcomes
                WHERE source_ip = ? AND connection_id = ? AND scenario_id = ?
                  AND resource = ? AND outcome = ?
            """, (source_ip, connection_id, scenario_id, resource, outcome)).fetchone()
            return row["outcome_id"]

    def get_scenario_outcomes(self, source_ip: str | None = None) -> list[dict]:
        if source_ip is None:
            return self._fetch_all("SELECT * FROM scenario_outcomes ORDER BY outcome_id")
        return self._fetch_all(
            "SELECT * FROM scenario_outcomes WHERE source_ip = ? ORDER BY outcome_id", (source_ip,))

    def get_honeytoken(self, username: str, password: str) -> dict | None:
        return self._fetch_one("""
            SELECT * FROM honeytokens WHERE username = ? AND password = ? LIMIT 1
        """, (username, password))

    def mark_honeytoken_triggered(self, token_id: str) -> None:
        with self._connect() as conn:
            conn.execute("""
                UPDATE honeytokens
                SET triggered = 1
                WHERE token_id = ?
            """, (token_id,))

    def get_all_honeytokens(self) -> list[dict]:
        return self._fetch_all("SELECT * FROM honeytokens ORDER BY created_at DESC")

