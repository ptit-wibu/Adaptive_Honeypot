from __future__ import annotations
from config.decoy_world import decoy_world

from dataclasses import dataclass
from datetime import datetime, timezone
from threading import Lock
from typing import Optional
import json
from urllib.parse import parse_qs, unquote_plus, urlsplit
import random
import re
from uuid import uuid4
from pathlib import Path

from config.settings import settings
from storage.database import Database


@dataclass(frozen=True)
class DecoyCredential:
    username: str
    password: str
    token_id: str


@dataclass(frozen=True)
class HoneytokenUsage:
    token_id: str
    source_ip: str
    service: str
    timestamp: datetime
    connection_id: Optional[str] = None


class HoneytokenManager:
    # Commands allowed after a successful honeytoken login.
    # They are informational only; no filesystem operation is performed.
    POST_LOGIN_COMMANDS = {b"PWD", b"LIST", b"NLST", b"SYST"}

    def __init__(self) -> None:
        self._lock = Lock()
        self._runtime_lock = Lock()
        self._runtime = None
        self._attacker_credentials: dict[str, DecoyCredential] = {}
        self._usage_records: list[HoneytokenUsage] = []
        self._credential_counter = 0

        self._pending_usernames: dict[tuple[str, str], str] = {}
        self._authenticated_sessions: set[tuple[str, str]] = set()

        self.db: Optional[Database] = Database(settings.storage.database_path)

        self.decoy_usernames = decoy_world.value('honeytoken.decoy_usernames')

        self.decoy_passwords = decoy_world.value('honeytoken.decoy_passwords')

        self.command_injection_responses = decoy_world.bytes_value('honeytoken.command_injection_responses')

        self.path_traversal_responses = decoy_world.bytes_value('honeytoken.path_traversal_responses')

        self.xss_responses = decoy_world.bytes_value('honeytoken.xss_responses')

    @property
    def runtime(self):
        # Listener can still start without constructing the HTTP decoy database.
        with self._runtime_lock:
            if self._runtime is None:
                from deception.scenario_runtime import ScenarioRuntime
                path = settings.storage.decoy_database_path or str(
                    Path(settings.storage.database_path).parent / 'nexstore_decoy.db'
                )
                self._runtime = ScenarioRuntime(decoy_world, path, settings.storage.database_path)
            return self._runtime

    @staticmethod
    def _decode_payload(payload: bytes) -> str:
        return unquote_plus(
            payload.decode("utf-8", errors="ignore")
        ).lower()

    def get_credentials_for_attacker(
        self,
        source_ip: str,
    ) -> DecoyCredential:
        if not isinstance(source_ip, str) or not source_ip.strip():
            raise ValueError("Source IP must be a non-empty string.")

        source_ip = source_ip.strip()

        with self._lock:
            credential = self._attacker_credentials.get(source_ip)

            if credential is not None:
                return credential

            identifier = uuid4().hex
            credential = DecoyCredential(
                username=random.choice(self.decoy_usernames),
                password=f"{random.choice(self.decoy_passwords)}-{identifier}",
                token_id=f"credential-{identifier}",
            )
            if self.db is not None:
                # The database serializes issuance across gateway/listener
                # instances and restores the same bait after a restart. A
                # failed write must not publish an untracked credential.
                saved = self.db.get_or_create_honeytoken(
                    source_ip, credential.token_id, credential.username, credential.password
                )
                credential = DecoyCredential(
                    username=saved['username'], password=saved['password'],
                    token_id=saved['token_id'],
                )
            self._attacker_credentials[source_ip] = credential
        return credential

    @staticmethod
    def _extract_query_value(payload: bytes) -> str:
        raw = payload.decode('utf-8', errors='replace').strip()
        if re.match(r'^(GET|POST|HEAD|PUT|PATCH|DELETE)\s', raw):
            target = raw.split(' ', 2)[1]
            query = urlsplit(target).query
            if not query:
                query = raw.partition('\r\n\r\n')[2]
        elif re.match(r'^(q|query|search)=', raw):
            query = raw
        else:
            # An SQL predicate containing '=' is not a form parameter.
            return raw or 'payload'
        parsed = parse_qs(query, keep_blank_values=True, max_num_fields=64)
        for key in ('q', 'query', 'search'):
            if key in parsed:
                return parsed[key][0]
        return next((v[0] for v in parsed.values() if v), query) or 'payload'

    def get_sql_injection_response(
        self,
        payload: bytes,
        source_ip: str,
    ) -> bytes:
        """
        Phễu dẫn dụ SQLi đa tầng (Deception Funnel State Machine):
        - Giai đoạn 1: Thăm dò phiên bản/DBMS fingerprint (version, database, user).
        - Giai đoạn 2: Liệt kê danh sách bảng (information_schema.tables, table_name).
        - Giai đoạn 3: Liệt kê danh sách cột (information_schema.columns, column_name).
        - Giai đoạn 4: Trích xuất mật khẩu / Honeytoken (union select, password, credentials).
        - Giai đoạn 5: Thăm dò cú pháp / Lỗi cơ bản -> Trả về lỗi MySQL/MariaDB syntax 500 chân thực.
        """
        param_value = self._extract_query_value(payload)

        # Structured reads use the same database as CSV and backup downloads.
        # Legacy bare metadata markers remain accepted by this compatibility API.
        query = param_value
        if query.strip().lower() in ('information_schema.tables', 'table_name'):
            query = 'SHOW TABLES'
        elif query.strip().lower() in ('information_schema.columns', 'column_name'):
            query = 'SELECT * FROM information_schema.columns'
        # Retain only the historic bare credential probe for direct core callers.
        # HTTP KB1 and all FROM queries use the bounded database facade.
        if re.fullmatch(r'\s*(?:union\s+)?select\s+(?:username|user|password|passwd)(?:\s*,\s*(?:username|user|password|passwd))*\s*', query, re.I):
            credential = self.get_credentials_for_attacker(source_ip)
            response_data = decoy_world.value('honeytoken.templates.extraction', query=param_value, username=credential.username, password=credential.password)
            return json.dumps(response_data).encode("utf-8")
        return json.dumps(self.runtime.sql.respond(query).body).encode('utf-8')

    def get_command_injection_response(self, payload: bytes) -> bytes:
        text = self._decode_payload(payload)

        for command in (
            "cat /etc/passwd",
            "uname -a",
            "whoami",
            "pwd",
            "id",
        ):
            if re.search(
                rf"(?<![a-z0-9_./-]){re.escape(command)}"
                rf"(?![a-z0-9_./-])",
                text,
            ):
                return self.command_injection_responses[command]

        return self.command_injection_responses["default"]

    def get_path_traversal_response(self, payload: bytes, source_ip: str = "127.0.0.1") -> bytes:
        target = self.runtime.legacy_file_target(payload)
        return self.runtime.read_file(
            target, lambda: self.get_credentials_for_attacker(source_ip or '127.0.0.1')
        ).body

    def get_xss_response(self, payload: bytes) -> bytes:
        xss_str = self._extract_query_value(payload)
        response_data = decoy_world.value('honeytoken.templates.xss', query=xss_str)
        return json.dumps(response_data).encode("utf-8")

    def verify_honeytoken_usage(
        self,
        username: str,
        password: str,
        source_ip: str = "",
        service: str = "FTP",
        connection_id: Optional[str] = None,
    ) -> Optional[DecoyCredential]:
        """
        Kiem tra va xac thuc xem thong tin dang nhap co phai la Honeytoken da tung cap phat khong.
        Ho tro Tuong quan Honeytoken Lien tang (Cross-Layer Honeytoken Correlation):
        1. Kiem tra tai khoan admin moi nhu tinh (db_root / R00tP@ss#Secret).
        2. Kiem tra bo nho tam in-memory (_attacker_credentials).
        3. Kiem tra CSDL dung chung (bang honeytokens trong data/honeypot.db) de dong bo giua cac process Web va Listener.
        4. Kiem tra danh sach decoy_usernames & decoy_passwords.
        """
        username = (username or "").strip()
        password = (password or "").strip()
        if not username or not password:
            return None

        # 1. Kiem tra tai khoan root co dinh trong payload SQLi
        static = decoy_world.value("honeytoken.static_credential")
        if username == static["username"] and password == static["password"]:
            token_id = static["token_id"]
            cred = DecoyCredential(username=static["username"], password=static["password"], token_id=token_id)
            self.record_usage(
                token_id=token_id,
                source_ip=source_ip or "127.0.0.1",
                service=service,
                connection_id=connection_id,
            )
            return cred

        # 2. Kiem tra bo nho cache cua session hien tai
        with self._lock:
            cred = next((candidate for candidate in self._attacker_credentials.values()
                         if candidate.username == username and candidate.password == password), None)
        if cred is not None:
            # record_usage takes the same lock; never call it while holding it.
            self.record_usage(
                token_id=cred.token_id,
                source_ip=source_ip or "127.0.0.1",
                service=service,
                connection_id=connection_id,
            )
            return cred

        # 3. Kiem tra Database dung chung (Cross-process: sinh tu Web Gateway, dung o FTP/SSH Listener)
        if self.db is not None:
            db_token = self.db.get_honeytoken(username, password)
            if db_token:
                token_id = db_token["token_id"]
                cred = DecoyCredential(
                    username=db_token["username"],
                    password=db_token["password"],
                    token_id=token_id,
                )
                self.record_usage(
                    token_id=token_id,
                    source_ip=source_ip or db_token.get("source_ip", "127.0.0.1"),
                    service=service,
                    connection_id=connection_id,
                )
                return cred

        # 4. Kiem tra danh sach cap username/password moi nhu he thong
        if username in self.decoy_usernames and password in self.decoy_passwords:
            token_id = f"credential-decoy-{username}"
            cred = DecoyCredential(username=username, password=password, token_id=token_id)
            self.record_usage(
                token_id=token_id,
                source_ip=source_ip or "127.0.0.1",
                service=service,
                connection_id=connection_id,
            )
            return cred

        return None

    def check_decoy_credentials(
        self,
        source_ip: str,
        username: str,
        password: str,
        service: str,
        connection_id: Optional[str] = None,
    ) -> bool:
        matched = self.verify_honeytoken_usage(
            username=username,
            password=password,
            source_ip=source_ip,
            service=service,
            connection_id=connection_id,
        )
        return matched is not None

    def process_ftp_command(
        self,
        source_ip: str,
        connection_id: str,
        payload: bytes,
    ) -> str:
        if (
            not isinstance(source_ip, str)
            or not source_ip.strip()
            or not isinstance(connection_id, str)
            or not connection_id.strip()
            or not isinstance(payload, bytes)
        ):
            return "NO_MATCH"

        session_key = (source_ip.strip(), connection_id.strip())
        command_line = payload.strip()

        if not command_line:
            return "NO_MATCH"

        parts = command_line.split(maxsplit=1)
        command = parts[0].upper()
        argument = (
            parts[1].decode("utf-8", errors="ignore").strip()
            if len(parts) > 1
            else ""
        )

        with self._lock:
            authenticated = session_key in self._authenticated_sessions

        # After honeytoken login, allow only a few harmless simulated
        # information commands. All other commands remain restricted.
        if authenticated:
            if command == b"QUIT":
                return "QUIT"

            if command in self.POST_LOGIN_COMMANDS:
                return "POST_LOGIN_ALLOWED"

            return "RESTRICTED"

        if command == b"USER":
            with self._lock:
                self._pending_usernames[session_key] = argument
            return "NO_MATCH"

        if command != b"PASS":
            return "NO_MATCH"

        with self._lock:
            username = self._pending_usernames.get(session_key)

        if username is None:
            return "NO_MATCH"

        authenticated = self.check_decoy_credentials(
            source_ip=session_key[0],
            username=username,
            password=argument,
            service="FTP",
            connection_id=session_key[1],
        )

        if not authenticated:
            return "NO_MATCH"

        with self._lock:
            self._authenticated_sessions.add(session_key)
            self._pending_usernames.pop(session_key, None)

        return "LOGIN_SUCCESS"

    def is_authenticated_session(
        self,
        source_ip: str,
        connection_id: str,
    ) -> bool:
        with self._lock:
            return (
                source_ip.strip(),
                connection_id.strip(),
            ) in self._authenticated_sessions

    def close_session(
        self,
        source_ip: str,
        connection_id: str,
    ) -> None:
        session_key = (source_ip.strip(), connection_id.strip())

        with self._lock:
            self._pending_usernames.pop(session_key, None)
            self._authenticated_sessions.discard(session_key)

    def record_usage(
        self,
        token_id: str,
        source_ip: str,
        service: str,
        connection_id: Optional[str] = None,
    ) -> HoneytokenUsage:
        if not isinstance(source_ip, str) or not source_ip.strip():
            raise ValueError("Source IP must be a non-empty string.")

        if not isinstance(service, str) or not service.strip():
            raise ValueError("Service must be a non-empty string.")

        if self.db is not None:
            self.db.mark_honeytoken_triggered(token_id)

        with self._lock:
            usage = HoneytokenUsage(
                token_id=token_id,
                source_ip=source_ip.strip(),
                service=service.strip().upper(),
                timestamp=datetime.now(timezone.utc),
                connection_id=connection_id,
            )
            self._usage_records.append(usage)

        return usage

    def get_usage_records(self) -> list[HoneytokenUsage]:
        with self._lock:
            return list(self._usage_records)

    def get_attacker_credential_map(
        self,
    ) -> dict[str, DecoyCredential]:
        with self._lock:
            return dict(self._attacker_credentials)
