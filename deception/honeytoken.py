from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from threading import Lock
from typing import Optional
from urllib.parse import unquote_plus
import random
import re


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
        self._attacker_credentials: dict[str, DecoyCredential] = {}
        self._usage_records: list[HoneytokenUsage] = []
        self._credential_counter = 0

        self._pending_usernames: dict[tuple[str, str], str] = {}
        self._authenticated_sessions: set[tuple[str, str]] = set()

        self.decoy_usernames = [
            "admin",
            "administrator",
            "root",
            "backup_admin",
            "db_admin",
            "service_account",
            "sys_backup",
            "web_admin",
        ]

        self.decoy_passwords = [
            "Admin",
            "password1",
            "Admin@123",
            "admin123",
            "password",
            "qwerty",
            "123456",
            "Pass@123",
        ]

        self.sql_injection_responses = {
            "list_databases": (
                b"information_schema\n"
                b"app_database\n"
                b"customer_records\n"
            ),
            "default": b"SQL Error!!!.",
        }

        self.command_injection_responses = {
            "whoami": b"www-data\n",
            "id": (
                b"uid=33(www-data) gid=33(www-data) "
                b"groups=33(www-data)\n"
            ),
            "pwd": b"/var/www/html\n",
            "uname -a": (
                b"Linux web-server 5.15.0 "
                b"x86_64 GNU/Linux\n"
            ),
            "cat /etc/passwd": (
                b"root:x:0:0:root:/root:/bin/bash\n"
                b"www-data:x:33:33:www-data:/var/www:"
                b"/usr/sbin/nologin\n"
                b"mysql:x:104:108:MySQL Server:"
                b"/nonexistent:/bin/false\n"
            ),
            "default": b"Permission denied.\n",
        }

        self.path_traversal_responses = {
            "/etc/passwd": (
                b"root:x:0:0:root:/root:/bin/bash\n"
                b"www-data:x:33:33:www-data:/var/www:"
                b"/usr/sbin/nologin\n"
                b"mysql:x:104:108:MySQL Server:"
                b"/nonexistent:/bin/false\n"
            ),
            "/etc/shadow": (
                b"root:!:20000:0:99999:7:::\n"
                b"www-data:!:20000:0:99999:7:::\n"
                b"mysql:!:20000:0:99999:7:::\n"
            ),
            "default": b"Permission denied.\n",
        }

        self.xss_responses = {
            "script_tag": b"Input received.",
            "img_onerror": b"Image-event payload received.",
            "svg_onload": b"SVG-event payload received.",
            "default": b"Input received.",
        }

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

            self._credential_counter += 1

            credential = DecoyCredential(
                username=random.choice(self.decoy_usernames),
                password=random.choice(self.decoy_passwords),
                token_id=f"credential-{self._credential_counter:06d}",
            )

            self._attacker_credentials[source_ip] = credential
            return credential

    def get_sql_injection_response(
        self,
        payload: bytes,
        source_ip: str,
    ) -> bytes:
        text = self._decode_payload(payload)

        if (
            re.search(r"\bselect\b", text)
            and re.search(
                r"\b(user|username|password|passwd)\b",
                text,
            )
        ):
            credential = self.get_credentials_for_attacker(source_ip)

            return (
                b"user_id | username | password\n"
                b"1       | "
                + credential.username.encode("utf-8")
                + b" | "
                + credential.password.encode("utf-8")
                + b"\n"
            )

        if re.search(
            r"\b(show\s+databases|information_schema|"
            r"pg_database|sqlite_master)\b",
            text,
        ):
            return self.sql_injection_responses["list_databases"]

        return self.sql_injection_responses["default"]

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

    def get_path_traversal_response(self, payload: bytes, source_ip: str) -> bytes:
        text = self._decode_payload(payload).replace("\\", "/")

        if "/etc/shadow" in text:
            return self.path_traversal_responses["/etc/shadow"]

        if "/etc/passwd" in text:
            return self.path_traversal_responses["/etc/passwd"]

        if "/var/www/html/.env" in text:
            credential = self.get_credentials_for_attacker(source_ip)

            return (
                b"APP_ENV=production\n"
                b"FTP_HOST=127.0.0.1\n"
                + f"FTP_USERNAME={credential.username}\n".encode()
                + f"FTP_PASSWORD={credential.password}\n".encode()
            )

        return self.path_traversal_responses["default"]

    def get_xss_response(self, payload: bytes) -> bytes:
        text = self._decode_payload(payload)

        if re.search(r"<\s*script\b", text):
            return self.xss_responses["script_tag"]

        if re.search(r"<\s*img\b", text) and "onerror" in text:
            return self.xss_responses["img_onerror"]

        if re.search(r"<\s*svg\b", text) and "onload" in text:
            return self.xss_responses["svg_onload"]

        return self.xss_responses["default"]

    def check_decoy_credentials(
        self,
        source_ip: str,
        username: str,
        password: str,
        service: str,
        connection_id: Optional[str] = None,
    ) -> bool:
        if not isinstance(source_ip, str) or not source_ip.strip():
            return False

        with self._lock:
            credential = self._attacker_credentials.get(source_ip.strip())

        # Do not create a token while validating credentials.
        if credential is None:
            return False

        if (
            username != credential.username
            or password != credential.password
        ):
            return False

        self.record_usage(
            token_id=credential.token_id,
            source_ip=source_ip,
            service=service,
            connection_id=connection_id,
        )
        return True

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

        with self._lock:
            if not any(
                credential.token_id == token_id
                for credential in self._attacker_credentials.values()
            ):
                raise KeyError(f"Unknown honeytoken: {token_id}")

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
