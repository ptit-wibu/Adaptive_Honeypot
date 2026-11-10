from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from threading import Lock
from typing import Optional
import json
from urllib.parse import parse_qs, unquote_plus
import random
import re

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
        self._attacker_credentials: dict[str, DecoyCredential] = {}
        self._usage_records: list[HoneytokenUsage] = []
        self._credential_counter = 0

        self._pending_usernames: dict[tuple[str, str], str] = {}
        self._authenticated_sessions: set[tuple[str, str]] = set()

        self.db: Optional[Database] = None
        try:
            self.db = Database(settings.storage.database_path)
        except Exception:
            self.db = None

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
            "AdminBackup!2026",
            "RootAccess!2026",
            "DbService!2026",
            "BackupVault!2026",
            "ServiceAdmin!2026",
            "InternalDb!2026",
            "WebPanel!2026",
            "SystemBackup!2026",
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
                b"root:$6$FAKE_SALT$FAKE_HASH:20000:"
                b"0:99999:7:::\n"
                b"www-data:!:20000:0:99999:7:::\n"
                b"mysql:!:20000:0:99999:7:::\n"
            ),
            "/etc/hosts": (
                b"127.0.0.1\tlocalhost\n"
                b"127.0.1.1\tweb-server.nexstore.local web-server\n"
                b"::1\tlocalhost ip6-localhost ip6-loopback\n"
            ),
            "win.ini": (
                b"; for 16-bit app support\r\n"
                b"[fonts]\r\n"
                b"[extensions]\r\n"
                b"[mci extensions]\r\n"
                b"[files]\r\n"
                b"[Mail]\r\n"
                b"MAPI=1\r\n"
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

        if self.db:
            try:
                self.db.save_honeytoken(
                    token_id=credential.token_id,
                    source_ip=source_ip,
                    username=credential.username,
                    password=credential.password,
                )
            except Exception:
                pass

        return credential

    @staticmethod
    def _extract_query_value(payload: bytes) -> str:
        raw_str = payload.decode('utf-8', errors='ignore')
        if '?' in raw_str:
            query_part = raw_str.split('?', 1)[1].split(' ', 1)[0].split('\r', 1)[0].split('\n', 1)[0]
        elif '\r\n\r\n' in raw_str:
            query_part = raw_str.split('\r\n\r\n', 1)[1]
        else:
            query_part = raw_str

        parsed = parse_qs(query_part, keep_blank_values=True)
        if parsed:
            for val_list in parsed.values():
                for val in val_list:
                    if val:
                        return val
        return unquote_plus(query_part).strip() or 'payload'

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
        text = self._decode_payload(payload)
        param_value = self._extract_query_value(payload)

        # Giai đoạn 3: Liệt kê danh sách cột (Column Enumeration)
        if "column_name" in text or "information_schema.columns" in text or re.search(r"\bshow\s+columns\b", text):
            response_data = {
                "status": "success",
                "query": param_value,
                "total": 5,
                "columns": ["id", "username", "password_hash", "role", "email"],
                "products": [
                    {
                        "id": 1,
                        "name": "id",
                        "price": "INT(11) PRIMARY KEY",
                        "description": "Auto-increment primary identifier",
                        "category": "Column Definition",
                    },
                    {
                        "id": 2,
                        "name": "username",
                        "price": "VARCHAR(64)",
                        "description": "User login username",
                        "category": "Column Definition",
                    },
                    {
                        "id": 3,
                        "name": "password_hash",
                        "price": "VARCHAR(255)",
                        "description": "User password hash",
                        "category": "Column Definition",
                    },
                    {
                        "id": 4,
                        "name": "role",
                        "price": "VARCHAR(32)",
                        "description": "Privilege role (admin/user)",
                        "category": "Column Definition",
                    },
                    {
                        "id": 5,
                        "name": "email",
                        "price": "VARCHAR(128)",
                        "description": "User contact email",
                        "category": "Column Definition",
                    },
                ],
                "records": [
                    {"id": 1, "column_name": "id", "data_type": "int(11)", "is_nullable": "NO"},
                    {"id": 2, "column_name": "username", "data_type": "varchar(64)", "is_nullable": "NO"},
                    {"id": 3, "column_name": "password_hash", "data_type": "varchar(255)", "is_nullable": "NO"},
                    {"id": 4, "column_name": "role", "data_type": "varchar(32)", "is_nullable": "YES"},
                    {"id": 5, "column_name": "email", "data_type": "varchar(128)", "is_nullable": "YES"},
                ],
            }
            return json.dumps(response_data).encode("utf-8")

        # Giai đoạn 2: Liệt kê danh sách bảng (Table Enumeration)
        if (
            "table_name" in text
            or "information_schema.tables" in text
            or re.search(r"\b(show\s+databases|show\s+tables|pg_database|sqlite_master)\b", text)
        ):
            response_data = {
                "status": "success",
                "query": param_value,
                "total": 4,
                "tables": ["tbl_users", "tbl_customer_orders", "tbl_admin_credentials", "tbl_system_settings"],
                "databases": ["information_schema", "nexstore_db", "customer_records"],
                "products": [
                    {
                        "id": 1,
                        "name": "tbl_users",
                        "price": "Rows: 142",
                        "description": "User accounts and authentication records",
                        "category": "Database Table",
                    },
                    {
                        "id": 2,
                        "name": "tbl_admin_credentials",
                        "price": "Rows: 3",
                        "description": "Administrator credentials and access tokens",
                        "category": "Database Table",
                    },
                    {
                        "id": 3,
                        "name": "tbl_customer_orders",
                        "price": "Rows: 1,250",
                        "description": "Customer transactions and order history",
                        "category": "Database Table",
                    },
                    {
                        "id": 4,
                        "name": "tbl_system_settings",
                        "price": "Rows: 18",
                        "description": "API keys and system configurations",
                        "category": "Database Table",
                    },
                ],
                "records": [
                    {"id": 1, "table_name": "tbl_users", "table_schema": "nexstore_db", "table_rows": 142},
                    {"id": 2, "table_name": "tbl_admin_credentials", "table_schema": "nexstore_db", "table_rows": 3},
                    {"id": 3, "table_name": "tbl_customer_orders", "table_schema": "nexstore_db", "table_rows": 1250},
                    {"id": 4, "table_name": "tbl_system_settings", "table_schema": "nexstore_db", "table_rows": 18},
                ],
            }
            return json.dumps(response_data).encode("utf-8")

        # Giai doan 1: Tham do phien ban DBMS / DB Name (Version Probing & DBMS Fingerprinting)
        if re.search(r"(?:@@version|version\s*\(\s*\)|database\s*\(\s*\)|schema\s*\(\s*\)|current_user\s*\(\s*\))", text):
            response_data = {
                "status": "success",
                "query": param_value,
                "total": 1,
                "database": "nexstore_db",
                "version": "10.4.28-MariaDB-Ubuntu",
                "current_user": "app_nexstore@localhost",
                "products": [
                    {
                        "id": 1,
                        "name": "MariaDB 10.4.28-Ubuntu",
                        "price": "nexstore_db",
                        "description": "Database: nexstore_db | User: app_nexstore@localhost",
                        "category": "DBMS Info",
                    }
                ],
                "records": [
                    {
                        "id": 1,
                        "database": "nexstore_db",
                        "version": "10.4.28-MariaDB-Ubuntu",
                        "current_user": "app_nexstore@localhost",
                    }
                ],
            }
            return json.dumps(response_data).encode("utf-8")

        # Giai đoạn 4: Trích xuất Honeytoken / Dữ liệu người dùng (Data Extraction)
        if ('union' in text and 'select' in text) or (
            re.search(r"\bselect\b", text)
            and re.search(r"\b(user|username|password|passwd|hash|admin|credential)\b", text)
        ):
            credential = self.get_credentials_for_attacker(source_ip)
            response_data = {
                "query": param_value,
                "total": 2,
                "products": [
                    {
                        "id": 1,
                        "name": credential.username,
                        "price": credential.password,
                        "description": "User Role: SuperAdministrator",
                        "category": "System Account",
                    },
                    {
                        "id": 2,
                        "name": "db_root",
                        "price": "R00tP@ss#Secret",
                        "description": "User Role: DatabaseOwner",
                        "category": "System Account",
                    },
                ],
                "records": [
                    {
                        "id": 1,
                        "username": credential.username,
                        "password": credential.password,
                        "role": "admin",
                    },
                    {
                        "id": 2,
                        "username": "db_root",
                        "password": "R00tP@ss#Secret",
                        "role": "DatabaseOwner",
                    },
                ],
                "status": "success",
            }
            return json.dumps(response_data).encode("utf-8")

        # Giai đoạn 5: Fallback lỗi cú pháp MySQL thực tế (Error-based SQL deception)
        escaped_preview = param_value.replace('"', '\\"')[:80]
        response_data = {
            "status": "error",
            "code": 500,
            "error": f"SQLSTATE[42000]: Syntax error or access violation: 1064 You have an error in your SQL syntax near '{escaped_preview}' at line 1",
        }
        return json.dumps(response_data).encode("utf-8")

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
        text = self._decode_payload(payload).replace("\\", "/")

        if ".env" in text:
            credential = self.get_credentials_for_attacker(source_ip or "127.0.0.1")
            return (
                f"# Environment Configuration - NexStore Production\n"
                f"APP_NAME=NexStore\n"
                f"APP_ENV=production\n"
                f"APP_KEY=base64:FakeKeyForHoneypotDecoy2026=\n"
                f"APP_DEBUG=false\n\n"
                f"# Database Credentials\n"
                f"DB_CONNECTION=mysql\n"
                f"DB_HOST=127.0.0.1\n"
                f"DB_PORT=3306\n"
                f"DB_DATABASE=nexstore_db\n"
                f"DB_USERNAME=app_nexstore\n"
                f"DB_PASSWORD=NexStoreSecretPass!2026\n\n"
                f"# Infrastructure Management\n"
                f"FTP_HOST=127.0.0.1\n"
                f"FTP_PORT=21\n"
                f"FTP_USERNAME={credential.username}\n"
                f"FTP_PASSWORD={credential.password}\n"
            ).encode("utf-8")

        if "/etc/shadow" in text:
            return self.path_traversal_responses["/etc/shadow"]

        if "/etc/passwd" in text:
            return self.path_traversal_responses["/etc/passwd"]

        if "/etc/hosts" in text:
            return self.path_traversal_responses["/etc/hosts"]

        if "win.ini" in text:
            return self.path_traversal_responses["win.ini"]

        return self.path_traversal_responses["default"]

    def get_xss_response(self, payload: bytes) -> bytes:
        xss_str = self._extract_query_value(payload)
        response_data = {
            "query": xss_str,
            "total": 0,
            "products": [],
        }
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
        if username == "db_root" and password == "R00tP@ss#Secret":
            token_id = "credential-static-dbroot"
            cred = DecoyCredential(username="db_root", password="R00tP@ss#Secret", token_id=token_id)
            self.record_usage(
                token_id=token_id,
                source_ip=source_ip or "127.0.0.1",
                service=service,
                connection_id=connection_id,
            )
            return cred

        # 2. Kiem tra bo nho cache cua session hien tai
        with self._lock:
            for cred in self._attacker_credentials.values():
                if cred.username == username and cred.password == password:
                    self.record_usage(
                        token_id=cred.token_id,
                        source_ip=source_ip or "127.0.0.1",
                        service=service,
                        connection_id=connection_id,
                    )
                    return cred

        # 3. Kiem tra Database dung chung (Cross-process: sinh tu Web Gateway, dung o FTP/SSH Listener)
        if self.db:
            try:
                db_token = self.db.get_honeytoken(username, password)
                if db_token:
                    token_id = db_token["token_id"]
                    self.db.mark_honeytoken_triggered(token_id)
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
            except Exception:
                pass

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
