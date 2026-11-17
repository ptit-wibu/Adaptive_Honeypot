"""A small, persistent SQLite store containing only configured decoy records.

SQL received from the network is never accepted by this class. Every identifier
is checked against the configured schema and every value is bound separately.
"""
from contextlib import contextmanager
import csv
import hashlib
import io
import json
import math
from pathlib import Path
import re
import sqlite3


_IDENTIFIER = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}\Z")
_TYPES = {"INTEGER", "TEXT", "REAL"}
_META = "_decoy_world_meta"


class DecoyDatabase:
    def __init__(self, world, path):
        self.world = world
        self.config = world.value("decoy_database")
        self._validate_config()
        self.path = Path(path).expanduser().resolve()
        if self.path.name in {"honeypot.db", "honeypot.sqlite", "honeypot.sqlite3"}:
            raise ValueError("Decoy database must be separate from telemetry")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.fingerprint = hashlib.sha256(json.dumps(
            self.config, sort_keys=True, ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")).hexdigest()
        self._initialize()

    def _validate_config(self):
        cfg = self.config
        if not isinstance(cfg, dict):
            raise ValueError("decoy_database must be a mapping")
        for key in ("name", "version", "current_user"):
            if not isinstance(cfg.get(key), str) or not cfg[key]:
                raise ValueError(f"decoy_database.{key} must be a non-empty string")
        if not _IDENTIFIER.fullmatch(cfg["name"]):
            raise ValueError("Invalid advertised database name")
        for key, default, upper in (("max_rows", 1000, 10000), ("max_query_length", 8192, 65536)):
            value = cfg.setdefault(key, default)
            if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= upper:
                raise ValueError(f"Invalid decoy_database.{key}")
        tables = cfg.get("tables")
        if not isinstance(tables, dict) or not tables or len(tables) > 64:
            raise ValueError("decoy_database.tables must contain 1..64 tables")
        seen = set()
        total = 0
        for table, spec in tables.items():
            if not isinstance(table, str) or not _IDENTIFIER.fullmatch(table) or table.lower() in seen:
                raise ValueError(f"Invalid/duplicate decoy table: {table}")
            seen.add(table.lower())
            if not isinstance(spec, dict):
                raise ValueError(f"Invalid table definition: {table}")
            columns = spec.get("columns")
            if not isinstance(columns, dict) or not columns or len(columns) > 64:
                raise ValueError(f"Invalid columns for {table}")
            lowered = set()
            for name, kind in columns.items():
                if not isinstance(name, str) or not _IDENTIFIER.fullmatch(name) or name.lower() in lowered:
                    raise ValueError(f"Invalid/duplicate column: {table}.{name}")
                lowered.add(name.lower())
                if kind not in _TYPES:
                    raise ValueError(f"Unsupported decoy column type: {kind}")
            rows = spec.get("rows")
            if not isinstance(rows, list) or len(rows) > 10000:
                raise ValueError(f"Invalid rows for {table}")
            if not isinstance(spec.get("sensitive", False), bool):
                raise ValueError(f"Invalid sensitive flag for {table}")
            for row in rows:
                if not isinstance(row, dict) or set(row) != set(columns):
                    raise ValueError(f"Row must contain exactly the configured columns for {table}")
                for name, value in row.items():
                    kind = columns[name]
                    valid = value is None or (
                        kind == "TEXT" and isinstance(value, str) and len(value) <= 65536
                    ) or (
                        kind == "INTEGER" and isinstance(value, int) and not isinstance(value, bool)
                        and -(2**63) <= value < 2**63
                    ) or (
                        kind == "REAL" and isinstance(value, (float, int)) and not isinstance(value, bool)
                        and math.isfinite(value)
                    )
                    if not valid:
                        raise ValueError(f"Invalid value for {table}.{name}")
            total += len(rows)
        if total > 50000:
            raise ValueError("Decoy dataset exceeds 50000 rows")

    @contextmanager
    def _connect(self, *, readonly=False):
        if readonly:
            connection = sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True, timeout=15)
        else:
            connection = sqlite3.connect(str(self.path), timeout=15)
        connection.row_factory = sqlite3.Row
        try:
            yield connection
        finally:
            connection.close()

    @staticmethod
    def _quote(identifier):
        if not _IDENTIFIER.fullmatch(identifier):
            raise ValueError("Invalid SQL identifier")
        return '"' + identifier + '"'

    def _initialize(self):
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                existing = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                if existing and _META not in existing:
                    raise ValueError("Refusing to initialize an existing non-decoy database")
                if _META in existing:
                    meta = conn.execute(f'SELECT fingerprint, managed_tables FROM "{_META}" WHERE id=1').fetchone()
                    if meta is None:
                        raise ValueError("Invalid decoy database ownership metadata")
                    old_tables = json.loads(meta["managed_tables"])
                    if not isinstance(old_tables, list) or any(not isinstance(t, str) or not _IDENTIFIER.fullmatch(t) for t in old_tables):
                        raise ValueError("Invalid decoy table ownership metadata")
                    if existing != set(old_tables) | {_META}:
                        raise ValueError("Unexpected tables in decoy database; refusing to modify it")
                    if meta["fingerprint"] == self.fingerprint:
                        conn.commit()
                        return
                    for table in old_tables:
                        conn.execute(f"DROP TABLE {self._quote(table)}")
                else:
                    conn.execute(f'CREATE TABLE "{_META}" (id INTEGER PRIMARY KEY, fingerprint TEXT NOT NULL, managed_tables TEXT NOT NULL)')
                for table, spec in self.config["tables"].items():
                    definitions = ", ".join(f"{self._quote(k)} {v}" for k, v in spec["columns"].items())
                    conn.execute(f"CREATE TABLE {self._quote(table)} ({definitions})")
                    columns = list(spec["columns"])
                    fields = ", ".join(self._quote(c) for c in columns)
                    slots = ", ".join("?" for _ in columns)
                    conn.executemany(f"INSERT INTO {self._quote(table)} ({fields}) VALUES ({slots})",
                                     [tuple(row[c] for c in columns) for row in spec["rows"]])
                conn.execute(f'INSERT OR REPLACE INTO "{_META}" VALUES (1, ?, ?)',
                             (self.fingerprint, json.dumps(list(self.config["tables"]))))
                conn.commit()
            except Exception:
                conn.rollback()
                raise

    def canonical_table(self, table):
        if not isinstance(table, str):
            raise ValueError("Unknown table")
        for name in self.config["tables"]:
            if name.lower() == table.lower():
                return name
        raise ValueError(f"Unknown decoy table: {table}")

    def canonical_columns(self, table, columns=None):
        table = self.canonical_table(table)
        configured = self.config["tables"][table]["columns"]
        if columns is None or columns == ["*"]:
            return list(configured)
        if not isinstance(columns, (list, tuple)) or not columns:
            raise ValueError("Columns must be a non-empty list")
        lookup = {c.lower(): c for c in configured}
        try:
            result = [lookup[c.lower()] for c in columns]
        except (KeyError, AttributeError) as exc:
            raise ValueError("Unknown decoy column") from exc
        if len(result) != len(set(result)):
            raise ValueError("Duplicate selected columns are unsupported")
        return result

    def row_count(self, table):
        table = self.canonical_table(table)
        with self._connect(readonly=True) as conn:
            return conn.execute(f"SELECT COUNT(*) FROM {self._quote(table)}").fetchone()[0]

    def total_rows(self):
        return sum(self.row_count(table) for table in self.config["tables"])

    def table_metadata(self):
        return [{"table_name": name, "table_schema": self.config["name"], "table_rows": self.row_count(name)}
                for name in self.config["tables"]]

    def column_metadata(self, table):
        table = self.canonical_table(table)
        types = {'INTEGER': 'int', 'TEXT': 'text', 'REAL': 'double'}
        return [{"table_name": table, "column_name": name, "data_type": types[kind], "ordinal_position": i}
                for i, (name, kind) in enumerate(self.config["tables"][table]["columns"].items(), 1)]

    def is_sensitive(self, table):
        return self.config["tables"][self.canonical_table(table)].get("sensitive", False)

    def read_rows(self, table, columns=None, limit=None, offset=0):
        table = self.canonical_table(table)
        columns = self.canonical_columns(table, columns)
        limit = self.config["max_rows"] if limit is None else limit
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
            raise ValueError("Invalid row limit")
        if isinstance(offset, bool) or not isinstance(offset, int) or not 0 <= offset < 2**63:
            raise ValueError("Invalid row offset")
        limit = min(limit, self.config["max_rows"])
        return self._rows(table, columns, limit, offset)

    def _rows(self, table, columns, limit, offset=0):
        fields = ", ".join(self._quote(c) for c in columns)
        with self._connect(readonly=True) as conn:
            return [dict(row) for row in conn.execute(
                f"SELECT {fields} FROM {self._quote(table)} ORDER BY rowid LIMIT ? OFFSET ?", (limit, offset))]

    def export_csv(self, table):
        table = self.canonical_table(table)
        columns = self.canonical_columns(table)
        output = io.StringIO(newline="")
        writer = csv.DictWriter(output, fieldnames=columns, lineterminator="\r\n")
        writer.writeheader()
        writer.writerows(self._rows(table, columns, 10000))
        return output.getvalue().encode("utf-8")

    @staticmethod
    def _sql_literal(value):
        if value is None:
            return "NULL"
        if isinstance(value, str):
            return "'" + value.replace("'", "''") + "'"
        return str(value)

    def sql_dump(self):
        """Export schema/records only; exclude ownership metadata and telemetry."""
        lines = [f"-- Server version {self.config['version']}",
                 f"-- Database: {self.config['name']}", "BEGIN TRANSACTION;"]
        types = {"INTEGER": "INTEGER", "TEXT": "TEXT", "REAL": "REAL"}
        for table, spec in self.config["tables"].items():
            columns = list(spec["columns"])
            definitions = ", ".join(f"`{name}` {types[kind]}" for name, kind in spec["columns"].items())
            lines.append(f"CREATE TABLE `{table}` ({definitions});")
            fields = ", ".join(f"`{name}`" for name in columns)
            for row in self._rows(table, columns, 10000):
                values = ", ".join(self._sql_literal(row[name]) for name in columns)
                lines.append(f"INSERT INTO `{table}` ({fields}) VALUES ({values});")
        lines.append("COMMIT;")
        return ("\n".join(lines) + "\n").encode("utf-8")
