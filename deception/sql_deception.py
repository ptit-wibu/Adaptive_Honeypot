"""Recognize a bounded SQLi vocabulary and issue only generated decoy reads.

This is not an SQL engine. Expressions, joins, writes, multiple statements and
arbitrary WHERE clauses are deliberately outside its supported vocabulary.
"""
from dataclasses import dataclass
import re


_NAME = r"(?:`[A-Za-z][A-Za-z0-9_]{0,63}`|[A-Za-z][A-Za-z0-9_]{0,63})"
_QUALIFIED = rf"{_NAME}(?:\s*\.\s*{_NAME})?"


@dataclass(frozen=True)
class SqlResult:
    body: dict
    status_code: int
    phase: str
    resource: str | None = None
    record_count: int = 0
    sensitive: bool = False


class SqlDeception:
    def __init__(self, database):
        self.database = database

    @staticmethod
    def _name(value):
        return value.strip().strip('`')

    def _table(self, value):
        parts = re.split(r"\s*\.\s*", value)
        if len(parts) == 2:
            if self._name(parts[0]).lower() != self.database.config["name"].lower():
                raise ValueError("Unknown database")
            return self.database.canonical_table(self._name(parts[1]))
        return self.database.canonical_table(self._name(parts[0]))

    def _error(self, query):
        body = self.database.world.value("honeytoken.templates.error", query_preview=query[:80])
        return SqlResult(body=body, status_code=500, phase="PROBING")

    def _response(self, query, rows, *, phase="DATA_DISCOVERY", resource=None, sensitive=False, **extra):
        # Products keeps the current NexStore results renderer useful while
        # records preserves exact named columns for API clients.
        products = []
        for index, row in enumerate(rows, 1):
            values = list(row.values())
            products.append({"id": index, "name": str(values[0]) if values else "",
                             "price": str(values[1]) if len(values) > 1 else "",
                             "description": " | ".join(f"{k}: {v}" for k, v in row.items()),
                             "category": resource or "Database"})
        body = {"status": "success", "query": query, "total": len(rows), "records": rows,
                "products": products, **extra}
        return SqlResult(body, 200, phase, resource, len(rows), sensitive and bool(rows))

    def respond(self, query):
        if not isinstance(query, str):
            raise TypeError("SQL query must be a string")
        if not query or len(query) > self.database.config["max_query_length"] or '\x00' in query:
            return self._error(query)
        text = query.strip()
        # Only terminal comments are accepted. Never interpret comment bodies.
        text = re.split(r"--(?:\s|$)|#", text, maxsplit=1)[0].strip()
        if ';' in text or '/*' in text or '*/' in text:
            return self._error(query)
        union = re.search(r"\bunion\s+(?:all\s+)?select\b", text, re.I)
        if union:
            text = 'SELECT' + text[union.end():]
        try:
            return self._respond(query, text)
        except (ValueError, OverflowError):
            return self._error(query)

    def _respond(self, original, text):
        db = self.database
        info = {"database": db.config["name"], "version": db.config["version"],
                "current_user": db.config["current_user"]}
        probes = {"@@version", "version()", "database()", "schema()", "current_user()", "user()"}
        fingerprint = re.sub(r"^select\s+", "", text, flags=re.I)
        terms = [re.sub(r"\s+", "", term).lower() for term in fingerprint.split(',')]
        if terms and all(term in probes for term in terms):
            return self._response(original, [info], phase="EXPLOITATION", resource=db.config["name"], **info)

        if re.fullmatch(r"show\s+databases", text, re.I):
            names = ["information_schema", db.config["name"]]
            return self._response(original, [{"database": name} for name in names], databases=names)
        if re.fullmatch(r"show\s+tables", text, re.I):
            rows = db.table_metadata()
            return self._response(original, rows, tables=[row["table_name"] for row in rows])
        show_columns = re.fullmatch(rf"(?:show\s+columns\s+from|describe|desc)\s+({_QUALIFIED})", text, re.I)
        if show_columns:
            table = self._table(show_columns[1])
            rows = db.column_metadata(table)
            return self._response(original, rows, resource=table, columns=[r["column_name"] for r in rows])

        metadata = re.fullmatch(
            r"select\s+(?P<fields>[\w`,\s*]+)\s+from\s+`?information_schema`?\s*\.\s*`?(?P<kind>tables|columns)`?"
            r"(?:\s+where\s+(?P<where>.+))?", text, re.I,
        )
        if metadata:
            kind = metadata['kind'].lower()
            where = metadata['where']
            table = None
            if where:
                if kind == 'tables':
                    match = re.fullmatch(r"table_schema\s*=\s*(?:database\s*\(\s*\)|'([^']+)'|\"([^\"]+)\")", where, re.I)
                    if not match:
                        raise ValueError("Unsupported metadata predicate")
                    schema = match[1] or match[2]
                    if schema and schema.lower() != db.config['name'].lower():
                        return self._response(original, [], tables=[])
                else:
                    match = re.fullmatch(r"table_name\s*=\s*['\"]([A-Za-z][A-Za-z0-9_]*)['\"]", where, re.I)
                    if not match:
                        raise ValueError("Unsupported metadata predicate")
                    table = db.canonical_table(match[1])
            if kind == 'tables':
                rows = db.table_metadata()
                extra = {"tables": [r['table_name'] for r in rows]}
            else:
                rows = db.column_metadata(table) if table else [c for t in db.config['tables'] for c in db.column_metadata(t)]
                extra = {"columns": [r['column_name'] for r in rows]}
            fields = [self._name(p).lower() for p in metadata['fields'].split(',')]
            allowed = {'table_name','table_schema','table_rows'} if kind == 'tables' else {'table_name','column_name','data_type','ordinal_position'}
            if fields != ['*']:
                if any(f not in allowed for f in fields) or len(fields) != len(set(fields)):
                    raise ValueError("Unsupported metadata column")
                rows = [{f: row[f] for f in fields} for row in rows]
            return self._response(original, rows, resource=table, **extra)

        selected = re.fullmatch(
            rf"select\s+(?P<columns>\*|{_NAME}(?:\s*,\s*{_NAME})*)\s+from\s+(?P<table>{_QUALIFIED})"
            r"(?:\s+limit\s+(?P<first>\d{1,18})(?:(?:\s*,\s*(?P<count>\d{1,18}))|(?:\s+offset\s+(?P<offset>\d{1,18})))?)?",
            text, re.I,
        )
        if not selected:
            raise ValueError("Unsupported query")
        table = self._table(selected['table'])
        columns = [self._name(c) for c in selected['columns'].split(',')]
        limit, offset = None, 0
        if selected['first'] is not None:
            limit = int(selected['first'])
        if selected['count'] is not None:
            offset, limit = limit, int(selected['count'])
        elif selected['offset'] is not None:
            offset = int(selected['offset'])
        rows = db.read_rows(table, columns, limit=limit, offset=offset)
        sensitive = db.is_sensitive(table) and bool(rows)
        return self._response(original, rows, phase="EXFILTRATION" if sensitive else "DATA_DISCOVERY",
                              resource=table, sensitive=sensitive,
                              columns=db.canonical_columns(table, columns),
                              available_total=db.row_count(table), offset=offset)
