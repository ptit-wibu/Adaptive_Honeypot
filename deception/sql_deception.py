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
    resource: str | None = None
    record_count: int = 0
    sensitive: bool = False


class SqlDeception:
    def __init__(self, database):
        self.database = database

    def search(self, query):
        """Mô phỏng SELECT id,name,price,description,category ... LIKE '%q%'.

        Chỉ hỗ trợ UNION SELECT kết thúc bằng comment, không chạy SQL đầu vào.
        """
        fields = ('id', 'name', 'price', 'description', 'category')
        products = self.database.read_rows('products')
        if len(query) > self.database.config['max_query_length'] or '\x00' in query:
            return self._error()
        match = re.search(r"\bUNION\s+(?:ALL\s+)?SELECT\s+", query, re.I)
        if not match and "'" not in query:
            return self._response([p for p in products if query.lower() in p['name'].lower()])
        if not match:
            return self._error()
        prefix = re.split(r"['\"]", query[:match.start()], maxsplit=1)[0].strip()
        expression = self._strip_comment(query[match.end():])
        # Split only outside string literals; quoted commas remain literal values.
        parts = re.split(r'\s+FROM\s+', expression, maxsplit=1, flags=re.I)
        term_pattern = r"(?:'(?:[^']|'')*'|-?\d+(?:\.\d+)?|@@version|[A-Za-z_][A-Za-z_0-9]*(?:\(\))?|`[A-Za-z_][A-Za-z_0-9]*`)"
        if not re.fullmatch(rf'\s*{term_pattern}(?:\s*,\s*{term_pattern})*\s*', parts[0], re.I):
            return self._error()
        terms = re.findall(term_pattern, parts[0], re.I)
        terms = [term.strip() for term in terms]
        if len(terms) != len(fields) or ';' in expression or '/*' in expression:
            return self._error()
        literals, selected = {}, []
        for index, term in enumerate(terms):
            if re.fullmatch(r"NULL|-?\d+(?:\.\d+)?|'(?:[^']|'')*'", term, re.I):
                literals[index] = (None if term.upper() == 'NULL' else
                                   term[1:-1].replace("''", "'") if term.startswith("'") else
                                   float(term) if '.' in term else int(term))
            else:
                selected.append(term)
        if selected:
            result = self.respond('SELECT ' + ','.join(dict.fromkeys(selected)) +
                                  (' FROM ' + parts[1] if len(parts) == 2 else ''))
            if result.status_code != 200:
                return result
            rows = result.body['data']
        elif len(parts) == 2:
            return self._error()
        else:
            result = self._response([{}])
            rows = [{}]
        output = [p for p in products if prefix.lower() in p['name'].lower()]
        for row in rows:
            mapped = {}
            values = {key.lower(): value for key, value in row.items()}
            probes = {'@@version': 'version', 'version()': 'version',
                      'database()': 'database', 'schema()': 'database',
                      'current_user()': 'current_user', 'user()': 'current_user'}
            for index, term in enumerate(terms):
                if index in literals:
                    value = literals[index]
                else:
                    key = term.strip('`').lower()
                    key = probes.get(key, key)
                    if key not in values:
                        return self._error()
                    value = values[key]
                mapped[fields[index]] = value
            output.append(mapped)
        if not re.search(r'\bUNION\s+ALL\b', query, re.I):
            output = [row for i, row in enumerate(output) if row not in output[:i]]
        return self._response(output, resource=result.resource, sensitive=result.sensitive)

    @staticmethod
    def _strip_comment(text):
        # Skip quoted strings so '--' or '#' inside a value stays literal.
        for token in re.finditer(r"'(?:[^']|'')*'|\"(?:[^\"]|\"\")*\"|--(?=\s|$)|#", text):
            if token[0].startswith(('--', '#')):
                return text[:token.start()].strip()
        return text.strip()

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

    def _error(self):
        body = self.database.world.value("web.responses.search_error")
        return SqlResult(body=body, status_code=500)

    def _response(self, rows, *, resource=None, sensitive=False):
        # Giữ nguyên tên cột và kiểu dữ liệu như API serialize các dòng truy vấn.
        # Không ép metadata thành sản phẩm hay tiết lộ thêm dữ liệu ngoài kết quả.
        body = {"data": rows, "total": len(rows)}
        return SqlResult(body, 200, resource, len(rows), sensitive and bool(rows))

    def respond(self, query):
        if not isinstance(query, str):
            raise TypeError("SQL query must be a string")
        if not query or len(query) > self.database.config["max_query_length"] or '\x00' in query:
            return self._error()
        text = query.strip()
        # Only terminal comments are accepted. Never interpret comment bodies.
        text = self._strip_comment(text)
        if ';' in text or '/*' in text or '*/' in text:
            return self._error()
        union = re.search(r"\bunion\s+(?:all\s+)?select\b", text, re.I)
        if union:
            text = 'SELECT' + text[union.end():]
        try:
            return self._respond(text)
        except (ValueError, OverflowError):
            return self._error()

    def _respond(self, text):
        db = self.database
        info = {"database": db.config["name"], "version": db.config["version"],
                "current_user": db.config["current_user"]}
        probes = {"@@version": "version", "version()": "version",
                  "database()": "database", "schema()": "database",
                  "current_user()": "current_user", "user()": "current_user"}
        fingerprint = re.sub(r"^select\s+", "", text, flags=re.I)
        terms = [re.sub(r"\s+", "", term).lower() for term in fingerprint.split(',')]
        if terms and all(term in probes for term in terms):
            row = {probes[term]: info[probes[term]] for term in terms}
            return self._response([row], resource=db.config["name"])

        if re.fullmatch(r"show\s+databases", text, re.I):
            names = ["information_schema", db.config["name"]]
            return self._response([{"database": name} for name in names])
        if re.fullmatch(r"show\s+tables", text, re.I):
            rows = db.table_metadata()
            return self._response(rows)
        show_columns = re.fullmatch(rf"(?:show\s+columns\s+from|describe|desc)\s+({_QUALIFIED})", text, re.I)
        if show_columns:
            table = self._table(show_columns[1])
            rows = [{'Field': c['column_name'], 'Type': c['data_type'], 'Null': 'YES',
                     'Key': '', 'Default': None, 'Extra': ''} for c in db.column_metadata(table)]
            return self._response(rows, resource=table)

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
                        return self._response([])
                else:
                    match = re.fullmatch(r"table_name\s*=\s*['\"]([A-Za-z][A-Za-z0-9_]*)['\"]", where, re.I)
                    if not match:
                        raise ValueError("Unsupported metadata predicate")
                    table = db.canonical_table(match[1])
            if kind == 'tables':
                rows = db.table_metadata()
            else:
                rows = db.column_metadata(table) if table else [c for t in db.config['tables'] for c in db.column_metadata(t)]
            fields = [self._name(p).lower() for p in metadata['fields'].split(',')]
            allowed = {'table_name','table_schema','table_rows'} if kind == 'tables' else {'table_name','column_name','data_type','ordinal_position'}
            if fields != ['*']:
                if any(f not in allowed for f in fields) or len(fields) != len(set(fields)):
                    raise ValueError("Unsupported metadata column")
                rows = [{f: row[f] for f in fields} for row in rows]
            return self._response(rows, resource=table)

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
        return self._response(rows, resource=table, sensitive=sensitive)
