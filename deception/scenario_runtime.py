"""Shared KB1/KB3 resources. Payloads never become host paths or SQL statements."""
from dataclasses import dataclass, field
import csv
import io
import json
from pathlib import Path
import re
from urllib.parse import parse_qs, unquote, urlsplit

from deception.decoy_database import DecoyDatabase
from deception.sql_deception import SqlDeception
from deception.virtual_filesystem import (
    GeneratedContent, VirtualFilesystem, VirtualFilesystemError,
    VirtualFileNotFound, VirtualIsDirectory, VirtualAccessDenied,
)


@dataclass
class ScenarioResponse:
    body: bytes
    status_code: int = 200
    content_type: str = 'application/json; charset=utf-8'
    scenario_id: str = ''
    phase: str = 'PROBING'
    resource: str = ''
    record_count: int = 0
    sensitive: bool = False
    token_id: str | None = None
    headers: dict[str, str] = field(default_factory=dict)


class ScenarioRuntime:
    def __init__(self, world, database_path, telemetry_path):
        self.world = world
        self.config = world.value('scenarios')
        if Path(database_path).resolve() == Path(telemetry_path).resolve():
            raise ValueError('Decoy database must be separate from the telemetry database')
        self.database = DecoyDatabase(world, database_path)
        self.sql = SqlDeception(self.database)
        self.filesystem = VirtualFilesystem(
            world, {'csv': self._csv, 'sql_dump': self._dump},
            max_content_bytes=self.config['max_response_bytes'],
        )
        raw = world.raw_value('filesystem')
        self.file_urls = [self.filesystem.normalize(entry['path']) for entry in raw['files'].values()]
        self.file_urls += [self.filesystem.normalize(p) for p in raw.get('aliases', {})]

    def _csv(self, entry, context):
        table = entry['source_table']
        body = self.database.export_csv(table)
        # Keep the underlying rows intact; a separate export-reference column
        # correlates artifacts without inventing external token callbacks.
        if context.get('export_reference'):
            rows = csv.DictReader(io.StringIO(body.decode('utf-8')))
            output = io.StringIO(newline='')
            writer = csv.DictWriter(output, fieldnames=[*rows.fieldnames, 'export_reference'])
            writer.writeheader()
            writer.writerows({**row, 'export_reference': context['export_reference']} for row in rows)
            body = output.getvalue().encode('utf-8')
        return GeneratedContent(body, self.database.row_count(table))

    def _dump(self, entry, context):
        body = self.database.sql_dump()
        if context.get('export_reference'):
            body = f"-- export_reference: {context['export_reference']}\n".encode() + body
        return GeneratedContent(body, self.database.total_rows())

    @staticmethod
    def _json(data, **kwargs):
        return ScenarioResponse(json.dumps(data, ensure_ascii=False).encode('utf-8'), **kwargs)

    def _file_error(self, key, status, resource):
        return ScenarioResponse(
            self.world.value('filesystem.errors.' + key).encode('utf-8'), status,
            'text/plain; charset=utf-8', 'KB3', 'PROBING', resource or 'file-request',
        )

    def _request_error(self, message, status, resource, scenario_id='KB1', **kwargs):
        return self._json({'status': 'error', 'message': message}, status_code=status,
                          resource=resource, scenario_id=scenario_id, **kwargs)

    def is_file_request(self, path):
        if path in self.config['file_paths']:
            return True
        decoded = unquote(path).replace('\\', '/')
        if '..' in decoded.split('/'):
            return True
        try:
            normalized = self.filesystem.normalize(path, decode_depth=1)
        except VirtualFilesystemError:
            return False
        return any(normalized == p or normalized.startswith(p.rstrip('/') + '/') for p in self.file_urls)

    def read_file(self, target, credential_supplier, *, head=False):
        try:
            self.filesystem.describe(target, decode_depth=1)
            # Issuance is persisted and reused by Web and FTP. It is not a reuse event.
            credential = credential_supplier()
            context = {'username': credential.username, 'password': credential.password,
                       'export_reference': credential.token_id}
            result = self.filesystem.read(target, context=context, decode_depth=1)
        except VirtualFilesystemError as exc:
            key = ('not_found' if isinstance(exc, VirtualFileNotFound) else
                   'directory' if isinstance(exc, VirtualIsDirectory) else
                   'denied' if isinstance(exc, VirtualAccessDenied) else 'bad_request')
            return self._file_error(key, exc.status_code, target[:512])
        filename = result.canonical_path.rsplit('/', 1)[-1]
        headers = {}
        if filename.endswith(('.csv', '.sql')):
            # Canonical catalog names, never an attacker-controlled header value.
            filename = re.sub(r'[^A-Za-z0-9_.-]', '_', filename)
            headers['Content-Disposition'] = f'attachment; filename="{filename}"'
        disclosed = result.sensitive and not head
        return ScenarioResponse(
            result.body, 200, result.content_type, 'KB3',
            'EXFILTRATION' if disclosed else 'DATA_DISCOVERY',
            result.canonical_path, result.record_count, disclosed,
            credential.token_id if disclosed else None, headers,
        )

    def prepare(self, method, path, query, body, headers, credential_supplier):
        if not self.config['enabled']:
            return None
        file_request = self.is_file_request(path)
        if not file_request and path not in self.config['sql_search_paths']:
            return None
        if len(body) + len(query.encode('utf-8')) > self.config['max_request_bytes']:
            return self._request_error('Request too large', 413, path, scenario_id='KB3' if file_request else 'KB1')
        try:
            params = parse_qs(query, keep_blank_values=True, max_num_fields=64)
            content_type = headers.get('content-type', '').split(';', 1)[0]
            if body and content_type == 'application/json':
                document = json.loads(body)
                if not isinstance(document, dict):
                    raise ValueError('Expected object')
                for key, value in document.items():
                    if isinstance(value, str):
                        params.setdefault(key, []).append(value)
            elif body:
                for key, values in parse_qs(body.decode('utf-8'), keep_blank_values=True, max_num_fields=64).items():
                    params.setdefault(key, []).extend(values)
        except (ValueError, UnicodeError):
            if file_request:
                return self._file_error('bad_request', 400, path)
            return self._request_error('Invalid request', 400, path)

        if file_request:
            if method not in ('GET', 'HEAD'):
                result = self._file_error('method', 405, path)
                result.headers['Allow'] = 'GET, HEAD'
                return result
            target = path
            if path in self.config['file_paths']:
                values = [v for key in self.config['file_parameters'] for v in params.get(key, [])]
                if len(values) != 1 or not values[0]:
                    return self._file_error('bad_request', 400, path)
                target = values[0]
            return self.read_file(target, credential_supplier, head=method == 'HEAD')

        if method not in ('GET', 'POST', 'HEAD'):
            return self._request_error('Method not allowed', 405, path, headers={'Allow': 'GET, POST, HEAD'})
        values = params.get('q', [''])
        if len(values) != 1:
            return self._request_error('Ambiguous query', 400, path)
        value = values[0]
        # Existing XSS handling remains in the legacy deception path.
        if re.search(r'<(?:script|img|svg)\b', value, re.I):
            return None
        if not re.search(r"\b(?:select|union|show|describe|desc|insert|update|delete|drop|attach|pragma)\b|information_schema|@@version|(?:version|database|schema|current_user)\s*\(|['\"]", value, re.I):
            products = self.world.value('web.products')
            matches = [p for p in products if value.lower() in ' '.join(str(p[k]) for k in ('name','description','category')).lower()]
            return self._json({'query': value, 'total': len(matches), 'products': matches})
        result = self.sql.respond(value)
        token_id = None
        if result.sensitive:
            token_id = credential_supplier().token_id
            result.body['export_reference'] = token_id
        response = self._json(result.body, status_code=result.status_code, scenario_id='KB1',
                             phase=result.phase if method != 'HEAD' else 'DATA_DISCOVERY',
                             resource=result.resource or 'sql-probe', record_count=result.record_count,
                             sensitive=result.sensitive and method != 'HEAD',
                             token_id=token_id if method != 'HEAD' else None)
        if len(response.body) > self.config['max_response_bytes']:
            return self._request_error('Result exceeds response limit', 413, response.resource)
        return response

    @staticmethod
    def legacy_file_target(payload):
        """Compatibility for direct HoneytokenManager callers; HTTP has parsed input."""
        text = payload.decode('utf-8', errors='replace').strip()
        if re.match(r'^(GET|POST|HEAD)\s', text):
            target = text.split(' ', 2)[1]
            parts = urlsplit(target)
            params = parse_qs(parts.query, max_num_fields=64)
            return (params.get('file') or params.get('path') or [unquote(parts.path)])[0]
        return text
