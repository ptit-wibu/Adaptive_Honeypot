"""A catalog-only filesystem: no attacker-controlled host filesystem operations.

Paths use POSIX semantics even on Windows. HTTP adapters must state whether input
still needs percent decoding: decoded query values use ``decode_depth=0``; raw
URL paths normally use 1. Two explicit rounds are supported for encoded probes.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
import re
from typing import Any, Callable, Mapping
from urllib.parse import unquote


class VirtualFilesystemError(Exception):
    """Base class for expected virtual filesystem failures."""
    status_code = 400


class VirtualPathError(VirtualFilesystemError, ValueError):
    pass


class VirtualFileNotFound(VirtualFilesystemError, FileNotFoundError):
    status_code = 404


class VirtualIsDirectory(VirtualFilesystemError, IsADirectoryError):
    status_code = 403


class VirtualNotDirectory(VirtualFilesystemError, NotADirectoryError):
    pass


class VirtualAccessDenied(VirtualFilesystemError, PermissionError):
    status_code = 403


@dataclass(frozen=True)
class GeneratedContent:
    body: bytes
    record_count: int = 0


@dataclass(frozen=True)
class VirtualFileResult:
    body: bytes
    content_type: str
    canonical_path: str
    sensitive: bool
    record_count: int = 0


@dataclass(frozen=True)
class VirtualDirectoryEntry:
    name: str
    canonical_path: str
    is_directory: bool


Generator = Callable[[Mapping[str, Any], Mapping[str, Any]], GeneratedContent | bytes]


class VirtualFilesystem:
    """Resolve paths and serve only explicitly configured fake resources.

    ``world`` may be DecoyWorld or a plain filesystem mapping for tests. Text
    templates in DecoyWorld are rendered through its existing bounded renderer;
    the fallback mapping renderer substitutes named scalar placeholders once.
    Generator callbacks are application code, never expressions from YAML.
    """

    def __init__(
        self,
        world,
        generators: Mapping[str, Generator] | None = None,
        *,
        max_content_bytes: int = 2 * 1024 * 1024,
        max_path_length: int = 4096,
    ):
        for name, value in (('max_content_bytes', max_content_bytes), ('max_path_length', max_path_length)):
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise ValueError(f'{name} must be a positive integer')
        self.world = world
        config = dict(world) if isinstance(world, Mapping) else world.raw_value('filesystem')
        self._config = deepcopy(config)
        if not isinstance(self._config, dict):
            raise ValueError('filesystem must be a mapping')
        self.max_content_bytes = max_content_bytes
        self.max_path_length = max_path_length
        self.generators = dict(generators or {})
        self.working_directory = '/'
        configured_cwd = self._config.get('working_directory', '/var/www/html/uploads')
        self.working_directory = self.normalize(configured_cwd)
        self._files: dict[str, tuple[str, dict[str, Any]]] = {}
        self._directories: set[str] = {'/'}
        self._aliases: dict[str, str] = {}

        def add_directory(path):
            while path not in self._directories:
                self._directories.add(path)
                path = path.rsplit('/', 1)[0] or '/'

        add_directory(self.working_directory)
        directories = self._config.get('directories', [])
        if not isinstance(directories, list):
            raise ValueError('filesystem.directories must be a list')
        for path in directories:
            add_directory(self.normalize(path))

        files = self._config.get('files', {})
        if not isinstance(files, dict):
            raise ValueError('filesystem.files must be a mapping')
        for key, entry in files.items():
            if not isinstance(key, str) or '.' in key or not isinstance(entry, dict):
                raise ValueError('filesystem file IDs must be strings without dots and entries must be mappings')
            path = self.normalize(entry.get('path'))
            entry_type = entry.get('type', 'file')
            if entry_type == 'directory':
                add_directory(path)
                continue
            if entry_type != 'file':
                raise ValueError(f'Unsupported virtual entry type: {key}')
            sources = [field for field in ('content', 'template', 'template_ref', 'generator') if field in entry]
            if len(sources) != 1:
                raise ValueError(f'Virtual file {key} must have exactly one content source')
            if path in self._files or path in self._directories:
                raise ValueError(f'Duplicate virtual resource: {path}')
            content_type = entry.get('content_type', 'text/plain; charset=utf-8')
            if not isinstance(content_type, str) or not content_type or '\r' in content_type or '\n' in content_type:
                raise ValueError(f'Invalid virtual content type: {key}')
            if not isinstance(entry.get('sensitive', False), bool) or not isinstance(entry.get('readable', True), bool):
                raise ValueError(f'Virtual readable/sensitive flags must be booleans: {key}')
            if 'generator' in entry and entry['generator'] not in self.generators:
                raise ValueError(f'Unknown virtual file generator: {entry["generator"]}')
            self._files[path] = (key, deepcopy(entry))
            add_directory(path.rsplit('/', 1)[0] or '/')
        if self._directories.intersection(self._files):
            raise ValueError('A virtual resource cannot be both a file and a directory')

        aliases = self._config.get('aliases', {})
        if not isinstance(aliases, dict):
            raise ValueError('filesystem.aliases must be a mapping')
        for source, target in aliases.items():
            source, target = self.normalize(source), self.normalize(target)
            if source == '/' or source == target or source in self._aliases:
                raise ValueError(f'Invalid or duplicate virtual alias: {source}')
            if source in self._files or source in self._directories:
                raise ValueError(f'Virtual alias shadows a resource: {source}')
            self._aliases[source] = target
        for source in self._aliases:
            try:
                target = self._canonical(source)
            except VirtualPathError as exc:
                raise ValueError(f'Invalid virtual alias: {source}') from exc
            if target not in self._files and target not in self._directories:
                raise ValueError(f'Virtual alias target does not exist: {source}')

    def normalize(self, path: str, *, decode_depth: int = 0) -> str:
        """Normalize syntactically without reading disk or resolving real links."""
        if not isinstance(decode_depth, int) or isinstance(decode_depth, bool) or decode_depth not in (0, 1, 2):
            raise VirtualPathError('decode_depth must be 0, 1 or 2')
        if not isinstance(path, str) or not path or len(path) > self.max_path_length:
            raise VirtualPathError('Invalid or oversized virtual path')
        try:
            for _ in range(decode_depth):
                path = unquote(path, encoding='utf-8', errors='strict')
        except UnicodeError as exc:
            raise VirtualPathError('Invalid path encoding') from exc
        if not path or len(path) > self.max_path_length or any(ord(c) < 32 or ord(c) == 127 for c in path):
            raise VirtualPathError('Control characters are not allowed in a virtual path')
        path = path.replace('\\', '/')
        # A drive-looking name belongs to the catalog, never to Windows itself.
        if re.match(r'^[A-Za-z]:/', path):
            path = '/' + path[0].upper() + path[1:]
        elif re.match(r'^[A-Za-z][A-Za-z0-9+.-]*:', path):
            raise VirtualPathError('URI schemes are not supported')
        if not path.startswith('/'):
            path = self.working_directory.rstrip('/') + '/' + path
        parts: list[str] = []
        for part in path.split('/'):
            if part in ('', '.'):
                continue
            if part == '..':
                if parts:
                    parts.pop()
            else:
                parts.append(part)
        return '/' + '/'.join(parts)

    def _canonical(self, normalized: str) -> str:
        visited: set[str] = set()
        current = normalized
        for _ in range(len(self._aliases) + 1):
            if current in visited:
                raise VirtualPathError('Cyclic virtual alias')
            visited.add(current)
            candidates = [alias for alias in self._aliases if current == alias or current.startswith(alias + '/')]
            if not candidates:
                return current
            alias = max(candidates, key=len)
            current = self.normalize(self._aliases[alias].rstrip('/') + current[len(alias):])
        raise VirtualPathError('Virtual alias expansion limit exceeded')

    def resolve(self, path: str, *, decode_depth: int = 0) -> str:
        return self._canonical(self.normalize(path, decode_depth=decode_depth))

    def _render(self, key: str, entry: Mapping[str, Any], context: Mapping[str, Any]) -> str:
        field = 'template' if 'template' in entry else 'content'
        if not isinstance(self.world, Mapping):
            reference = entry.get('template_ref', f'filesystem.files.{key}.{field}')
            return self.world.value(reference, **context)
        if 'template_ref' in entry:
            parts = entry['template_ref'].split('.')
            if parts[0] != 'filesystem':
                raise ValueError('Mapping-backed templates can reference filesystem only')
            text = self._config
            for part in parts[1:]:
                text = text[part]
        else:
            text = entry[field]
        if not isinstance(text, str):
            raise ValueError(f'Virtual file content must render to text: {key}')

        def replace(match):
            variable = match.group(1)
            if variable not in context:
                raise ValueError(f'Missing virtual file template variable: {variable}')
            return str(context[variable])

        return re.sub(r'\$\{([A-Za-z_][A-Za-z_0-9]*)\}', replace, text)

    def _lookup(self, path: str, *, decode_depth: int = 0):
        canonical = self.resolve(path, decode_depth=decode_depth)
        if canonical in self._directories:
            raise VirtualIsDirectory(canonical)
        if canonical not in self._files:
            raise VirtualFileNotFound(canonical)
        key, entry = self._files[canonical]
        if not entry.get('readable', True):
            raise VirtualAccessDenied(canonical)
        return canonical, key, entry

    def describe(self, path: str, *, decode_depth: int = 0) -> dict[str, Any]:
        """Validate a readable catalog file without rendering or generating it.

        Return independent metadata so callers can inspect it before issuing
        request-specific credentials without mutating the shared catalog.
        """
        canonical, _, entry = self._lookup(path, decode_depth=decode_depth)
        return {**deepcopy(entry), 'canonical_path': canonical}

    def read(self, path: str, context: Mapping[str, Any] | None = None, *, decode_depth: int = 0) -> VirtualFileResult:
        canonical, key, entry = self._lookup(path, decode_depth=decode_depth)
        context = dict(context or {})
        if 'generator' in entry:
            generated = self.generators[entry['generator']](deepcopy(entry), context)
            if isinstance(generated, bytes):
                generated = GeneratedContent(generated)
            if not isinstance(generated, GeneratedContent):
                raise ValueError('Virtual generator must return bytes or GeneratedContent')
        else:
            text = self._render(key, entry, context)
            if not isinstance(text, str):
                raise ValueError(f'Virtual file content must render to text: {key}')
            generated = GeneratedContent(text.encode('utf-8'))
        if not isinstance(generated.body, bytes) or not isinstance(generated.record_count, int) or isinstance(generated.record_count, bool) or generated.record_count < 0:
            raise ValueError('Invalid generated virtual content')
        if len(generated.body) > self.max_content_bytes:
            raise VirtualAccessDenied('Virtual response exceeds configured size limit')
        return VirtualFileResult(
            body=generated.body,
            content_type=entry.get('content_type', 'text/plain; charset=utf-8'),
            canonical_path=canonical,
            sensitive=entry.get('sensitive', False),
            record_count=generated.record_count,
        )

    def listdir(self, path: str, *, decode_depth: int = 0) -> list[VirtualDirectoryEntry]:
        canonical = self.resolve(path, decode_depth=decode_depth)
        if canonical in self._files:
            raise VirtualNotDirectory(canonical)
        if canonical not in self._directories:
            raise VirtualFileNotFound(canonical)
        entries = []
        for child in self._directories | set(self._files):
            if child == canonical:
                continue
            parent, _, name = child.rpartition('/')
            if (parent or '/') == canonical:
                entries.append(VirtualDirectoryEntry(name, child, child in self._directories))
        return sorted(entries, key=lambda entry: entry.name)
