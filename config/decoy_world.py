"""Đọc dữ liệu mồi; không quyết định detection, action hay xác thực."""
from copy import deepcopy
from functools import lru_cache
from pathlib import Path

import yaml
import re


@lru_cache(maxsize=1)
def _load():
    with Path(__file__).with_suffix('.yaml').open(encoding='utf-8') as stream:
        data = yaml.safe_load(stream)
    if not isinstance(data, dict):
        raise ValueError('Decoy configuration must be a mapping')
    return data


def value(section, key):
    """Trả bản sao để một instance không sửa dữ liệu của instance khác."""
    return deepcopy(_load()[section][key])


def render(key, **context):
    """Điền dữ liệu vào template một lần rồi trả bytes UTF-8.

    Giá trị được chèn không được render lại, kể cả khi chứa dấu ngoặc nhọn.
    Thiếu biến sẽ báo KeyError thay vì âm thầm trả phản hồi sai.
    """
    return value('templates', key).format_map(context).encode('utf-8')


def byte_values(section, key):
    """Chuyển các chuỗi phản hồi thành bytes, giữ thứ tự dict/list và CRLF."""
    def encode(item):
        if isinstance(item, str):
            return item.encode('utf-8')
        if isinstance(item, list):
            return [encode(entry) for entry in item]
        if isinstance(item, dict):
            return {name: encode(entry) for name, entry in item.items()}
        raise ValueError('Response values must be strings, lists or mappings')
    return encode(value(section, key))


class DecoyWorld:
    """Giao diện đọc cấu hình cho các module SQL/VFS được chuyển sang."""
    def __init__(self, path=None):
        self._data = _load() if path is None else yaml.safe_load(Path(path).read_text(encoding='utf-8'))

    def raw_value(self, path):
        data = self._data
        for key in path.split('.'):
            data = data[key]
        return deepcopy(data)

    def value(self, path, **variables):
        database = self._data['decoy_database']
        context = {
            'server_header': self._data['web']['server_header'],
            'database_name': database['name'], 'database_version': database['version'],
            'database_user': database['current_user'].split('@', 1)[0],
            'database_password': database['password'], **variables,
        }
        def replace(item):
            if isinstance(item, dict):
                return {key: replace(child) for key, child in item.items()}
            if isinstance(item, list):
                return [replace(child) for child in item]
            if isinstance(item, str):
                return re.sub(r'\$\{([A-Za-z_][A-Za-z_0-9]*)\}',
                              lambda match: str(context[match[1]]), item)
            return item
        return replace(self.raw_value(path))


decoy_world = DecoyWorld()
