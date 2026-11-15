"""Nạp dữ liệu mồi một lần và thay biến trong mẫu, không thực thi biểu thức."""
from copy import deepcopy
from pathlib import Path
import re

import yaml


class DecoyWorld:
    """Đọc cấu hình mồi và tạo giá trị độc lập cho từng nơi sử dụng."""

    def __init__(self, path=None):
        # Mặc định đọc YAML cùng thư mục; có thể truyền đường dẫn khác khi kiểm thử.
        self.path = Path(path) if path is not None else Path(__file__).with_suffix('.yaml')
        try:
            self._data = yaml.safe_load(self.path.read_text(encoding='utf-8'))
        except (OSError, yaml.YAMLError) as exc:
            raise ValueError(f'Cannot load decoy world: {self.path}: {exc}') from exc
        self._validate()

    def _raw(self, path):
        """Tìm giá trị theo khóa dạng 'web.responses' trong cấu hình đã nạp."""
        value = self._data
        try:
            for key in path.split('.'):
                value = value[key]
        except (KeyError, TypeError) as exc:
            raise ValueError(f'Missing decoy setting: {path}') from exc
        return value

    def raw_value(self, path):
        """Sao chép mẫu gốc trước khi có các biến riêng của request."""
        # Nơi gọi có thể sửa list/dict lồng nhau mà không đổi cấu hình dùng chung.
        return deepcopy(self._raw(path))

    def _validate(self):
        # Phát hiện cấu hình sai hoặc thiếu ngay khi nạp.
        if not isinstance(self._data, dict) or self._data.get('version') != 1:
            raise ValueError('decoy_world must be a mapping with version: 1')
        required = {
            'honeytoken': dict, 'honeytoken.templates': dict,
            'honeytoken.static_credential': dict, 'filesystem.env': str,
            'services.responses': dict, 'services.profiles': list,
            'web.products': list, 'web.responses': dict, 'web.login': dict,
            'web.server_header': str, 'banners': dict, 'brand': dict,
            'honeytoken.static_credential.token_id': str,
            'decoy_database': dict, 'scenarios': dict,
        }
        for path, kind in required.items():
            value = self._raw(path)
            if not isinstance(value, kind) or not value:
                raise ValueError(f'{path} must be a non-empty {kind.__name__}')
        for key in ('name', 'version', 'current_user', 'password'):
            if not isinstance(self._raw('decoy_database.' + key), str):
                raise ValueError(f'decoy_database.{key} must be text')
        if not isinstance(self._raw('scenarios.enabled'), bool):
            raise ValueError('scenarios.enabled must be a boolean')
        for key in ('sql_search_paths', 'file_paths', 'file_parameters'):
            values = self._raw('scenarios.' + key)
            if not isinstance(values, list) or not values or any(not isinstance(v, str) or not v for v in values):
                raise ValueError(f'scenarios.{key} must be a non-empty string list')
        for key in ('max_request_bytes', 'max_response_bytes'):
            value = self._raw('scenarios.' + key)
            if type(value) is not int or not 1 <= value <= 16 * 1024 * 1024:
                raise ValueError(f'Invalid scenarios.{key}')
        for path in ('honeytoken.decoy_usernames', 'honeytoken.decoy_passwords',
                     'banners.SSH', 'banners.FTP', 'banners.TELNET', 'banners.mysql_versions'):
            values = self._raw(path)
            if not isinstance(values, list) or not values or any(not isinstance(v, str) or not v for v in values):
                raise ValueError(f'{path} must be a non-empty list of strings')
        for version in self._raw('banners.mysql_versions'):
            if not version.isascii() or any(c in version for c in ('\x00', '\r', '\n')):
                raise ValueError('MySQL banner versions must be ASCII without control delimiters')
        for profile in self._raw('services.profiles'):
            if not isinstance(profile, dict) or any(not isinstance(profile.get(k), str) for k in
                    ('hostname', 'os', 'kernel', 'username', 'uid', 'gid', 'cwd')):
                raise ValueError('Invalid services.profiles entry')
        for product in self._raw('web.products'):
            if not isinstance(product, dict) or any(k not in product for k in ('id','name','description','price','category')):
                raise ValueError('Invalid web.products entry')
        for path in ('web.login', 'honeytoken.static_credential'):
            credential = self._raw(path)
            for key in ('username', 'password'):
                if not isinstance(credential.get(key), str) or not credential[key]:
                    raise ValueError(f'{path}.{key} must be a non-empty string')
        for header in [self._raw('web.server_header')] + [self._raw(f'banners.http_server_{i}') for i in range(3)]:
            if not isinstance(header, str) or not header.isascii() or '\r' in header or '\n' in header:
                raise ValueError('Server headers must be ASCII without line breaks')

        for name in ('extraction', 'error', 'xss'):
            if not isinstance(self._raw('honeytoken.templates.' + name), dict):
                raise ValueError(f'Invalid honeytoken template: {name}')
        for service, variants in self._raw('services.responses').items():
            if not isinstance(variants, dict) or not variants:
                raise ValueError(f'Invalid response variants for {service}')
            for responses in variants.values():
                if not isinstance(responses, list) or not responses or any(not isinstance(v, str) for v in responses):
                    raise ValueError(f'Invalid response list for {service}')
        # Mẫu YAML chỉ được dùng các biến có trong danh sách cho phép.
        allowed = {'query', 'query_preview', 'username', 'password', 'hostname',
                   'uid', 'gid', 'cwd', 'kernel', 'os', 'filename', 'order_id',
                   'target', 'static_username', 'static_password', 'server_header',
                   'database_name', 'database_version', 'database_user', 'database_password'}

        def check(value, trail=()):
            if isinstance(value, dict):
                if '$ref' in value:
                    ref = value['$ref']
                    # $ref phải là khóa duy nhất của dict và không được tạo vòng lặp.
                    if len(value) != 1 or not isinstance(ref, str) or ref in trail:
                        raise ValueError(f'Invalid or cyclic decoy reference: {ref}')
                    check(self._raw(ref), (*trail, ref))
                else:
                    for child in value.values():
                        check(child, trail)
            elif isinstance(value, list):
                for child in value:
                    check(child, trail)
            elif isinstance(value, str):
                for key in re.findall(r'\$\{([^}]+)\}', value):
                    if key not in allowed:
                        raise ValueError(f'Unknown decoy template variable: {key}')
        check(self._data)

    def value(self, path, **variables):
        """Trả về bản sao độc lập và thay các biến được khai báo trong chuỗi.

        Chỉ thay một lượt: ${...} xuất hiện trong giá trị chèn vào vẫn giữ nguyên.
        Nơi gọi tự quyết định cách mã hóa thành JSON, HTML hoặc dữ liệu giao thức.
        """
        # Biến của request ghi đè giá trị mặc định để cùng một mẫu có thể dùng
        # thông tin đăng nhập hoặc tên tài nguyên khác nhau cho từng request.
        static = self._raw('honeytoken.static_credential')
        variables = {
            'static_username': static['username'],
            'static_password': static['password'],
            'server_header': self._raw('web.server_header'),
            'database_name': self._raw('decoy_database.name'),
            'database_version': self._raw('decoy_database.version'),
            'database_user': self._raw('decoy_database.current_user').split('@', 1)[0],
            'database_password': self._raw('decoy_database.password'),
            **variables,
        }

        def render(value):
            if isinstance(value, dict):
                if '$ref' in value:
                    # Lấy giá trị mà $ref trỏ tới rồi mới thay biến trong giá trị đó.
                    return render(self._raw(value['$ref']))
                return {k: render(v) for k, v in value.items()}
            if isinstance(value, list):
                return [render(v) for v in value]
            if isinstance(value, str):
                def substitute(match):
                    key = match.group(1)
                    if key not in variables:
                        raise ValueError(f'Missing template variable {key} in {path}')
                    return str(variables[key])
                # Chỉ quét chuỗi gốc một lượt; nội dung vừa chèn không được coi
                # là mẫu để tiếp tục thay biến.
                return re.sub(r'\$\{([A-Za-z_][A-Za-z_0-9]*)\}', substitute, value)
            return value
        # Trả dữ liệu lồng nhau mới để request không sửa cấu hình đã nạp.
        return render(deepcopy(self._raw(path)))

    def bytes_value(self, path, **variables):
        """Đổi các giá trị chuỗi sang UTF-8 bytes, giữ nguyên cấu trúc list/dict."""
        def encode(value):
            if isinstance(value, str):
                return value.encode('utf-8')
            if isinstance(value, list):
                return [encode(v) for v in value]
            if isinstance(value, dict):
                return {k: encode(v) for k, v in value.items()}
            return value
        return encode(self.value(path, **variables))


# Cấu hình dùng chung được nạp và kiểm tra một lần khi import module.
decoy_world = DecoyWorld()
