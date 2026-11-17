from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from unittest.mock import patch

import pytest

from deception.virtual_filesystem import (
    GeneratedContent,
    VirtualAccessDenied,
    VirtualFileNotFound,
    VirtualFilesystem,
    VirtualIsDirectory,
    VirtualNotDirectory,
    VirtualPathError,
)


@pytest.fixture
def config():
    return {
        'working_directory': '/var/www/html/uploads',
        'directories': ['/var/www/html/uploads', '/empty'],
        'env': 'FTP_USERNAME=${username}\nFTP_PASSWORD=${password}\n',
        'files': {
            'passwd': {'path': '/etc/passwd', 'content': 'fake passwd\n'},
            'env_file': {'path': '/var/www/html/.env', 'template_ref': 'filesystem.env', 'sensitive': True},
            'backup': {'path': '/var/www/html/backups/nexstore_backup.sql', 'generator': 'sql_dump', 'content_type': 'application/sql', 'sensitive': True},
            'csv': {'path': '/var/www/html/exports/customers.csv', 'generator': 'csv', 'source_table': 'customers', 'sensitive': True},
            'git_head': {'path': '/var/www/html/.git/HEAD', 'content': 'ref: refs/heads/main\n'},
            'denied': {'path': '/restricted', 'content': 'not served', 'readable': False},
            'windows': {'path': 'C:/Windows/win.ini', 'content': '[fonts]\r\n'},
        },
        'aliases': {
            '/.env': '/var/www/html/.env',
            '/backup.sql': '/var/www/html/backups/nexstore_backup.sql',
            '/var/www/html/backup.sql': '/var/www/html/backups/nexstore_backup.sql',
            '/exports': '/var/www/html/exports',
            '/.git': '/var/www/html/.git',
        },
    }


@pytest.fixture
def generators():
    return {
        'csv': lambda entry, context: GeneratedContent(b'id,name\r\n1,Demo\r\n', 1),
        'sql_dump': lambda entry, context: GeneratedContent(b'INSERT INTO customers VALUES (1, \'Demo\');\n', 1),
    }


@pytest.fixture
def fs(config, generators):
    return VirtualFilesystem(config, generators)


@pytest.mark.parametrize('path', ['/etc/passwd', '../../../../etc/passwd', '../../../../../etc/passwd', '../../../../etc/./passwd', '..\\..\\..\\..\\etc\\passwd'])
def test_traversal_resolves_only_virtual_catalog(fs, path):
    result = fs.read(path)
    assert result.body == b'fake passwd\n'
    assert result.canonical_path == '/etc/passwd'
    assert not result.sensitive


@pytest.mark.parametrize('path,depth', [
    ('%2e%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd', 1),
    ('%252e%252e%252f%252e%252e%252f%252e%252e%252f%252e%252e%252fetc%252fpasswd', 2),
    ('%2fetc%2fpasswd', 1),
])
def test_explicit_bounded_decoding(fs, path, depth):
    assert fs.read(path, decode_depth=depth).canonical_path == '/etc/passwd'
    with pytest.raises(VirtualFileNotFound):
        fs.read(path, decode_depth=depth - 1)


@pytest.mark.parametrize('path', ['/backup.sql', '../backup.sql', '../backups/nexstore_backup.sql', '/var/www/html/backups/nexstore_backup.sql'])
def test_aliases_and_traversal_share_resource(fs, path):
    result = fs.read(path)
    assert result.canonical_path == '/var/www/html/backups/nexstore_backup.sql'
    assert result.record_count == 1
    assert result.sensitive
    assert result.content_type == 'application/sql'


def test_directory_aliases_exports_and_git(fs):
    assert fs.read('/exports/customers.csv').body == fs.read('../exports/customers.csv').body
    assert fs.read('/.git/HEAD').body == fs.read('../.git/HEAD').body
    assert [entry.name for entry in fs.listdir('/.git')] == ['HEAD']
    assert fs.listdir('/empty') == []
    assert any(entry.is_directory and entry.name == 'uploads' for entry in fs.listdir('..'))


@pytest.mark.parametrize('path,error', [
    ('/nonexistent', VirtualFileNotFound),
    ('/etc', VirtualIsDirectory),
    ('/restricted', VirtualAccessDenied),
    ('/etc/passwd\x00.sql', VirtualPathError),
    ('file:///etc/passwd', VirtualPathError),
    ('http://localhost/etc/passwd', VirtualPathError),
    ('/etc/\npasswd', VirtualPathError),
    ('', VirtualPathError),
])
def test_file_errors(fs, path, error):
    with pytest.raises(error):
        fs.read(path)


def test_encoded_control_character_and_invalid_unicode(fs):
    for path in ('/etc/passwd%00', '/etc/%ff'):
        with pytest.raises(VirtualPathError):
            fs.read(path, decode_depth=1)
    with pytest.raises(VirtualPathError):
        fs.read('/etc/passwd', decode_depth=3)
    with pytest.raises(VirtualNotDirectory):
        fs.listdir('/etc/passwd')
    with pytest.raises(VirtualFileNotFound):
        fs.listdir('/missing')


def test_dynamic_credentials_are_single_pass_and_request_local(fs):
    assert fs.read('/.env', {'username': 'demo', 'password': '${username}'}).body == b'FTP_USERNAME=demo\nFTP_PASSWORD=${username}\n'
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda i: fs.read('/.env', {'username': f'user{i}', 'password': f'pass{i}'}).body, range(20)))
    assert all(f'FTP_USERNAME=user{i}\nFTP_PASSWORD=pass{i}\n'.encode() == result for i, result in enumerate(results))


def test_no_host_file_reads(fs):
    with patch('builtins.open', side_effect=AssertionError('Host file access')):
        assert fs.read('/etc/passwd').body == b'fake passwd\n'
        assert fs.read('C:\\Windows\\win.ini').body == b'[fonts]\r\n'
        with pytest.raises(VirtualFileNotFound):
            fs.read('C:\\Users\\Admin\\secret.txt')


def test_describe_validates_metadata_without_rendering_or_generators(config, generators):
    generators = {name: lambda entry, context: pytest.fail('Metadata invoked a generator')
                  for name in generators}
    fs = VirtualFilesystem(config, generators)
    metadata = fs.describe('/backup.sql')
    assert metadata['canonical_path'] == '/var/www/html/backups/nexstore_backup.sql'
    assert metadata['generator'] == 'sql_dump' and metadata['sensitive']
    # Templates need no credential context to inspect existence/readability.
    assert fs.describe('/.env')['template_ref'] == 'filesystem.env'
    assert fs.describe('%2fetc%2fpasswd', decode_depth=1)['canonical_path'] == '/etc/passwd'
    metadata['sensitive'] = False
    assert fs.describe('/backup.sql')['sensitive'] is True


@pytest.mark.parametrize('path,error', [
    ('/missing', VirtualFileNotFound),
    ('/etc', VirtualIsDirectory),
    ('/restricted', VirtualAccessDenied),
    ('/etc/passwd\x00', VirtualPathError),
])
def test_describe_uses_same_errors_as_read(fs, path, error):
    with pytest.raises(error):
        fs.describe(path)


def test_limits_and_generator_types(config, generators):
    fs = VirtualFilesystem(config, generators, max_content_bytes=2)
    with pytest.raises(VirtualAccessDenied):
        fs.read('/backup.sql')
    fs = VirtualFilesystem(config, generators, max_path_length=60)
    with pytest.raises(VirtualPathError):
        fs.read('/' + 'a' * 61)
    generators['csv'] = lambda entry, context: 'not bytes'
    fs = VirtualFilesystem(config, generators)
    with pytest.raises(ValueError, match='generator must return'):
        fs.read('/exports/customers.csv')


@pytest.mark.parametrize('kind', ['unknown_generator', 'cycle', 'missing_alias', 'duplicate_path', 'file_directory', 'header', 'sources', 'scheme'])
def test_invalid_config_rejected(config, generators, kind):
    data = deepcopy(config)
    if kind == 'unknown_generator': data['files']['backup']['generator'] = 'execute'
    elif kind == 'cycle': data['aliases'].update({'/a': '/b', '/b': '/a'})
    elif kind == 'missing_alias': data['aliases']['/missing'] = '/does-not-exist'
    elif kind == 'duplicate_path': data['files']['copy'] = data['files']['passwd']
    elif kind == 'file_directory': data['directories'].append('/etc/passwd')
    elif kind == 'header': data['files']['passwd']['content_type'] = 'text/plain\r\nX: bad'
    elif kind == 'sources': data['files']['passwd']['template'] = 'duplicate'
    elif kind == 'scheme': data['files']['passwd']['path'] = 'file:///etc/passwd'
    with pytest.raises(ValueError):
        VirtualFilesystem(data, generators)


def test_world_integration_uses_template_renderer(config, generators):
    class FakeWorld:
        def raw_value(self, key):
            assert key == 'filesystem'
            return config

        def value(self, key, **context):
            assert key == 'filesystem.env'
            return f'FTP_USERNAME={context["username"]}\n'

    fs = VirtualFilesystem(FakeWorld(), generators)
    assert fs.read('/.env', {'username': 'context-user'}).body == b'FTP_USERNAME=context-user\n'


def test_real_world_catalog_and_sqlite_exports(tmp_path):
    from config.decoy_world import decoy_world
    from deception.decoy_database import DecoyDatabase

    database = DecoyDatabase(decoy_world, tmp_path / 'decoy.db')
    generators = {
        'csv': lambda entry, context: GeneratedContent(database.export_csv(entry['source_table']), 1),
        'sql_dump': lambda entry, context: GeneratedContent(database.sql_dump(), 1),
    }
    fs = VirtualFilesystem(decoy_world, generators)
    context = {'username': 'actor', 'password': 'unique-token'}
    env = fs.read('../.env', context)
    assert env.canonical_path == '/var/www/html/.env'
    assert b'FTP_USERNAME=actor\n' in env.body
    assert b'FTP_PASSWORD=unique-token\n' in env.body
    assert decoy_world.value('decoy_database.name').encode() in env.body
    assert fs.read('/.env', context).body == env.body
    assert b'CREATE TABLE' in fs.read('/backup.sql').body
    assert fs.read('../backups/nexstore_backup.sql').body == fs.read('/backup.sql').body
    assert fs.read('/exports/customers.csv').body == database.export_csv('tbl_customers')
    assert fs.read('/exports/orders.csv').body == database.export_csv('tbl_customer_orders')
    assert b'unique-token' in fs.read('/.git/config', context).body
    assert b'backup' in fs.read('/config.php').body
    assert fs.read('/win.ini').body == fs.read('C:\\Windows\\win.ini').body
