import json
import random
import socket
import sqlite3
import threading
import time
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import urlopen

import pytest
from werkzeug.serving import make_server

from adaptive.action import AdaptiveAction
from config.decoy_world import decoy_world
from config.settings import settings
from deception.http_decoy_runtime import HttpDecoyRuntime
from honey_gateway import create_app
from network.listener import NetworkListener


@pytest.fixture
def system(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(settings.adaptive, 'enable_q_learning', False)
    listener = NetworkListener()
    listener.deception_engine._http_runtime = HttpDecoyRuntime(
        decoy_world, tmp_path / 'decoy.sqlite3', tmp_path / 'data/honeypot.db')
    app = create_app(listener)
    app.testing = True
    return listener, app


def test_http_sql_file_and_telemetry(system):
    listener, app = system
    client = app.test_client()
    # The source catalog has no robots.txt; do not invent discovery content.
    assert client.get('/robots.txt').status_code == 404
    normal = client.get('/api/v1/products/search', query_string={'q': 'Dell'})
    assert normal.json['total'] == 1
    assert client.get('/api/v1/products/search', query_string={'q': 'SHOW TABLES'}).json == {'data': [], 'total': 0}
    sql = "zz' UNION SELECT customer_id,company_name,contact_email,tax_id,contact_phone FROM tbl_customers -- "
    response = client.get('/api/v1/products/search', query_string={'q': sql})
    assert response.status_code == 200 and response.json['total'] == 4
    env = client.get('/api/v1/documents/download', query_string={'file': '../.env'})
    assert env.status_code == 200
    cred = listener.deception_engine.honeytoken_manager.get_attacker_credential_map()['127.0.0.1']
    assert f'FTP_USERNAME={cred.username}' in env.text
    assert f'FTP_PASSWORD={cred.password}' in env.text
    assert not listener.deception_engine.honeytoken_manager.check_decoy_credentials(
        '192.0.2.2', cred.username, cred.password, 'FTP')
    for path, status in [('/etc/shadow', 200), ('/not-found', 404), ('/exports/customers.csv', 200), ('/backup.sql', 200)]:
        assert client.get(path).status_code == status
    from config.decoy_world import byte_values
    assert listener.deception_engine.http_runtime.read_file(
        '/etc/shadow', lambda: cred).body == byte_values('honeytoken', 'path_traversal_responses')['/etc/shadow']
    with sqlite3.connect(listener.database.db_path) as conn:
        assert conn.execute('SELECT count(*) FROM network_events').fetchone()[0] == 9
        assert conn.execute('SELECT count(*) FROM adaptive_responses').fetchone()[0] == 9
        assert conn.execute("SELECT count(*) FROM detection_results WHERE rule_name='SQL_INJECTION'").fetchone()[0] >= 1
        assert conn.execute("SELECT count(*) FROM sqlite_master WHERE name='scenario_outcomes'").fetchone()[0] == 0


def test_actions_control_http_body(system):
    listener, _ = system
    engine = listener.deception_engine
    request = dict(method='GET', path='/api/v1/products/search', query='q=Dell', body=b'', headers={})
    for action in AdaptiveAction:
        instruction = engine.translate(action)
        instruction.delay_ms = 0
        body = engine.build_response(instruction, '192.0.2.10', 'HTTP', b'GET / HTTP/1.1', http_request=request)
        assert json.loads(body)['total'] == 1
        assert instruction.metadata['http_status'] == 200
        request_file = dict(method='GET', path='/old/.env', query='', body=b'', headers={})
        body = engine.build_response(instruction, '192.0.2.10', 'HTTP', b'GET /old/.env HTTP/1.1', http_request=request_file)
        assert b'FTP_USERNAME=' in body
        assert instruction.metadata['match_type'] == 'suffix'


@pytest.mark.parametrize('target', ['../../app/.env', r'..\old\.env',
                                   '%2e%2e/old/.env', '/old/config.php',
                                   '/old/.git/config', '/old/etc/passwd'])
def test_http_suffix_files(system, target):
    _, app = system
    response = app.test_client().get('/download', query_string={'file': target})
    assert response.status_code == 200
    assert response.data


def test_short_routes_and_suffix_boundaries(system):
    _, app = system
    client = app.test_client()
    assert client.get('/api/products').json == client.get('/api/v1/products').json
    assert client.get('/api/search?q=Dell').json == client.get('/api/v1/products/search?q=Dell').json
    assert 'FTP_USERNAME=' in client.get('/old/site/.env').text
    for target in ['/old/.env.bak', '/old/notconfig.php', '/old/config']:
        assert client.get('/download', query_string={'file': target}).status_code == 404
    assert client.get('/view?file=../.env').status_code == 200


@pytest.mark.parametrize('prefix', ["zz' ", "zz') ", '123) '])
@pytest.mark.parametrize('comment', [' -- ', ' # ignored', ''])
def test_sql_suffix(system, prefix, comment):
    _, app = system
    query = prefix + 'uNiOn\nSELECT 1,@@version,database(),current_user(),NULL' + comment
    response = app.test_client().get('/api/search', query_string={'q': query})
    assert response.status_code == 200
    assert response.json['total'] == 1
    assert response.json['data'][0]['name'] == decoy_world.value('decoy_database.version')


def test_sql_comment_inside_literal(system):
    _, app = system
    response = app.test_client().get('/api/search', query_string={
        'q': "zz') UNION SELECT 1,'text-- # value',3,4,NULL # end"})
    assert response.status_code == 200
    assert response.json['data'][0]['name'] == 'text-- # value'


def test_http_errors_and_head(system):
    _, app = system
    client = app.test_client()
    assert client.head('/exports/customers.csv').data == b''
    assert client.get('/api/v1/documents/download').status_code == 400
    assert client.post('/etc/passwd').status_code == 405
    assert client.get('/api/v1/products/search', query_string={'q': "zz' UNION SELECT 1,2 -- "}).status_code == 500
    assert client.post('/api/v1/products/search', data='x' * 20000).status_code == 413


def test_real_http_to_ftp_socket(system):
    listener, app = system
    listener.host = '127.0.0.1'
    listener.service_ports = [0]
    listener.ghost_ports = set()
    listener._get_service = lambda port: 'FTP'
    web = make_server('127.0.0.1', 0, app)
    web_thread = threading.Thread(target=web.serve_forever)
    ftp_thread = threading.Thread(target=listener.start)
    ftp_thread.start()
    web_thread.start()
    transcript = []
    try:
        deadline = time.monotonic() + 5
        while not listener.is_listening and time.monotonic() < deadline:
            time.sleep(.02)
        assert listener.is_listening
        url = f'http://127.0.0.1:{web.server_port}/api/v1/documents/download?' + urlencode({'file': '../.env'})
        with urlopen(url, timeout=5) as response:
            env = response.read().decode()
        fields = dict(line.split('=', 1) for line in env.splitlines() if '=' in line)
        with socket.create_connection(('127.0.0.1', listener.server_sockets[0].getsockname()[1]), timeout=5) as ftp:
            def received():
                data = ftp.recv(4096)
                transcript.append(data.decode())
                return data
            assert received().startswith(b'220')
            ftp.sendall(('USER ' + fields['FTP_USERNAME'] + '\r\n').encode())
            assert received().startswith(b'331')
            ftp.sendall(('PASS ' + fields['FTP_PASSWORD'] + '\r\n').encode())
            assert received().startswith(b'230')
            ftp.sendall(b'PWD\r\n')
            assert received().startswith(b'257')
            ftp.sendall(b'QUIT\r\n')
            assert received().startswith(b'221')
    finally:
        web.shutdown()
        web.server_close()
        listener.stop()
        web_thread.join(5)
        ftp_thread.join(5)
    assert not web_thread.is_alive() and not ftp_thread.is_alive()
    with sqlite3.connect(listener.database.db_path) as conn:
        assert conn.execute("SELECT count(*) FROM attacker_states WHERE honeytoken_triggered=1").fetchone()[0] >= 1
        counts = {table: conn.execute(f'SELECT count(*) FROM {table}').fetchone()[0]
                  for table in ('network_events', 'detection_results', 'attacker_states', 'adaptive_responses')}
    result_dir = Path(__file__).resolve().parent / 'results'
    result_dir.mkdir(exist_ok=True)
    (result_dir / 'socket_flow.json').write_text(json.dumps(
        {'env': env, 'ftp_responses': transcript, 'telemetry_rows': counts}, indent=2), encoding='utf-8')


def test_main_starts_both_transports_and_stops(system, monkeypatch):
    import app.main as entry
    listener, _ = system
    listener.host = '127.0.0.1'
    listener.service_ports = [0]
    listener.ghost_ports = set()
    monkeypatch.setattr(entry, 'NetworkListener', lambda: listener)
    observations = []
    def server_factory(host, port, app, **kwargs):
        server = make_server('127.0.0.1', 0, app, request_handler=entry.RequestHandler)
        def serve_once():
            deadline = time.monotonic() + 5
            while not listener.is_listening and time.monotonic() < deadline:
                time.sleep(.02)
            observations.append(listener.is_listening)
            def request():
                with urlopen(f'http://127.0.0.1:{server.server_port}/api/v1/products', timeout=5) as result:
                    observations.append(json.load(result)['total'])
                    observations.append(result.headers.get_all('Server'))
            client = threading.Thread(target=request)
            client.start()
            server.timeout = 5
            server.handle_request()
            client.join(5)
        server.serve_forever = serve_once
        return server
    monkeypatch.setattr(entry, 'make_server', server_factory)
    entry.main()
    assert observations == [True, 4, ['nginx/1.24.0 (Ubuntu)']]
    assert not listener.is_listening
