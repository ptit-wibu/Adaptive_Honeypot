"""Capture real response bodies from baseline, source and migrated code in isolated processes."""
import contextlib
from datetime import datetime, timezone
import importlib.util
import io
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import types
from urllib.parse import urlencode

ROOT = Path(__file__).resolve().parents[1]
CASES = [
    ('recon_robots', '/robots.txt', {}),
    ('products', '/api/v1/products', {}),
    ('search', '/api/v1/products/search', {'q': 'Dell'}),
    ('bare_show', '/api/v1/products/search', {'q': 'SHOW TABLES'}),
    ('sql_version', '/api/v1/products/search', {'q': "zz' UNION SELECT 1,@@version,database(),current_user(),NULL -- "}),
    ('sql_tables', '/api/v1/products/search', {'q': "zz' UNION SELECT 1,table_name,table_rows,NULL,NULL FROM information_schema.tables -- "}),
    ('sql_customers', '/api/v1/products/search', {'q': "zz' UNION SELECT customer_id,company_name,contact_email,tax_id,contact_phone FROM tbl_customers -- "}),
    ('bad_union', '/api/v1/products/search', {'q': "zz' UNION SELECT 1,2 -- "}),
    ('passwd', '/api/v1/documents/download', {'file': '../../../../etc/passwd'}),
    ('env', '/api/v1/documents/download', {'file': '../.env'}),
    ('git', '/.git/config', {}),
    ('csv', '/exports/customers.csv', {}),
    ('backup', '/backup.sql', {}),
    ('shadow', '/etc/shadow', {}),
    ('missing', '/api/v1/documents/download', {'file': '../missing.txt'}),
]


def old_module(folder, name):
    source = subprocess.check_output(['git', '-c', f'safe.directory={ROOT.as_posix()}',
                                      'show', f'5c5af8e:{folder}/{name}.py'], cwd=ROOT).decode()
    module = types.ModuleType('old_' + name)
    sys.modules[module.__name__] = module
    exec(compile(source, name, 'exec'), module.__dict__)
    return module


def capture(mode):
    base = ROOT.parent / 'Adaptive_Honeypot' if mode == 'source' else ROOT
    sys.path.insert(0, str(base))
    from config.settings import settings
    settings.adaptive.enable_q_learning = False
    if mode == 'source':
        import yaml
        monitored = yaml.safe_load((base / 'honeypot_rules.yaml').read_text(encoding='utf-8'))['monitored_apis']
        settings.storage.database_path = str(Path.cwd() / 'honeypot.db')
        settings.storage.decoy_database_path = str(Path.cwd() / 'decoy.sqlite3')
        from honey_adapter import HoneyWebAdapter
        adapter = HoneyWebAdapter()
        engine = adapter.deception_engine
    elif mode == 'migrated':
        from network.listener import NetworkListener
        from honey_adapter import HoneyWebAdapter
        listener = NetworkListener()
        adapter = HoneyWebAdapter(listener)
        engine = listener.deception_engine
    else:
        modules = {name: old_module('deception', name) for name in ('engines', 'honeytoken', 'services', 'banner')}
        modules['engines'].HoneytokenManager = modules['honeytoken'].HoneytokenManager
        modules['engines'].ServiceSimulator = modules['services'].ServiceSimulator
        modules['engines'].BannerProvider = modules['banner'].BannerProvider
        engine = modules['engines'].DeceptionEngine(slow_response_delay_ms=0)
        listener_class = old_module('network', 'listener').NetworkListener
        listener = listener_class.__new__(listener_class)
        listener.deception_engine = engine
        from detection.detector import RuleEngine
        from attacker.tracker import AttackerTracker
        from attacker.stage import classify_stage
        from adaptive.policy import RuleBasePolicy
        from network.events import NetworkEvent
        rules, tracker, policy = RuleEngine(), AttackerTracker(), RuleBasePolicy()
    outputs = []
    ip = '192.0.2.77'
    for name, path, params in CASES:
        query = urlencode(params)
        random.seed(42)
        if mode != 'baseline':
            extra = {'is_monitored': any(path == p or path.startswith(p.rstrip('/') + '/') for p in monitored)} if mode == 'source' else {}
            result = adapter.process_web_request(ip, 'GET', path, query=query,
                                                 headers={'User-Agent': 'migration-demo/1.0'}, **extra)
            instruction, body, status, content_type = result[:4]
            headers = result[4] if len(result) == 5 else instruction.metadata.get('http_headers', {})
            stage = instruction.metadata.get('stage')
        else:
            target = path + ('?' + query if query else '')
            payload = f'GET {target} HTTP/1.1\r\nuser-agent: migration-demo/1.0\r\n\r\n'.encode()
            event = NetworkEvent(datetime.now(timezone.utc), ip, 10000, 80, 'HTTP', payload, name)
            evidences = rules.process_event(event)
            state = tracker.update_from_event(event)
            for evidence in evidences:
                state = tracker.update_from_detection(evidence)
            stage = classify_stage(state)
            instruction = engine.translate(policy.select(stage, state))
            stage = stage.value
            raw = engine.build_response(instruction, ip, 'HTTP', payload, evidences)
            if raw is None:
                body, status, content_type, headers = b'', None, None, {}
            else:
                head, _, body = listener._prepare_http_response(raw, ip).partition(b'\r\n\r\n')
                lines = head.split(b'\r\n')
                status = int(lines[0].split()[1])
                headers = dict(line.decode().split(': ', 1) for line in lines[1:] if b': ' in line)
                content_type = headers.get('Content-Type')
        if isinstance(body, bytes):
            body = body.decode('utf-8')
        outputs.append(dict(name=name, path=path, params=params, status=status, content_type=content_type,
                            headers=headers, stage=stage, action=instruction.action.name, body=body))
    credential = engine.honeytoken_manager.get_attacker_credential_map().get(ip)
    ftp = {}
    if credential:
        for command in ('USER ' + credential.username, 'PASS ' + credential.password, 'PWD', 'QUIT'):
            ftp[command] = engine.process_honeytoken_interaction(ip, 'FTP', 'demo-ftp', command.encode())
        ftp['different_ip'] = engine.honeytoken_manager.check_decoy_credentials(
            '192.0.2.78', credential.username, credential.password, 'FTP')
    from adaptive.action import AdaptiveAction
    actions = []
    for action_name in ('NORMAL', 'SLOW_RESPONSE', 'MISLEADING_BANNER', 'VULNERABLE_SERVICE',
                        'HONEYTOKEN_DECEPTION', 'TEMPORARY_BANNER', 'GUIDED_RESPONSE'):
        action = getattr(AdaptiveAction, action_name, None)
        if action is None:
            actions.append({'action': action_name, 'status': None, 'body': 'Action absent in this version'})
            continue
        random.seed(42)
        engine.slow_response_delay_ms = 0
        if mode == 'baseline':
            instruction = engine.translate(action)
            body = engine.build_response(instruction, ip, 'HTTP', b'GET /api/v1/products/search?q=Dell HTTP/1.1')
            status = 200 if body is not None else None
        else:
            selected_policy = adapter.policy if mode == 'source' else adapter.listener.policy
            selected_policy.select = lambda *args, **kwargs: action
            instruction, body, status, *_ = adapter.process_web_request(
                ip, 'GET', '/api/v1/products/search', query='q=Dell')
        actions.append({'action': action.name, 'status': status,
                        'body': body.decode() if isinstance(body, bytes) else body})
    return {'mode': mode, 'responses': outputs, 'ftp': ftp, 'forced_actions': actions}


if __name__ == '__main__':
    if len(sys.argv) > 1:
        output = Path(sys.argv[2]).resolve()
        with tempfile.TemporaryDirectory() as temp, contextlib.redirect_stdout(io.StringIO()):
            os.chdir(temp)
            try:
                result = capture(sys.argv[1])
            finally:
                os.chdir(ROOT)
        output.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding='utf-8')
    else:
        folder = ROOT / 'validation' / 'results'
        folder.mkdir(exist_ok=True)
        results = []
        for mode in ('baseline', 'source', 'migrated'):
            path = folder / (mode + '.json')
            subprocess.run([sys.executable, str(Path(__file__).resolve()), mode, str(path)], check=True)
            results.append(json.loads(path.read_text(encoding='utf-8')))
        lines = ['# Đầu ra thực tế đối chiếu chuyển tính năng', '',
                 'Baseline: 5c5af8e (engine + HTTP wrapper cũ, cổng 80). Source: adapter HTTP của Adaptive_Honeypot. Migrated: adapter HTTP của worktree mới. Q-learning tắt, seed=42, cùng IP và thứ tự request. Header dưới đây ở lớp adapter/wrapper, không phải toàn bộ wire header của server.', '']
        for index, case in enumerate(results[0]['responses']):
            lines += ['## ' + case['name'], '', '`GET ' + case['path'] + '?' + urlencode(case['params']) + '`', '']
            for result in results:
                item = result['responses'][index]
                lines += ['### ' + result['mode'], '',
                          f"Status: {item['status']}; Content-Type: {item['content_type']}; Stage: {item['stage']}; Action: {item['action']}", '',
                          '```text', item['body'], '```', '']
        lines += ['## FTP qua manager dùng chung', '']
        for result in results:
            lines += ['### ' + result['mode'], '', '```json', json.dumps(result['ftp'], indent=2), '```', '']
        lines += ['## Cùng request search?q=Dell, ép từng action để kiểm tra dispatch', '',
                  'Đây là phép kiểm tra engine, không phải policy tự chọn action. Baseline hiển thị bytes thô của engine; hai adapter hiển thị body đã tách HTTP header.', '']
        for index, action in enumerate(results[0]['forced_actions']):
            lines += ['### ' + action['action'], '']
            for result in results:
                item = result['forced_actions'][index]
                lines += [result['mode'] + ': status=' + str(item['status']), '', '```text', str(item['body']), '```', '']
        (ROOT / 'DOI_CHIEU_DAU_RA.md').write_text('\n'.join(lines), encoding='utf-8')
        for index, item in enumerate(results[2]['responses']):
            print(item['name'], item['status'], item['stage'], item['action'],
                  'same_source_body=' + str(item['body'] == results[1]['responses'][index]['body']))
