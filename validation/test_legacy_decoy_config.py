"""Compare migrated data and behavior against the explicitly chosen Git baseline."""
import ast
from pathlib import Path
import random
import subprocess
import sys
import types
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from config.decoy_world import value, render
from deception.honeytoken import HoneytokenManager
from deception.services import ServiceSimulator
from deception.engines import DeceptionEngine
from adaptive.action import AdaptiveAction
from deception.banner import BannerProvider


def legacy_module(filename):
    source = subprocess.check_output(
        ['git', '-c', f'safe.directory={ROOT.as_posix()}',
         'show', f'5c5af8e:deception/{filename}.py'], cwd=ROOT,
    ).decode('utf-8')
    module = types.ModuleType('legacy_' + filename)
    sys.modules[module.__name__] = module
    exec(compile(source, filename, 'exec'), module.__dict__)
    return module, source


class LegacyDecoyTests(unittest.TestCase):
    def test_data_and_control_flow(self):
        for filename, cls, fields in (
            ('honeytoken', HoneytokenManager, (
                'decoy_usernames', 'decoy_passwords', 'sql_injection_responses',
                'command_injection_responses', 'path_traversal_responses', 'xss_responses')),
            ('services', ServiceSimulator, ('responses',)),
        ):
            module, source = legacy_module(filename)
            old = getattr(module, cls.__name__)()
            new = cls()
            for field in fields:
                self.assertEqual(getattr(old, field), getattr(new, field))
            # Only data assignments and the loader import may differ.
            old_tree = ast.parse(source)
            new_tree = ast.parse((ROOT / 'deception' / (filename + '.py')).read_text(encoding='utf-8'))
            literals = {}
            for node in ast.walk(old_tree):
                if isinstance(node, (ast.Assign, ast.AnnAssign)):
                    target = node.targets[0] if isinstance(node, ast.Assign) else node.target
                    name = target.attr if isinstance(target, ast.Attribute) else getattr(target, 'id', '')
                    if name in (*fields, 'profiles'):
                        literals[name] = node
            class Restore(ast.NodeTransformer):
                def visit_ImportFrom(self, node):
                    return None if node.module == 'config.decoy_world' else node
                def visit_Assign(self, node):
                    target = node.targets[0]
                    name = target.attr if isinstance(target, ast.Attribute) else getattr(target, 'id', '')
                    return literals.get(name, node)
                def visit_Return(self, node):
                    expr = node.value
                    if ((isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name)
                         and expr.func.id == 'render') or
                            any(isinstance(n, ast.JoinedStr) for n in ast.walk(node)) or
                            (filename == 'honeytoken' and isinstance(expr, ast.BinOp))):
                        # Dynamic contents are checked separately against the baseline.
                        return ast.Return(value=ast.Constant(value='dynamic-template'))
                    if (isinstance(expr, ast.Subscript) and isinstance(expr.value, ast.Call)
                            and isinstance(expr.value.func, ast.Name)
                            and expr.value.func.id == 'byte_values'):
                        section, key = [ast.literal_eval(arg) for arg in expr.value.args]
                        content = value(section, key)[ast.literal_eval(expr.slice)]
                        return ast.Return(value=ast.Constant(value=content.encode('utf-8')))
                    return node
            self.assertEqual(ast.dump(Restore().visit(old_tree)), ast.dump(Restore().visit(new_tree)))

    def test_profile_selection(self):
        module, _ = legacy_module('services')
        for seed in range(20):
            random.seed(seed)
            old = module.ServiceSimulator()._get_attacker_profile('192.0.2.1')
            random.seed(seed)
            new = ServiceSimulator()._get_attacker_profile('192.0.2.1')
            self.assertEqual(old, new)

    def test_credentials_and_decoy_outputs(self):
        module, _ = legacy_module('honeytoken')
        old, new = module.HoneytokenManager(), HoneytokenManager()
        for instance in (old, new):
            random.seed(42)
            credential = instance.get_credentials_for_attacker('192.0.2.1')
            self.assertEqual(credential.token_id, 'credential-000001')
            self.assertIs(credential, instance.get_credentials_for_attacker('192.0.2.1'))
            self.assertFalse(instance.check_decoy_credentials('192.0.2.2', credential.username, credential.password, 'FTP'))
            self.assertTrue(instance.check_decoy_credentials('192.0.2.1', credential.username, credential.password, 'FTP'))
            self.assertFalse(type(instance)().check_decoy_credentials('192.0.2.1', credential.username, credential.password, 'FTP'))
            self.assertEqual(instance.process_ftp_command('192.0.2.1', 'session', b'USER ' + credential.username.encode()), 'NO_MATCH')
            self.assertEqual(instance.process_ftp_command('192.0.2.1', 'session', b'PASS ' + credential.password.encode()), 'LOGIN_SUCCESS')
        for method, payloads in (
            ('get_sql_injection_response', [b'SELECT username,password', b'SHOW DATABASES', b'unknown']),
            ('get_path_traversal_response', [b'/etc/passwd', b'/etc/shadow', b'/var/www/html/.env', b'unknown']),
        ):
            for payload in payloads:
                self.assertEqual(getattr(old, method)(payload, '192.0.2.1'), getattr(new, method)(payload, '192.0.2.1'))

    def test_configuration_isolation(self):
        names = value('honeytoken', 'decoy_usernames')
        names.clear()
        self.assertEqual(len(HoneytokenManager().decoy_usernames), 8)
        self.assertIn('123456', HoneytokenManager().decoy_passwords)

    def test_engine_output_matrix(self):
        old_engine, _ = legacy_module('engines')
        old_services, _ = legacy_module('services')
        old_tokens, _ = legacy_module('honeytoken')
        old_banners, _ = legacy_module('banner')
        old_engine.ServiceSimulator = old_services.ServiceSimulator
        old_engine.HoneytokenManager = old_tokens.HoneytokenManager
        old_engine.BannerProvider = old_banners.BannerProvider
        payloads = [
            b'', b'GET / HTTP/1.1', b'SHOW DATABASES', b'SELECT username,password',
            b'/etc/passwd', b'/etc/shadow', b'/var/www/html/.env',
            b'whoami', b'uname -a', b'pwd', b'id', b'hostname', b'ls',
            b'cat /etc/os-release', b'ps aux', b'netstat', b'ss -tulpn',
            b'<script>alert(1)</script>', b'<img onerror=alert(1)>',
            b'<svg onload=alert(1)>', b'unknown',
            b'USER admin', b'PASS wrong', b'PWD', b'LIST', b'NLST',
            b'SYST', b'FEAT', b'QUIT', b'NOOP', b'TYPE I', b'PASV',
        ]
        for action in AdaptiveAction:
            for service in ('HTTP', 'FTP', 'SSH'):
                old = old_engine.DeceptionEngine(slow_response_delay_ms=0)
                new = DeceptionEngine(slow_response_delay_ms=0)
                for index, payload in enumerate(payloads):
                    with self.subTest(action=action.name, service=service, payload=payload):
                        outputs = []
                        for engine in (old, new):
                            random.seed(index)
                            outputs.append(engine.build_response(
                                engine.translate(action), '192.0.2.1', service, payload))
                        self.assertEqual(*outputs)

    def test_ftp_session_and_protocol(self):
        old_tokens, _ = legacy_module('honeytoken')
        old_services, _ = legacy_module('services')
        results = []
        for token_cls, service_cls in ((old_tokens.HoneytokenManager, old_services.ServiceSimulator),
                                      (HoneytokenManager, ServiceSimulator)):
            manager, simulator = token_cls(), service_cls()
            random.seed(123)
            credential = manager.get_credentials_for_attacker('192.0.2.1')
            observed = []
            for ip in ('192.0.2.2', '192.0.2.1'):
                for command in (b'PASS wrong', b'USER ' + credential.username.encode(),
                                b'PASS wrong', b'PASS ' + credential.password.encode(),
                                b'PWD', b'LIST', b'NLST', b'SYST', b'RETR .env', b'QUIT'):
                    observed.append(manager.process_ftp_command(ip, 'session', command))
                    observed.append(simulator.build_ftp_protocol_response(command))
                    observed.append(simulator.build_ftp_post_login_response(command))
                    observed.append(simulator.build_guided_ftp_response(command))
                manager.close_session(ip, 'session')
                self.assertFalse(manager.is_authenticated_session(ip, 'session'))
            results.append(observed)
        self.assertEqual(*results)

    def test_all_banner_variants(self):
        module, _ = legacy_module('banner')
        old, new = module.BannerProvider(), BannerProvider()
        self.assertEqual(old.banners, new.banners)
        self.assertEqual(old.temporary_banners, new.temporary_banners)
        for service in old.banners:
            for method in ('get_banner', 'get_temporary_banner'):
                for seed in range(20):
                    ip = f'192.0.2.{seed + 1}'
                    random.seed(seed)
                    expected = getattr(old, method)(ip, service)
                    random.seed(seed)
                    self.assertEqual(expected, getattr(new, method)(ip, service))
                    self.assertEqual(expected, getattr(new, method)(ip, service))

    def test_dynamic_templates_and_issuance(self):
        old_tokens, _ = legacy_module('honeytoken')
        old_services, _ = legacy_module('services')
        for seed in range(30):
            old, new = old_tokens.HoneytokenManager(), HoneytokenManager()
            for method, payload in (
                ('get_sql_injection_response', b'SHOW DATABASES'),
                ('get_path_traversal_response', b'/etc/passwd'),
                ('get_path_traversal_response', b'/var/www/html/.env'),
                ('get_sql_injection_response', b'SELECT username,password'),
            ):
                random.seed(seed)
                expected = getattr(old, method)(payload, '192.0.2.1')
                random.seed(seed)
                self.assertEqual(expected, getattr(new, method)(payload, '192.0.2.1'))
                self.assertEqual(
                    {ip: vars(c) for ip, c in old.get_attacker_credential_map().items()},
                    {ip: vars(c) for ip, c in new.get_attacker_credential_map().items()})
            old_service, new_service = old_services.ServiceSimulator(), ServiceSimulator()
            for payload in (b'whoami', b'hostname', b'pwd', b'id', b'uname -a', b'cat /etc/os-release'):
                random.seed(seed)
                expected = old_service._get_post_exploitation_response('192.0.2.1', payload)
                random.seed(seed)
                self.assertEqual(expected, new_service._get_post_exploitation_response('192.0.2.1', payload))

    def test_template_values_are_not_rendered_twice(self):
        self.assertEqual(render('sql_credentials', username='{password}', password='a{b}'),
                         b'user_id | username | password\n1       | {password} | a{b}\n')
        with self.assertRaises(KeyError):
            render('ftp_env', username='admin')

    def test_listener_only_moves_response_literals(self):
        source = subprocess.check_output(
            ['git', '-c', f'safe.directory={ROOT.as_posix()}',
             'show', '5c5af8e:network/listener.py'], cwd=ROOT).decode('utf-8')
        current = (ROOT / 'network/listener.py').read_text(encoding='utf-8')
        class Restore(ast.NodeTransformer):
            def visit_ImportFrom(self, node):
                return None if node.module == 'config.decoy_world' else node
            def visit_Subscript(self, node):
                call = node.value
                if (isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
                        and call.func.id == 'byte_values'):
                    section, key = [ast.literal_eval(arg) for arg in call.args]
                    return ast.Constant(value=value(section, key)[ast.literal_eval(node.slice)].encode())
                return self.generic_visit(node)
        self.assertEqual(ast.dump(ast.parse(source)), ast.dump(Restore().visit(ast.parse(current))))


if __name__ == '__main__':
    unittest.main(verbosity=2)
