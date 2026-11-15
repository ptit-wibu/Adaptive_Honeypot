"""HTTP adapter: detect, prepare decoy data, select policy, record outcome."""
from datetime import datetime, timezone
import json
from threading import RLock
import time
from urllib.parse import unquote_plus
import uuid

from config.decoy_world import decoy_world
from config.settings import settings
from network.events import NetworkEvent
from detection.rules import DetectionEvidence, RuleSeverity
from detection.detector import RuleEngine
from attacker.tracker import AttackerTracker
from attacker.stage import classify_stage
from adaptive.policy import RuleBasePolicy
from adaptive.q_learning import QLearning
from deception.engines import DeceptionEngine
from storage.database import Database
from telemetry.collector import TelemetryCollector


class HoneyWebAdapter:
    def __init__(self):
        self.database = Database(settings.storage.database_path)
        self.telemetry = TelemetryCollector(self.database)
        self.rule_engine = RuleEngine()
        self.attacker_tracker = AttackerTracker()
        self.q_learning = QLearning() if settings.adaptive.enable_q_learning else None
        self.policy = RuleBasePolicy(q_learning=self.q_learning)
        self.deception_engine = DeceptionEngine()
        self.runtime = self.deception_engine.honeytoken_manager.runtime
        # Bounded lock striping protects per-actor histories in threaded Flask.
        self._actor_locks = tuple(RLock() for _ in range(64))

    def process_web_request(self, source_ip, method, path, query='', body=b'',
                            connection_id=None, source_port=10000, destination_port=80,
                            is_monitored=True, headers=None):
        with self._actor_locks[hash(source_ip) % len(self._actor_locks)]:
            return self._process(source_ip, method.upper(), path, query, body,
                                 connection_id or f'web_{uuid.uuid4().hex}', source_port,
                                 destination_port, is_monitored, headers or {})

    def _process(self, source_ip, method, path, query, body, conn_id, source_port,
                 destination_port, is_monitored, headers):
        headers = {str(k).lower(): str(v) for k, v in headers.items()}
        target = f'{path}?{query}' if query else path
        raw = f'{method} {target} HTTP/1.1\r\n'
        for name in ('content-type', 'user-agent', 'authorization'):
            if name in headers:
                raw += f'{name}: {headers[name]}\r\n'
        payload = raw.encode('utf-8') + b'\r\n' + body
        now = datetime.now(timezone.utc)
        event = NetworkEvent(now, source_ip, source_port, destination_port, 'HTTP', payload, conn_id)
        evidences = self.rule_engine.process_event(event)
        prepared = self.runtime.prepare(
            method, path, query, body, headers,
            lambda: self.deception_engine.honeytoken_manager.get_credentials_for_attacker(source_ip),
        )

        def evidence(name, details, severity=RuleSeverity.HIGH):
            if not any(e.rule_name == name for e in evidences):
                evidences.append(DetectionEvidence(name, severity, source_ip, now, conn_id, details))

        if prepared is not None and prepared.scenario_id:
            details = {'scenario_id': prepared.scenario_id, 'phase': prepared.phase,
                       'resource': prepared.resource, 'status_code': prepared.status_code,
                       'record_count': 0 if method == 'HEAD' else prepared.record_count, 'outcome': 'prepared',
                       'token_id': prepared.token_id}
            if prepared.scenario_id == 'KB1' and prepared.status_code in (200, 500):
                evidence('SQL_INJECTION', details)
            elif prepared.scenario_id == 'KB3' and prepared.status_code < 400:
                evidence('SENSITIVE_FILE_ACCESS' if prepared.sensitive else 'FILE_DISCOVERY', details)
            elif prepared.scenario_id == 'KB3':
                evidence('WEB_RECONNAISSANCE', details, RuleSeverity.LOW)
            if prepared.sensitive and 200 <= prepared.status_code < 300 and method != 'HEAD':
                evidence('DATA_EXFILTRATION', details, RuleSeverity.CRITICAL)

        has_exploit = any(e.rule_name in {'SQL_INJECTION','XSS_ATTACK','PATH_TRAVERSAL','COMMAND_INJECTION'} for e in evidences)
        if prepared is None and not is_monitored and not has_exploit:
            evidence('WEB_RECONNAISSANCE', {'path': path, 'method': method}, RuleSeverity.LOW)

        self.telemetry.record_event(event)
        state = self.attacker_tracker.update_from_event(event)
        for ev in evidences:
            self.telemetry.record_detection(ev)
            state = self.attacker_tracker.update_from_detection(ev)
        stage = classify_stage(state)
        action = self.policy.select(stage=stage, state=state)
        instruction = self.deception_engine.translate(action)
        self.telemetry.record_attacker_state(state)
        self.telemetry.record_response(source_ip=source_ip, connection_id=conn_id, action=action)

        if prepared is not None:
            # Scenario response semantics survive POST_EXPLOITATION and policy.
            if instruction.delay_ms:
                time.sleep(instruction.delay_ms / 1000)
            instruction.metadata['http_headers'] = prepared.headers
            instruction.metadata['stage'] = stage.value
            if prepared.scenario_id:
                outcome = dict(source_ip=source_ip, connection_id=conn_id,
                               scenario_id=prepared.scenario_id, phase=prepared.phase,
                               resource=prepared.resource, status_code=prepared.status_code,
                               record_count=0 if method == 'HEAD' else prepared.record_count,
                               byte_count=0 if method == 'HEAD' else len(prepared.body),
                               token_id=prepared.token_id, timestamp=now)
                self.telemetry.record_scenario_outcome(
                    **outcome, outcome='prepared' if prepared.status_code < 400 else 'failed')
                instruction.metadata['scenario_outcome'] = outcome
            return instruction, prepared.body, prepared.status_code, prepared.content_type

        if not is_monitored:
            if any(e.rule_name == 'XSS_ATTACK' for e in evidences):
                response = decoy_world.value('web.responses.xss_404', target=unquote_plus(target))
                if instruction.delay_ms:
                    time.sleep(instruction.delay_ms / 1000)
                return instruction, response, 404, 'text/html; charset=utf-8'
            if not has_exploit:
                if instruction.delay_ms:
                    time.sleep(instruction.delay_ms / 1000)
                return instruction, decoy_world.value('web.responses.nginx_404'), 404, 'text/html; charset=utf-8'

        raw_response = self.deception_engine.build_response(instruction, source_ip, 'HTTP', payload, evidences)
        response_body, status_code, content_type = self._format_http_response(raw_response)
        return instruction, response_body, status_code, content_type

    def record_served(self, instruction):
        """Gateway handed response to transport; this is not proof of receipt."""
        outcome = instruction.metadata.get('scenario_outcome')
        if outcome and outcome['status_code'] < 400:
            self.telemetry.record_scenario_outcome(**outcome, outcome='served')

    @staticmethod
    def _format_http_response(raw_response):
        if not raw_response:
            return '{"status": "success", "message": "OK"}', 200, 'application/json'
        if raw_response.startswith(b'HTTP/'):
            headers, _, body = raw_response.partition(b'\r\n\r\n')
            lines = headers.split(b'\r\n')
            status = int(lines[0].split()[1])
            content_type = 'text/html; charset=utf-8'
            for line in lines[1:]:
                if line.lower().startswith(b'content-type:'):
                    content_type = line.split(b':', 1)[1].strip().decode('ascii')
            return body, status, content_type
        text = raw_response.decode('utf-8', errors='replace')
        if text.lstrip().startswith(('{', '[')):
            status = 200
            try:
                data = json.loads(text)
                if isinstance(data, dict) and (data.get('code') == 500 or data.get('status') == 'error'):
                    status = 500
            except ValueError:
                pass
            return text, status, 'application/json; charset=utf-8'
        return text, 200, 'text/plain; charset=utf-8'
