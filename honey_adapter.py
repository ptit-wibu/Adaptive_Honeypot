"""HTTP transport adapter using the existing detection, policy and telemetry."""
from datetime import datetime, timezone
from threading import RLock
import uuid
from types import SimpleNamespace

from attacker.stage import classify_stage
from attacker.tracker import AttackerTracker
from detection.detector import RuleEngine
from adaptive.policy import RuleBasePolicy
from adaptive.q_learning import QLearning
from config.settings import settings
from network.events import NetworkEvent


class HoneyWebAdapter:
    def __init__(self, listener):
        # As in the source gateway, HTTP owns its detection history; FTP shares credentials only.
        self.listener = SimpleNamespace(
            rule_engine=RuleEngine(),
            attacker_tracker=AttackerTracker(),
            policy=RuleBasePolicy(
                q_learning=QLearning()
                if settings.adaptive.enable_q_learning else None
            ),
            submit_telemetry=listener._submit_telemetry
        )
        self.deception_engine = listener.deception_engine
        self._lock = RLock()

    def process_web_request(self, source_ip, method, path, query='', body=b'',
                            headers=None, source_port=0, destination_port=8080):
        # One request uses one policy/tracker snapshot. Credential state is shared with FTP.
        with self._lock:
            target = path + ('?' + query if query else '')
            headers = {key.lower(): val for key, val in (headers or {}).items()}
            payload = (f'{method} {target} HTTP/1.1\r\n' + ''.join(
                f'{key}: {val}\r\n' for key, val in headers.items()) + '\r\n').encode('utf-8') + body
            event = NetworkEvent(datetime.now(timezone.utc), source_ip, source_port,
                                 destination_port, 'HTTP', payload, 'web_' + uuid.uuid4().hex)
            listener = self.listener
            listener.submit_telemetry("record_event", event)
            evidence = listener.rule_engine.process_event(event)
            state = listener.attacker_tracker.update_from_event(event)
            for item in evidence:
                listener.submit_telemetry("record_detection", item)
                state = listener.attacker_tracker.update_from_detection(item)
            # stage = classify_stage(state)
            stage = classify_stage(
                state,
                event.connection_id,
                event.timestamp
            )
            action = listener.policy.select(stage, state)
            instruction = self.deception_engine.translate(action)
            listener.submit_telemetry("record_attacker_state", state)
            listener.submit_telemetry(
                "record_response",
                source_ip=source_ip,
                connection_id=event.connection_id,
                action=action
            )
            raw = self.deception_engine.build_response(
                instruction, source_ip, 'HTTP', payload, evidence,
                http_request=dict(method=method, path=path, query=query, body=body, headers=headers))
            print(f'[HONEYPOT] ip={source_ip} request={payload!r} rules={[e.rule_name for e in evidence]} '
                  f'stage={stage.name} action={action.name} '
                  f'resource={instruction.metadata.get("resource", "")} '
                  f'match={instruction.metadata.get("match_type", "")}', flush=True)
            status = instruction.metadata.get('http_status', 200)
            content_type = instruction.metadata.get('http_content_type', 'text/plain; charset=utf-8')
            response_headers = dict(instruction.metadata.get('http_headers', {}))
            if raw and raw.startswith(b'HTTP/'):
                head, _, raw = raw.partition(b'\r\n\r\n')
                lines = head.split(b'\r\n')
                status = int(lines[0].split()[1])
                for line in lines[1:]:
                    key, _, val = line.partition(b':')
                    if key.lower() == b'content-type':
                        content_type = val.strip().decode('ascii')
                    elif key.lower() == b'server':
                        response_headers['Server'] = val.strip().decode('ascii')
            instruction.metadata['stage'] = stage.value
            return instruction, raw or b'', status, content_type, response_headers
