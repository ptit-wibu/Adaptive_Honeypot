"""HTTP gateway; responses come from DeceptionEngine."""
import random
import time
from flask import Flask, Response, request
from config.decoy_world import decoy_world
from honey_adapter import HoneyWebAdapter


def create_app(listener):
    app = Flask(__name__, static_folder=None)
    adapter = HoneyWebAdapter(listener)
    app.config['MAX_CONTENT_LENGTH'] = decoy_world.value('scenarios.max_request_bytes')
    app.extensions['honeypot_adapter'] = adapter

    @app.after_request
    def response_headers(response):
        low, high = decoy_world.value('web.jitter_ms')
        time.sleep(random.uniform(low, high) / 1000)
        response.headers.setdefault('Server', decoy_world.value('web.server_header'))
        response.headers.setdefault('Cache-Control', 'private, no-store')
        response.headers.setdefault('X-Content-Type-Options', 'nosniff')
        return response

    @app.route('/', defaults={'path': ''}, methods=['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', 'HEAD'])
    @app.route('/<path:path>', methods=['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', 'HEAD'])
    def handle_request(path):
        instruction, body, status, content_type, headers = adapter.process_web_request(
            source_ip=request.remote_addr or '127.0.0.1', method=request.method,
            path='/' + path, query=request.query_string.decode('utf-8', errors='replace'),
            body=request.get_data(), headers=dict(request.headers),
            source_port=int(request.environ.get('REMOTE_PORT') or 0),
            destination_port=decoy_world.value('http.port'))
        print(f'[Response] action={instruction.action.name} status={status} bytes={len(body)}', flush=True)
        return Response(body, status=status, content_type=content_type, headers=headers)

    return app
