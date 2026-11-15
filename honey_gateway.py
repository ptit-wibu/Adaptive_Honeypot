"""Standalone web honeypot serving NexStore and monitored API decoys."""

from config.decoy_world import decoy_world

import json
import os
import time
import uuid
import yaml

from flask import Flask, Response, jsonify, request
from werkzeug.serving import WSGIRequestHandler

from honey_adapter import HoneyWebAdapter

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_FILE = os.path.join(BASE_DIR, "honeypot_rules.yaml")

with open(CONFIG_FILE, "r", encoding="utf-8") as config_file:
    config = yaml.safe_load(config_file) or {}

MONITORED_APIS = set(config.get("monitored_apis", []))
GATEWAY_PORT = config.get("gateway_port", 8080)

app = Flask(__name__, static_folder=None)
adapter = HoneyWebAdapter()
PRODUCTS = decoy_world.value('web.products')
app.config['MAX_CONTENT_LENGTH'] = adapter.runtime.config['max_request_bytes']

# Werkzeug development server override Server header duy nhat:
WSGIRequestHandler.server_version = decoy_world.value("web.server_header")
WSGIRequestHandler.sys_version = ""


LOG_FILE = os.path.join(BASE_DIR, "honeypot_traffic.log")


def log(*values):
    timestamp = time.strftime("[%Y-%m-%d %H:%M:%S]")
    message = " ".join(str(value) for value in values)
    safe_msg = message.encode("ascii", errors="backslashreplace").decode("ascii")
    # In ra terminal
    print(safe_msg, flush=True)
    # Ghi them vao file log de tien theo doi
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(f"{timestamp} {safe_msg}\n")
    except Exception:
        pass


def is_monitored(path: str) -> bool:
    """Return whether path matches one of the configured monitored APIs."""
    return any(path == api or path.startswith(api.rstrip('/') + '/') for api in MONITORED_APIS)


@app.route("/api/v1/products", methods=["GET"])
def list_products():
    return jsonify({"products": PRODUCTS}), 200


@app.route("/<path:path>", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"])
def handle_request(path):
    full_path = "/" + path
    is_path_monitored = is_monitored(full_path)

    source_ip = request.remote_addr or "127.0.0.1"
    client_port = request.environ.get("REMOTE_PORT", 0)
    query_str = request.query_string.decode("utf-8", errors="ignore")
    body_bytes = request.get_data() or b""
    conn_id = f"web_{uuid.uuid4().hex[:8]}"

    log(f"Connection from ('{source_ip}', {client_port}) on port {GATEWAY_PORT} (ID: {conn_id})")
    log(
        f"[Payload] connection={conn_id}, port={GATEWAY_PORT}, method={request.method}, "
        f"path={full_path}, query={query_str}"
    )

    instruction, fake_body, status_code, content_type = adapter.process_web_request(
        source_ip=source_ip,
        method=request.method,
        path=full_path,
        query=query_str,
        body=body_bytes,
        connection_id=conn_id,
        source_port=int(client_port or 0),
        destination_port=GATEWAY_PORT,
        is_monitored=is_path_monitored,
        headers=dict(request.headers),
    )

    log(
        f"[Response] action={instruction.action.name}, "
        f"delay_ms={instruction.delay_ms}, status_code={status_code}"
    )
    response = Response(fake_body, status=status_code, content_type=content_type,
                        headers=instruction.metadata.get('http_headers', {}))
    adapter.record_served(instruction)
    return response


if __name__ == "__main__":
    log("=" * 65)
    log("      STANDALONE WEB HONEYPOT")
    log("=" * 65)
    log(f"[*] Listening at http://0.0.0.0:{GATEWAY_PORT}")
    log(f"[*] Monitored Honey APIs: {len(MONITORED_APIS)}")
    for api in sorted(MONITORED_APIS):
        log(f"    -> {api}")
    log("=" * 65)
    app.run(host="0.0.0.0", port=GATEWAY_PORT, debug=False)
