"""Run an actual local Nmap connect scan against isolated listener ports."""
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from config.settings import settings
from network.listener import NetworkListener


def main():
    nmap = shutil.which('nmap')
    if not nmap:
        raise RuntimeError('Nmap is not installed')
    original = Path.cwd()
    logs = io.StringIO()
    with tempfile.TemporaryDirectory() as temporary:
        os.chdir(temporary)
        try:
            settings.adaptive.enable_q_learning = False
            with contextlib.redirect_stdout(logs):
                listener = NetworkListener()
                listener.host = '127.0.0.1'
                listener.service_ports = [0] * 5
                listener.ghost_ports = set()
                worker = threading.Thread(target=listener.start)
                worker.start()
                try:
                    deadline = time.monotonic() + 5
                    while not listener.is_listening and time.monotonic() < deadline:
                        time.sleep(.02)
                    if not listener.is_listening:
                        raise RuntimeError('Listener did not start')
                    ports = ','.join(str(sock.getsockname()[1]) for sock in listener.server_sockets)
                    command = [nmap, '-sT', '-Pn', '-n', '--scan-delay', '100ms', '-p', ports, '127.0.0.1']
                    scan = subprocess.run(command, capture_output=True, text=True, timeout=30)
                    listener.event_queue.join()
                    listener.telemetry_queue.join()
                finally:
                    listener.stop()
                    worker.join(5)
            with contextlib.closing(sqlite3.connect(listener.database.db_path)) as conn:
                count = conn.execute('SELECT count(*) FROM network_events').fetchone()[0]
                rules = conn.execute('SELECT rule_name FROM detection_results').fetchall()
            result = dict(command=command, exit_code=scan.returncode, nmap=scan.stdout,
                          stderr=scan.stderr, terminal=logs.getvalue(), events=count, rules=rules)
        finally:
            os.chdir(original)
    output = ROOT / 'validation/results/nmap_logging.json'
    output.write_text(json.dumps(result, indent=2), encoding='utf-8')
    print(json.dumps(result, indent=2))
    assert scan.returncode == 0 and count >= 5
    assert 'Connection from' in result['terminal'] and 'Processed event:' in result['terminal']


if __name__ == '__main__':
    main()
