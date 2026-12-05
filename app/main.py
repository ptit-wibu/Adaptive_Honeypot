
import sys
import threading
from pathlib import Path

if __package__ in (None, ''):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from network.listener import NetworkListener
from honey_gateway import create_app
from config.decoy_world import decoy_world
from config.settings import settings
from reporting import AIAnalyzer, ReportingWorker, TelegramNotifier
from werkzeug.serving import make_server, WSGIRequestHandler


class RequestHandler(WSGIRequestHandler):
    def send_header(self, keyword, value):
        # The application supplies the configured decoy Server header.
        if keyword.lower() == 'server' and value == self.version_string():
            return
        super().send_header(keyword, value)
    def log_message(self, format, *args):
        pass

def main() -> None:
    listener = NetworkListener()

    listener.host = "0.0.0.0"
    app = create_app(listener)
    server = make_server(listener.host, decoy_world.value('http.port'), app,
                         threaded=True, request_handler=RequestHandler)
    worker = threading.Thread(target=listener.start, name='NetworkListener')
    reporting_worker = None
    if settings.reporting.enable_ai_reporting:
        rep_cfg = settings.reporting
        reporting_worker = ReportingWorker(
            database=listener.database,
            analyzer=AIAnalyzer(
                api_base=rep_cfg.ai_api_base,
                model=rep_cfg.ai_model,
                timeout_seconds=rep_cfg.ai_timeout_seconds,
                api_key_env=rep_cfg.ai_api_key_env,
            ),
            notifier=TelegramNotifier(
                cooldown_seconds=rep_cfg.alert_cooldown_seconds,
            ),
            interval_seconds=rep_cfg.report_interval_seconds,
        )

    print("=" * 60)
    print("          HONEYPOT - DEMO")
    print("=" * 60)
    print("Host:", listener.host)
    print("Service ports:", sorted(listener.service_ports))
    print("Ghost ports:", sorted(listener.ghost_ports))
    print()
    print("Architecture:")
    print("  NetworkListener")
    print("      -> RuleEngine")
    print("      -> AttackerTracker")
    print("      -> RuleBasePolicy")
    print("      -> DeceptionEngine")
    print("      -> BannerProvider / ServiceSimulator")
    print()
    print("Press Ctrl+C to stop the honeypot.")
    print("=" * 60)

    try:
        worker.start()
        if reporting_worker is not None:
            reporting_worker.start()
        print(f"HTTP gateway: http://{listener.host}:{server.server_port}", flush=True)
        server.serve_forever()

    except KeyboardInterrupt:
        print("\nStopping honeypot...")

    except Exception as exc:
        print(f"\nHoneypot failed: {exc}", file=sys.stderr)
        raise

    finally:
        if reporting_worker is not None:
            reporting_worker.stop()
        server.server_close()
        if listener.is_listening:
            listener.stop()
        if worker.is_alive():
            worker.join(timeout=10)

        print("Honeypot stopped.")


if __name__ == "__main__":
    main()
