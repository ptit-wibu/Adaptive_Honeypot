import os
import sys
import threading

CORE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if CORE_DIR not in sys.path:
    sys.path.insert(0, CORE_DIR)

from network.listener import NetworkListener


def main() -> None:
    listener = NetworkListener()

    listener.host = "0.0.0.0"

    print("=" * 60)
    print("          ADAPTIVE HONEYPOT - MVP DEMO")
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
        listener.start()

    except KeyboardInterrupt:
        print("\nStopping honeypot...")

    except Exception as exc:
        print(f"\nHoneypot failed: {exc}", file=sys.stderr)
        raise

    finally:
        if listener.is_listening:
            listener.stop()

        print("Honeypot stopped.")


if __name__ == "__main__":
    main()
