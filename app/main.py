"""Entry Point chính khởi chạy hệ thống Adaptive Honeypot.

Theo kiến trúc docs/ARCHITECTURE.md:
- Khởi tạo các component: NetworkListener, Detector, AttackerTracker.
- Kết nối pipeline: NetworkEvent -> Detector -> AttackerTracker -> StageClassifier.
- Quản lý vòng đời dịch vụ và dừng an toàn (Graceful Shutdown) bằng tín hiệu SIGINT/SIGTERM.
"""

import argparse
import datetime
import os
import signal
import sys
import threading
import time
from pathlib import Path

# Đảm bảo import được các module từ project root
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

# Cấu hình UTF-8 cho Windows console nếu cần
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

from network.listener import NetworkListener
from detection.detector import Detector
from detection.rules import (
    BaseRule,
    PortScanRule,
    FloodAttackRule,
    BruteForceRule,
    SQLInjectionRule,
    XSSAttackRule,
    PathTraversalRule,
    CommandInjectionRule,
    AttackToolFingerprintRule,
    GhostPortRule,
    BenignBotCrawlerRule,
    PayloadAnomalyRule,
)
from attacker.tracker import AttackerTracker


def build_default_rules() -> list[BaseRule]:
    """Khởi tạo và nạp đầy đủ 11 quy tắc phát hiện."""
    return [
        PortScanRule(sequence_threshold=5, unique_ports_threshold=10, time_window=120),
        FloodAttackRule(connection_threshold=15, time_window=2.0),
        BruteForceRule(attempt_threshold=5, time_window=45.0),
        SQLInjectionRule(),
        XSSAttackRule(),
        PathTraversalRule(),
        CommandInjectionRule(),
        AttackToolFingerprintRule(),
        GhostPortRule(),
        BenignBotCrawlerRule(),
        PayloadAnomalyRule(),
    ]


class AdaptiveHoneypotApp:
    def __init__(self, host: str = "0.0.0.0", custom_ports: list[int] = None):
        self.host = host
        self.rules = build_default_rules()
        self.detector = Detector(rules=self.rules)
        self.tracker = AttackerTracker()
        
        self.listener = NetworkListener()
        self.listener.host = self.host
        if custom_ports:
            self.listener.service_ports = custom_ports
            self.listener.ghost_ports = set()

        self._running = False
        self._setup_worker()

    def _setup_worker(self):
        """Gắn pipeline phân tích (Detector + Tracker) trực tiếp vào luồng xử lý sự kiện mạng."""
        def pipeline_worker():
            while self._running or not self.listener.event_queue.empty():
                try:
                    event = self.listener.event_queue.get(timeout=0.5)
                except Exception:
                    if not self._running:
                        break
                    continue

                try:
                    # 1. Nhận diện hành vi
                    detection_result = self.detector.process_event(event)

                    # 2. Cập nhật AttackerState & suy luận AttackStage
                    state = self.tracker.update(detection_result=detection_result, event=event)

                    # 3. Log thông tin theo thời gian thực
                    self._log_interaction(event, detection_result, state)
                except Exception as e:
                    print(f"[App Error] Lỗi xử lý sự kiện: {e}")
                finally:
                    self.listener.event_queue.task_done()

        # Thay thế worker mặc định của listener bằng pipeline hoàn chỉnh
        self.listener._detection_worker = pipeline_worker

    def _log_interaction(self, event, result, state):
        """Hien thi chi tiet tuong tac mang ra console."""
        payload_preview = event.payload[:50].decode("utf-8", errors="ignore")
        if not payload_preview:
            payload_preview = "<TCP SYN / Connect>"
        else:
            payload_preview = repr(payload_preview)

        now_str = datetime.datetime.now().strftime("%H:%M:%S")
        print(f"\n[{now_str}] [INTERACTION] IP: {event.source_ip}:{event.source_port} -> Port {event.destination_port} (ID: {event.connection_id})")
        print(f"    |-- Raw Payload : {payload_preview}")
        print(f"    |-- Detection   : {result.behavior} (Severity: {result.severity.value})")
        print(f"    \\-- Attacker    : Stage = {state.current.stage.value} | Total Conn = {state.history.total_connections} | Scans = {state.history.scan_count} | Exploits = {state.history.exploit_count}")

    def start(self):
        """Khoi dong toan bo dich vu Honeypot."""
        self._running = True
        print("+" + "=" * 68 + "+")
        print("|                  ADAPTIVE HONEYPOT SERVER RUNNING                  |")
        print("+" + "=" * 68 + "+")
        print(f"[*] Host listening    : {self.host}")
        print(f"[*] Service Ports     : {self.listener.service_ports}")
        if self.listener.ghost_ports:
            print(f"[*] Ghost Ports       : {sorted(list(self.listener.ghost_ports))}")
        print(f"[*] Active Rules      : {len(self.rules)} rules loaded")
        print("[*] Press Ctrl+C to stop the honeypot gracefully.\n")

        # Khoi chay NetworkListener
        self.listener_thread = threading.Thread(target=self.listener.start, name="ListenerThread", daemon=True)
        self.listener_thread.start()

        try:
            while self._running:
                time.sleep(1)
        except KeyboardInterrupt:
            self.stop()

    def stop(self):
        """Dung he thong an toan."""
        if not self._running:
            return
        print("\n[*] Stopping Adaptive Honeypot...")
        self._running = False
        self.listener.stop()
        print("[*] All sockets closed and resources released. Done!")


def main():
    parser = argparse.ArgumentParser(description="Chạy Adaptive Honeypot")
    parser.add_argument("--host", default="0.0.0.0", help="Địa chỉ IP lắng nghe (mặc định 0.0.0.0)")
    parser.add_argument("--ports", type=int, nargs="+", help="Tùy chỉnh danh sách cổng (ví dụ: --ports 21 22 80 443 8080)")
    args = parser.parse_args()

    app = AdaptiveHoneypotApp(host=args.host, custom_ports=args.ports)

    # Đăng ký xử lý tín hiệu ngắt (SIGINT/SIGTERM) trên Linux & Windows
    def signal_handler(sig, frame):
        app.stop()
        sys.exit(0)

    signal.signal(signal.SIGINT, signal_handler)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, signal_handler)

    app.start()


if __name__ == "__main__":
    main()
