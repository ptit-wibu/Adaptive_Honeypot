"""Background worker that periodically analyzes SQLite telemetry and alerts via Telegram."""

import threading

from reporting.aggregator import TelemetryAggregator
from reporting.ai_analyzer import AIAnalyzer
from reporting.telegram_notifier import TelegramNotifier
from storage.database import Database


class ReportingWorker:
    """Out-of-band daemon worker for AI telemetry analysis and Telegram alerts."""

    def __init__(
        self,
        database: Database,
        aggregator: TelemetryAggregator | None = None,
        analyzer: AIAnalyzer | None = None,
        notifier: TelegramNotifier | None = None,
        interval_seconds: int = 900,
    ):
        self.database = database
        self.aggregator = aggregator or TelemetryAggregator(database)
        self.analyzer = analyzer or AIAnalyzer()
        self.notifier = notifier or TelegramNotifier()
        self.interval_seconds = interval_seconds
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def run_once(self) -> dict | None:
        """Execute one aggregate -> AI analyze -> Telegram notify -> checkpoint cycle."""
        since_iso = self.database.get_report_checkpoint()
        summary = self.aggregator.collect_since(since_iso)
        if not summary["has_activity"]:
            return None

        analysis = self.analyzer.analyze(summary)
        urgent = bool(summary.get("urgent_ips"))
        self.notifier.send_report(analysis, summary, urgent=urgent)

        if summary.get("window_end"):
            self.database.set_report_checkpoint(summary["window_end"])
        return analysis

    def _loop(self) -> None:
        while not self._stop_event.wait(self.interval_seconds):
            try:
                self.run_once()
            except Exception as exc:
                print(f"[ReportingWorker] Error: {exc}", flush=True)

    def start(self) -> None:
        """Start the reporting loop in a background daemon thread."""
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._loop, name="ReportingWorker", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """Signal the worker to stop and wait briefly for exit."""
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5)
