"""Send honeypot alerts and AI summary reports via Telegram Bot API."""

import http.client
import json
import os
import socket
import ssl
import time
from typing import Any


class _IPv4HTTPSConnection(http.client.HTTPSConnection):
    """Force IPv4 socket connection to avoid broken IPv6 routes to Telegram."""

    def connect(self) -> None:
        infos = socket.getaddrinfo(self.host, self.port, socket.AF_INET, socket.SOCK_STREAM)
        family, socktype, proto, _, sockaddr = infos[0]
        raw_sock = socket.socket(family, socktype, proto)
        raw_sock.settimeout(self.timeout)
        raw_sock.connect(sockaddr)
        context = ssl.create_default_context()
        self.sock = context.wrap_socket(raw_sock, server_hostname=self.host)


class TelegramNotifier:
    """Send Telegram messages with per-IP cooldown anti-spam."""

    def __init__(
        self,
        bot_token: str | None = None,
        chat_id: str | None = None,
        cooldown_seconds: int = 1800,
    ):
        self.bot_token = (
            bot_token if bot_token is not None else os.getenv("HONEYPOT_TELEGRAM_BOT_TOKEN", "")
        )
        self.chat_id = (
            chat_id if chat_id is not None else os.getenv("HONEYPOT_TELEGRAM_CHAT_ID", "")
        )
        self.cooldown_seconds = cooldown_seconds
        self._last_sent: dict[tuple[str, str], float] = {}

    def is_configured(self) -> bool:
        """Return True when bot token and chat ID are present."""
        return bool(self.bot_token and self.chat_id)

    def _can_send(self, key: tuple[str, str], now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        last = self._last_sent.get(key)
        if last is not None and (now - last) < self.cooldown_seconds:
            return False
        self._last_sent[key] = now
        return True

    def _post_send_message(self, payload: dict[str, Any]) -> dict[str, Any]:
        conn = _IPv4HTTPSConnection("api.telegram.org", 443, timeout=15)
        try:
            conn.request(
                "POST",
                f"/bot{self.bot_token}/sendMessage",
                body=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            resp = conn.getresponse()
            return json.loads(resp.read().decode("utf-8"))
        finally:
            conn.close()

    def send_report(
        self,
        analysis: dict[str, Any],
        summary: dict[str, Any],
        urgent: bool = False,
    ) -> bool:
        """Send an AI-analyzed alert or periodic digest to Telegram."""
        if not self.is_configured():
            return False

        alert_type = "URGENT" if urgent else "DIGEST"
        target_key = ",".join(summary.get("urgent_ips", [])) if urgent else "ALL"
        if urgent and not self._can_send((target_key, alert_type)):
            return False

        text = self._format_message(analysis, summary, urgent=urgent)
        result = self._post_send_message({"chat_id": self.chat_id, "text": text})
        return bool(result.get("ok"))

    @staticmethod
    def _format_message(
        analysis: dict[str, Any],
        summary: dict[str, Any],
        urgent: bool,
    ) -> str:
        risk = analysis.get("overall_risk", "MEDIUM")
        header = (
            f"[HONEYPOT ALERT][{risk}] Phát hiện xâm nhập nghiêm trọng"
            if urgent
            else f"[HONEYPOT REPORT][{risk}] Báo cáo Telemetry"
        )
        lines = [
            header,
            f"Thời gian: {summary.get('window_start')} -> {summary.get('window_end')}",
            f"Sự kiện: {summary.get('total_events', 0)} | Cảnh báo: {summary.get('total_detections', 0)}",
            f"Tóm tắt: {analysis.get('summary', '')}",
            "",
            "Chi tiết Attacker:",
        ]
        for p in analysis.get("attacker_profiles", []):
            mitre = ", ".join(p.get("mitre_techniques", []))
            lines.append(
                f"- {p.get('source_ip')} [{p.get('risk_level')}]: {p.get('kill_chain')}"
                + (f" (MITRE: {mitre})" if mitre else "")
            )
        recs = analysis.get("recommendations", [])
        if recs:
            lines.append("\nKhuyến nghị:")
            for r in recs:
                lines.append(f"- {r}")
        return "\n".join(lines)[:4000]
