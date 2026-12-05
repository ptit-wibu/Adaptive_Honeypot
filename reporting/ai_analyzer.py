"""Analyze aggregated honeypot telemetry using an OpenAI-compatible Chat API."""

import json
import os
import urllib.error
import urllib.request
from typing import Any

SYSTEM_PROMPT = """Bạn là chuyên gia phân tích an ninh mạng (SOC Analyst) cho hệ thống Low-Interaction Honeypot.
Chỉ dựa vào dữ liệu telemetry JSON được cung cấp, KHÔNG suy diễn thêm ngoài dữ liệu.
Bắt buộc trả về JSON hợp lệ theo đúng cấu trúc sau:
{
  "summary": "Tóm tắt ngắn gọn bức tranh tấn công trong kỳ",
  "overall_risk": "LOW | MEDIUM | HIGH | CRITICAL",
  "attacker_profiles": [
    {
      "source_ip": "1.2.3.4",
      "kill_chain": "Mô tả chuỗi hành vi (vd: Recon -> SQLi -> SSH)",
      "mitre_techniques": ["T1046", "T1190"],
      "risk_level": "HIGH",
      "key_payloads": ["payload tiêu biểu"]
    }
  ],
  "recommendations": [
    "Khuyến nghị cụ thể cho quản trị viên (chặn IP, rule WAF, kiểm tra lộ lọt)"
  ]
}"""

USER_PROMPT_TEMPLATE = """Phân tích dữ liệu telemetry từ Low-Interaction Honeypot trong khoảng thời gian {window_start} đến {window_end}.
Dữ liệu tổng hợp (JSON):
{aggregated_telemetry_json}
Hãy trả về kết quả phân tích đúng theo JSON schema đã quy định."""


class AIAnalyzer:
    """Call OpenAI Chat Completions API with a safe statistical fallback."""

    def __init__(
        self,
        api_key: str | None = None,
        api_base: str = "https://api.openai.com/v1",
        model: str = "gpt-4o-mini",
        timeout_seconds: float = 30.0,
        api_key_env: str = "OPENAI_API_KEY",
    ):
        self.api_key = api_key if api_key is not None else os.getenv(api_key_env, "")
        self.api_base = api_base.rstrip("/")
        self.model = model
        self.timeout_seconds = timeout_seconds

    def build_messages(self, telemetry_summary: dict[str, Any]) -> list[dict[str, str]]:
        """Build System + User prompt messages from aggregated telemetry."""
        user_content = USER_PROMPT_TEMPLATE.format(
            window_start=telemetry_summary.get("window_start", ""),
            window_end=telemetry_summary.get("window_end", ""),
            aggregated_telemetry_json=json.dumps(telemetry_summary, ensure_ascii=False, indent=2),
        )
        return [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_content},
        ]

    def analyze(self, telemetry_summary: dict[str, Any]) -> dict[str, Any]:
        """Analyze telemetry via OpenAI API, falling back to local summary on error."""
        if not self.api_key:
            return self._fallback_report(telemetry_summary, reason="Missing API key")

        url = f"{self.api_base}/chat/completions"
        payload = {
            "model": self.model,
            "messages": self.build_messages(telemetry_summary),
            "response_format": {"type": "json_object"},
            "temperature": 0.2,
        }
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
            method="POST",
        )

        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            content = data["choices"][0]["message"]["content"]
            parsed = json.loads(content)
            parsed.setdefault("source", "openai")
            return parsed
        except (urllib.error.URLError, TimeoutError, KeyError, IndexError, ValueError) as exc:
            return self._fallback_report(telemetry_summary, reason=str(exc))

    @staticmethod
    def _fallback_report(summary: dict[str, Any], reason: str) -> dict[str, Any]:
        """Generate a deterministic report when the AI API is unavailable."""
        attackers = summary.get("attackers", [])
        overall_risk = "CRITICAL" if summary.get("urgent_ips") else (
            "HIGH" if summary.get("total_detections", 0) > 0 else "LOW"
        )
        profiles = [
            {
                "source_ip": item["source_ip"],
                "kill_chain": ", ".join(item["rule_counts"].keys()) or "NORMAL_TRAFFIC",
                "mitre_techniques": [],
                "risk_level": "CRITICAL" if item["is_urgent"] else "MEDIUM",
                "key_payloads": item["sample_payloads"][:2],
            }
            for item in attackers
        ]
        return {
            "source": "fallback",
            "fallback_reason": reason,
            "summary": (
                f"Ghi nhận {summary.get('total_events', 0)} sự kiện và "
                f"{summary.get('total_detections', 0)} cảnh báo từ {len(attackers)} IP."
            ),
            "overall_risk": overall_risk,
            "attacker_profiles": profiles,
            "recommendations": [
                "Kiểm tra và cân nhắc chặn các IP có mức rủi ro HIGH/CRITICAL trên Firewall.",
            ],
        }
