"""
honey_adapter.py
Cầu nối (Adapter) gắn Lõi Adaptive Honeypot vào môi trường Web HTTP.
Hoàn toàn Dynamic & Trực quan:
- Nhận diện XSS: Nếu attacker inject script vào Web (HTML context), phản chiếu lại mã HTML
  để trình duyệt thực thi đoạn script (bật popup alert mồi nhử) khiến attacker tin 100% web dính lỗi.
- Các cuộc tấn công khác (SQLi, Webshell, LFI): Trả về JSON Data hoặc kết quả lệnh hệ thống tương ứng.
"""

import sys
import os
import uuid
import time
import json
from urllib.parse import parse_qs, unquote_plus
from datetime import datetime, timezone

# Đưa đường dẫn Adaptive_Honeypot vào sys.path
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if os.path.exists(os.path.join(BASE_DIR, "Adaptive_Honeypot")):
    HONEYPOT_DIR = os.path.join(BASE_DIR, "Adaptive_Honeypot")
else:
    HONEYPOT_DIR = BASE_DIR
if HONEYPOT_DIR not in sys.path:
    sys.path.insert(0, HONEYPOT_DIR)
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from network.events import NetworkEvent
from detection.rules import DetectionEvidence, RuleSeverity
from detection.detector import RuleEngine
from attacker.tracker import AttackerTracker
from attacker.stage import classify_stage, AttackStage
from adaptive.policy import RuleBasePolicy
from adaptive.q_learning import QLearning
from adaptive.action import AdaptiveAction
from deception.engines import DeceptionEngine, DeceptionInstruction
from config.settings import settings
from storage.database import Database
from telemetry.collector import TelemetryCollector


class HoneyWebAdapter:
    def __init__(self):
        database_path = settings.storage.database_path
        self.database = Database(database_path)
        self.telemetry = TelemetryCollector(self.database)
        self.rule_engine = RuleEngine()
        self.attacker_tracker = AttackerTracker()
        self.q_learning = QLearning() if settings.adaptive.enable_q_learning else None
        self.policy = RuleBasePolicy(q_learning=self.q_learning)
        self.deception_engine = DeceptionEngine()

    def process_web_request(
        self,
        source_ip: str,
        method: str,
        path: str,
        query: str = "",
        body: bytes = b"",
        connection_id: str | None = None,
        source_port: int = 10000,
        destination_port: int = 80,
        is_monitored: bool = True,
    ):
        """
        Nhận HTTP Request thô từ bất kỳ API nào, chuyển vào Honeypot Core
        để tự động phân tích và tạo phản hồi động.
        """
        # 1. Tái hiện toàn bộ HTTP Payload thô để RuleEngine phân tích đầy đủ
        payload_header = f"{method} {path}"
        if query:
            payload_header += f"?{query}"
        payload_header += " HTTP/1.1\r\n"
        payload_bytes = payload_header.encode("utf-8", errors="ignore")
        if body:
            payload_bytes += b"\r\n" + body

        conn_id = connection_id or f"web_{uuid.uuid4().hex[:8]}"
        now = datetime.now(timezone.utc)

        # 2. Đóng gói thành NetworkEvent chuẩn của Honeypot
        event = NetworkEvent(
            timestamp=now,
            source_ip=source_ip,
            source_port=source_port,
            destination_port=destination_port,
            protocol="HTTP",
            payload=payload_bytes,
            connection_id=conn_id
        )

        # 3. RuleEngine kiểm tra mọi dấu vết tấn công
        evidences = self.rule_engine.process_event(event)
        self.telemetry.record_event(event)
        for ev in evidences:
            self.telemetry.record_detection(ev)

        # 4. AttackerTracker cập nhật điểm vi phạm và hành vi
        attacker_state = self.attacker_tracker.update_from_event(event)
        for ev in evidences:
            self.attacker_tracker.update_from_detection(ev)
        self.telemetry.record_attacker_state(attacker_state)

        # 5. Phân loại giai đoạn tấn công (Reconnaissance, Exploitation, Post-Exploitation)
        stage = classify_stage(attacker_state)

        # 6. Policy / Q-Learning tự động chọn AdaptiveAction
        action = self.policy.select(stage=stage, state=attacker_state)
        self.telemetry.record_response(
            source_ip=source_ip,
            connection_id=conn_id,
            action=action,
        )

        # 7. Chuyển thành DeceptionInstruction
        instruction = self.deception_engine.translate(action)

        detected_rule_names = [e.rule_name for e in evidences]
        for log_line in (
            f"Processed event: connection={conn_id}, attacker={source_ip}, "
            f"stage={stage.name}, action={action.name}, evidences={len(evidences)}",
            f"Evidence rules: {detected_rule_names}",
        ):
            print(log_line.encode("ascii", errors="backslashreplace").decode("ascii"))

        # 8. De xuat 5: Xu ly tuyen khong duoc giam sat (Catch-All 404 & Nguy trang phong thu doc lap UI)
        if not is_monitored:
            has_exploit = any(
                e.rule_name in ("SQL_INJECTION", "XSS_ATTACK", "PATH_TRAVERSAL", "COMMAND_INJECTION")
                for e in evidences
            )
            # Neu co XSS tren unmonitored path -> Reflected XSS tu nhien tren trang 404
            if any(e.rule_name == "XSS_ATTACK" for e in evidences) or "<script" in path.lower() or "<script" in unquote_plus(query).lower():
                unquoted_path = unquote_plus(path)
                unquoted_query = unquote_plus(query)
                reflected_target = f"{unquoted_path}?{unquoted_query}" if query else unquoted_path
                xss_404 = (
                    "<html>\r\n"
                    "<head><title>404 Not Found</title></head>\r\n"
                    "<body>\r\n"
                    "<center><h1>404 Not Found</h1></center>\r\n"
                    f"<p>The requested URL {reflected_target} was not found on this server.</p>\r\n"
                    "<hr><center>nginx/1.24.0 (Ubuntu)</center>\r\n"
                    "</body>\r\n"
                    "</html>"
                )
                return instruction, xss_404, 404, "text/html; charset=utf-8"

            if not has_exploit:
                # Ghi nhan hanh vi do tham Web Scanning / Directory Enumeration
                is_sensitive_probe = any(
                    k in path.lower()
                    for k in ("admin", "wp-", ".env", "config", "php", "actuator", "backup", "shell", "git", "api")
                )
                recon_evidence = DetectionEvidence(
                    rule_name="WEB_RECONNAISSANCE",
                    severity=RuleSeverity.MEDIUM if is_sensitive_probe else RuleSeverity.LOW,
                    source_ip=source_ip,
                    timestamp=now,
                    connection_id=conn_id,
                    details={
                        "path": path,
                        "method": method,
                        "query": query,
                        "destination_port": destination_port,
                        "reason": "Unmonitored path reconnaissance scan",
                    }
                )
                evidences.append(recon_evidence)
                self.telemetry.record_detection(recon_evidence)
                attacker_state = self.attacker_tracker.update_from_detection(recon_evidence)
                self.telemetry.record_attacker_state(attacker_state)

                # Tra ve trang loi 404 thuan Nginx chuan muc
                nginx_404 = (
                    "<html>\r\n"
                    "<head><title>404 Not Found</title></head>\r\n"
                    "<body>\r\n"
                    "<center><h1>404 Not Found</h1></center>\r\n"
                    "<hr><center>nginx/1.24.0 (Ubuntu)</center>\r\n"
                    "</body>\r\n"
                    "</html>"
                )
                return instruction, nginx_404, 404, "text/html; charset=utf-8"

        # 9. Tat ca phan hoi lua dao (SQLi, XSS, Webshell, LFI,...) deu do Honeypot Core sinh tu HoneytokenManager
        #    Adapter hoan toan doc lap, khong chua bat ky logic danh lua rieng le nao.
        raw_response = self.deception_engine.build_response(
            instruction=instruction,
            source_ip=source_ip,
            service="HTTP",
            payload=payload_bytes,
            evidences=evidences
        )

        response_body, status_code, content_type = self._format_http_response(raw_response)
        return instruction, response_body, status_code, content_type

    def _format_http_response(self, raw_response: bytes | None):
        """
        Chuẩn hóa kết quả sinh ra từ DeceptionEngine thành HTTP Status, Headers và Body
        phù hợp với HTTP client/attacker.
        """
        if not raw_response:
            return '{"status": "success", "message": "OK"}', 200, "application/json"

        # Nếu response đã là HTTP payload thô (có HTTP/1.1 ...)
        if raw_response.startswith(b"HTTP/"):
            parts = raw_response.split(b"\r\n\r\n", 1)
            header_lines = parts[0].split(b"\r\n")
            status_line = header_lines[0].decode("utf-8", errors="ignore")
            status_code = int(status_line.split()[1]) if len(status_line.split()) > 1 else 200
            body = parts[1].decode("utf-8", errors="ignore") if len(parts) > 1 else ""

            content_type = "text/html; charset=utf-8"
            for line in header_lines[1:]:
                if line.lower().startswith(b"content-type:"):
                    content_type = line.split(b":", 1)[1].strip().decode("utf-8", errors="ignore")
                    break

            return body, status_code, content_type

        # Neu la JSON tu HoneytokenManager (hoac text tu shell/passwd)
        text_body = raw_response.decode("utf-8", errors="ignore")
        if text_body.strip().startswith("{") or text_body.strip().startswith("["):
            status_code = 200
            try:
                data = json.loads(text_body)
                if isinstance(data, dict) and (data.get("code") == 500 or data.get("status") == "error"):
                    status_code = 500
            except Exception:
                pass
            return text_body, status_code, "application/json; charset=utf-8"

        return text_body, 200, "text/plain; charset=utf-8" 
