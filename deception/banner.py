from config.decoy_world import decoy_world
from dataclasses import dataclass, field
import random
import threading
from typing import Any

class BannerProvider:
    def __init__(self) -> None:
        http_body_1 = decoy_world.bytes_value('banners.http_body_1')
        http_body_2 = decoy_world.bytes_value('banners.http_body_2')
        http_body_3 = decoy_world.bytes_value('banners.http_body_3')
        
        self.banners: dict[str, list[bytes]] = {
            "SSH": decoy_world.bytes_value('banners.SSH'),
            "FTP": decoy_world.bytes_value('banners.FTP'),
            "HTTP": [
                    self.build_http_banner(decoy_world.value('banners.http_server_0'), http_body_1),
                    self.build_http_banner(decoy_world.value('banners.http_server_1'), http_body_2),
                    self.build_http_banner(decoy_world.value('banners.http_server_2'), http_body_3),
                ],
            "TELNET": decoy_world.bytes_value('banners.TELNET'),
            "MYSQL": [
                    b"\x4a\x00\x00\x00\x0a" + version.encode("ascii") + b"\x00"
                    for version in decoy_world.value("banners.mysql_versions")
                ],
            }

        self.assigned_banners: dict[tuple[str, str], bytes] = {}
        self._lock = threading.Lock()

    @staticmethod
    def build_http_banner(server_header: str, body: bytes) -> bytes:
        return (
            b"HTTP/1.1 200 OK\r\n"
            + b"Server: " + server_header.encode("ascii") + b"\r\n"
            + b"Content-Type: text/html; charset=utf-8\r\n"
            + f"Content-Length: {len(body)}\r\n".encode("ascii")
            + b"Connection: close\r\n\r\n"
            + body
        )   

    def get_banner(self, source_ip: str, service: str) -> bytes:
        if not source_ip or not isinstance(source_ip, str):
            raise ValueError("IP must be string.")
        if not service or not isinstance(service, str):
            raise ValueError("Service must be string.")

        service_key = service.strip().upper()

        if service_key not in self.banners:
            raise ValueError(
                f"Service '{service}' is not support."
            )

        key = (source_ip.strip(), service_key)

        with self._lock:
            if key not in self.assigned_banners:
                self.assigned_banners[key] = random.choice(self.banners[service_key])

            return self.assigned_banners[key]

    def build_response(
        self,
        instruction: Any,
        source_ip: str,
        service: str,
    ) -> bytes:
        action = getattr(instruction, "action", None)
        action_value = getattr(action, "value", action)

        if action_value != "MISLEADING_BANNER":
            raise ValueError(
                f"Action '{action}' iis not support for Misleading Banner."
            )

        return self.get_banner(source_ip, service)
# provider = BannerProvider()
# print(provider.get_banner("192.0.2.10", "http"))
# print(provider.get_banner("192.0.2.10", "http"))
# print(provider.get_banner("192.0.2.10", "ftp"))
