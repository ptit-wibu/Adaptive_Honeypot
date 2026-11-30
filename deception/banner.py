from dataclasses import dataclass, field
import random
from config.decoy_world import value
import threading
from typing import Any

from adaptive.action import AdaptiveAction

class BannerProvider:
    def __init__(self) -> None:


        self.temporary_banners = self._load_banners('temporary_banners')

        self.assigned_temporary_banners: dict[
            tuple[str, str], bytes
        ] = {}

        self.banners = self._load_banners('banners')

        self.assigned_banners: dict[tuple[str, str], bytes] = {}
        self._lock = threading.Lock()

    def _load_banners(self, key):
        return {
            service: [self.build_http_banner(item['server'], item['body'].encode('utf-8'))
                      if service == 'HTTP' else item.encode('utf-8') for item in entries]
            for service, entries in value('banner', key).items()
        }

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

    def get_temporary_banner(
        self,
        source_ip: str,
        service: str
    ) -> bytes:

        source_ip = source_ip.strip()
        service_key = service.strip().upper()
        if not source_ip or not isinstance(source_ip, str):
            raise ValueError("IP must be string.")

        if not service or not isinstance(service, str):
            raise ValueError("Service must be string.")

        # service_key = service.strip().upper()

        if service_key not in self.temporary_banners:
            raise ValueError(f"Service '{service}' is not supported.")

        key = (source_ip.strip(), service_key)

        with self._lock:
            if key not in self.assigned_temporary_banners:
                self.assigned_temporary_banners[key] = random.choice(
                    self.temporary_banners[service_key]
                )

            return self.assigned_temporary_banners[key]

    def get_banner(self, source_ip: str, service: str) -> bytes:
        if not source_ip or not isinstance(source_ip, str):
            raise ValueError("IP must be string.")
        if not service or not isinstance(service, str):
            raise ValueError("Service must be string.")
        
        source_ip = source_ip.strip()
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

        if action == AdaptiveAction.MISLEADING_BANNER:
            return self.get_banner(source_ip, service)

        if action == AdaptiveAction.TEMPORARY_BANNER:
            return self.get_temporary_banner(source_ip, service)

        raise ValueError(f"Unsupported banner action: {action}")

    # def build_response(
    #     self,
    #     instruction: Any,
    #     source_ip: str,
    #     service: str,
    # ) -> bytes:
    #     action = getattr(instruction, "action", None)
    #     action_value = getattr(action, "value", action)

    #     if action_value != "MISLEADING_BANNER":
    #         raise ValueError(
    #             f"Action '{action}' iis not support for Misleading Banner."
    #         )

    #     return self.get_banner(source_ip, service)
# provider = BannerProvider()
# print(provider.get_banner("192.0.2.10", "http"))
# print(provider.get_banner("192.0.2.10", "http"))
# print(provider.get_banner("192.0.2.10", "ftp"))