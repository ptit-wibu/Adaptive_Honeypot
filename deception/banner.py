from dataclasses import dataclass, field
import random
import threading
from typing import Any

from adaptive.action import AdaptiveAction

class BannerProvider:
    def __init__(self) -> None:
        http_body_1 = b"<html><body><h1>Welcome</h1></body></html>"
        http_body_2 = b"<html><body><h1>Company Portal</h1></body></html>"
        http_body_3 = b"<html><body><h1>Service Ready</h1></body></html>"


        self.temporary_banners: dict[str, list[bytes]] = {
            "SSH": [
                b"SSH-2.0-OpenSSH\r\n",
            ],
            "FTP": [
                b"220 File Service Ready\r\n",
            ],
            "HTTP": [
                self.build_http_banner(
                    "Web Service",
                    b"<html><body><h1>Service Ready</h1></body></html>"
                ),
            ],
            "TELNET": [
                b"Remote Service Ready\r\nlogin: ",
            ],
            "MYSQL": [
                b"\x4a\x00\x00\x00\x0a8.0.31\x00",
            ],
        }

        self.assigned_temporary_banners: dict[
            tuple[str, str], bytes
        ] = {}

        self.banners: dict[str, list[bytes]] = {
            "SSH": [
                    b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n",
                    b"SSH-2.0-OpenSSH_7.4p1 Debian-10+deb9u7\r\n",
                    b"SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2\r\n",
                    b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u2\r\n",
                    b"SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u3\r\n",
                ],
            "FTP": [
                    b"220 ProFTPD 1.3.7a Server ready\r\n",
                    b"220 ProFTPD 1.3.5 Server (Debian)\r\n",
                    b"220 vsFTPd 2.3.4 (Backdoor version)\r\n",
                    b"220 FileZilla Server 1.6.7 ready\r\n",
                    b"220 Pure-FTPd ready for service.\r\n",
                ],
            "HTTP": [
                    self.build_http_banner("nginx/1.22.1", http_body_1),
                    self.build_http_banner("Apache/2.4.29 (Ubuntu)", http_body_2),
                    self.build_http_banner("Apache/2.2.22 (Ubuntu)", http_body_3),
                ],
            "TELNET": [
                    b"Ubuntu 22.04 LTS\r\nlogin: ",
                    b"Ubuntu 18.04.6 LTS\r\nlogin: ",
                    b"Ubuntu 14.04.6 LTS\r\nlogin: ",
                    b"Debian GNU/Linux 11\r\nlogin: ",
                    b"Ubuntu 20.04.6 LTS\r\nlogin: ",
                ],
            "MYSQL": [
                    b"\x4a\x00\x00\x00\x0a8.0.31\x00",
                    b"\x4a\x00\x00\x00\x0a5.7.33-0ubuntu0.16.04.1\x00",
                    b"\x4a\x00\x00\x00\x0a5.5.62-0ubuntu0.14.04.1\x00",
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