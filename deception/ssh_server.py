"""Minimal SSH server for the Adaptive Honeypot.

Only provides password authentication and a simulated interactive/exec shell.
No command is executed by the host operating system.
"""
from __future__ import annotations

import hmac
import os
import threading
import time
from pathlib import Path
from typing import Callable

import paramiko


class _SSHServerInterface(paramiko.ServerInterface):
    def __init__(
        self,
        username: str,
        password: str,
        login_handler: Callable[[], None] | None = None,
        auth_handler: Callable[[str, str], bool] | None = None,
    ):
        self.username = username
        self.password = password
        self.login_handler = login_handler
        self.auth_handler = auth_handler
        self.shell_requested = threading.Event()
        self.exec_requested = threading.Event()
        self.exec_command: bytes | None = None

    def get_allowed_auths(self, username: str) -> str:
        return "password"

    def check_auth_password(self, username: str, password: str) -> int:
        if self.auth_handler is not None:
            authenticated = self.auth_handler(username, password)
        else:
            username_ok = hmac.compare_digest(username, self.username)
            password_ok = hmac.compare_digest(password, self.password)
            authenticated = username_ok and password_ok
        if authenticated:
            if self.login_handler is not None:
                self.login_handler()
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind: str, chanid: int) -> int:
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, channel, term, width, height,
                                  pixelwidth, pixelheight, modes) -> bool:
        return True

    def check_channel_shell_request(self, channel) -> bool:
        self.shell_requested.set()
        return True

    def check_channel_exec_request(self, channel, command: bytes) -> bool:
        self.exec_command = command
        self.exec_requested.set()
        return True


class SSHHoneypotServer:
    """Small Paramiko wrapper. `command_handler` must return simulated bytes."""

    def __init__(
        self,
        username: str = "",
        password: str = "",
        host_key_path: str = "data/ssh_host_key",
        auth_handler: Callable[[str, str], bool] | None = None,
    ):
        self.username = username
        self.password = password
        self.auth_handler = auth_handler
        self.host_key_path = Path(host_key_path)
        if not self.host_key_path.is_absolute():
            # Resolve relative to the project, not the process working directory.
            project_root = Path(__file__).resolve().parent.parent
            self.host_key_path = project_root / self.host_key_path
        self.host_key = self._load_or_create_host_key()

    def _load_or_create_host_key(self):
        self.host_key_path.parent.mkdir(parents=True, exist_ok=True)
        if self.host_key_path.exists():
            return paramiko.RSAKey.from_private_key_file(str(self.host_key_path))

        key = paramiko.RSAKey.generate(2048)
        key.write_private_key_file(str(self.host_key_path))
        try:
            os.chmod(self.host_key_path, 0o600)
        except OSError:
            pass
        return key

    @staticmethod
    def _prompt() -> bytes:
        return b"honeypot@ubuntu:~$ "


    def handle_client(
        self,
        client_socket,
        ssh_banner: bytes,
        command_handler: Callable[[bytes], bytes],
        login_handler: Callable[[], None] | None = None,
        auth_handler: Callable[[str, str], bool] | None = None,
        logout_handler: Callable[[], None] | None = None,
    ) -> None:
        transport = None
        channel = None
        try:
            # Mỗi kết nối tạo một Transport mới.
            # Paramiko tự thực hiện SSH Key Exchange và tạo
            # session keys mới cho kết nối này.
            transport = paramiko.Transport(client_socket)

            # Host key cố định để xác thực danh tính SSH server.
            transport.add_server_key(self.host_key)

            if ssh_banner:
                # Paramiko sends its own SSH identification line.
                transport.local_version = ssh_banner.decode(
                    "ascii", errors="ignore"
                ).strip()

            server = _SSHServerInterface(
                self.username,
                self.password,
                login_handler=login_handler,
                auth_handler=auth_handler or self.auth_handler,
            )

            transport.start_server(server=server)
            channel = transport.accept(10)
            if channel is None:
                return


            channel.settimeout(0.5)

            # Support `ssh user@host "command"` as well as an interactive shell.
            request_deadline = time.monotonic() + 5
            while not (
                server.exec_requested.is_set()
                or server.shell_requested.is_set()
            ):
                if time.monotonic() >= request_deadline:
                    return
                server.exec_requested.wait(0.1)

            if server.exec_requested.is_set():
                try:
                    output = command_handler(server.exec_command or b"")
                    if output:
                        channel.sendall(output)
                    channel.send_exit_status(0)
                except Exception as exc:
                    error = f"SSH command processing failed: {exc}\r\n"
                    channel.send_stderr(error.encode("utf-8", errors="replace"))
                    channel.send_exit_status(1)
                finally:
                    channel.shutdown_write()
                return

            channel.sendall(
                b"Welcome to Ubuntu 22.04 LTS (GNU/Linux)\r\n"
                #b"Interactive simulated shell. Commands are not executed on host.\r\n"
            )
            channel.sendall(self._prompt())
            buffer = bytearray()
            last_was_cr = False

            while transport.is_active() and not channel.closed:
                try:
                    chunk = channel.recv(1024)
                except TimeoutError:
                    continue
                except OSError:
                    break

                if not chunk:
                    break

                for byte in chunk:
                    # OpenSSH clients commonly send CRLF. Process it as one Enter.
                    if byte == 10 and last_was_cr:
                        last_was_cr = False
                        continue

                    if byte in (10, 13):
                        last_was_cr = (byte == 13)
                        channel.sendall(b"\r\n")

                        if not buffer:
                            channel.sendall(self._prompt())
                            continue

                        command = bytes(buffer).strip()
                        buffer.clear()
                        lowered = command.lower()

                        if lowered in (b"exit", b"logout", b"quit"):
                            channel.sendall(b"logout\r\n")
                            channel.send_exit_status(0)
                            channel.shutdown_write()
                            return

                        if lowered == b"clear":
                            channel.sendall(b"\x1b[2J\x1b[H" + self._prompt())
                            continue

                        try:
                            output = command_handler(command)
                            if output:
                                channel.sendall(
                                    output.rstrip(b"\r\n") + b"\r\n"
                                )
                            else:
                                channel.sendall(
                                    b"bash: command returned no output\r\n"
                                )
                        except Exception as exc:
                            message = (
                                f"SSH command processing failed: {exc}\r\n"
                            )
                            channel.sendall(message.encode(
                                "utf-8", errors="replace"
                            ))
                        channel.sendall(self._prompt())
                        continue

                    last_was_cr = False

                    if byte in (8, 127):
                        if buffer:
                            buffer.pop()
                            channel.sendall(b"\b \b")
                        continue

                    if byte >= 32 and len(buffer) < 2048:
                        buffer.append(byte)
                        # Paramiko does not echo PTY input automatically.
                        channel.sendall(bytes([byte]))

        finally:
            if logout_handler is not None:
                try:
                    logout_handler()
                except Exception:
                    pass
            if channel is not None:
                try:
                    if not channel.closed:
                        channel.shutdown_write()
                        # Give the SSH client time to receive EOF/exit-status
                        # and close the session before tearing down transport.
                        deadline = time.monotonic() + 1.0
                        while (
                            not channel.closed
                            and transport is not None
                            and transport.is_active()
                            and time.monotonic() < deadline
                        ):
                            time.sleep(0.05)
                    channel.close()
                except Exception:
                    pass
            if transport is not None:
                try:
                    transport.close()
                except Exception:
                    pass
