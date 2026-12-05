
import datetime
import queue
import random
import select
import socket
import threading

from dataclasses import dataclass
from typing import Optional
from adaptive.action import AdaptiveAction
from config.settings import settings
from config.decoy_world import byte_values, value
from detection.rules import DetectionEvidence
from network.events import NetworkEvent
from deception.engines import DeceptionEngine, DeceptionInstruction
from deception.ssh_server import SSHHoneypotServer
from detection.detector import RuleEngine
from attacker.tracker import AttackerTracker
from attacker.stage import AttackStage, classify_stage
from adaptive.policy import RuleBasePolicy
from adaptive.q_learning import QLearning
from storage.database import Database
from telemetry.collector import TelemetryCollector



@dataclass
class PendingResponse:
    event: NetworkEvent
    instruction: DeceptionInstruction
    evidences: list[DetectionEvidence]
    honeytoken_status: str = "NO_MATCH"


class NetworkListener:
    def __init__(self):
        network_config = settings.network

        self.host = network_config.host
        self.service_ports = list(network_config.service_ports)

        self.database_ghost_ports = list(network_config.database_ghost_ports)
        self.infrastructure_ghost_ports = list(network_config.infrastructure_ghost_ports)
        selected_database_ports = set(random.sample(self.database_ghost_ports,network_config.selected_database_ports))
        selected_infrastructure_ports = set(random.sample(self.infrastructure_ghost_ports,network_config.selected_infrastructure_ports))

        random_ghost_ports = set(random.sample(range(network_config.random_ghost_port_min,network_config.random_ghost_port_max + 1),network_config.random_ghost_port_count))

        self.ghost_ports = (selected_database_ports| selected_infrastructure_ports| random_ghost_ports)

        self.connection_counter = 0
        self.is_listening = False
        self.server_sockets = []
        self.event_queue = queue.Queue(maxsize=network_config.event_queue_maxsize)

        self.detection_thread = None
        self.client_sockets = []
        self.worker_threads = []
        self.thread_lock = threading.Lock()

        self.response_queues: dict[str, queue.Queue[PendingResponse]] = {}
        self.response_queue_lock = threading.Lock()

        # Authenticated sessions are tracked per connection, not per source IP.
        self.authenticated_sessions: set[str] = set()
        self.authenticated_sessions_lock = threading.RLock()

        self.rule_engine = RuleEngine(ghost_ports=self.ghost_ports)
        self.attacker_tracker = AttackerTracker()
        #self.policy = RuleBasePolicy()
        self.q_learning = (
            QLearning()
            if settings.adaptive.enable_q_learning
            else None
        )

        self.policy = RuleBasePolicy(
            q_learning=self.q_learning
        )
        self.deception_engine = DeceptionEngine()
        self.ssh_server = None
        self.ssh_server_lock = threading.Lock()

        self.database = Database()
        self.telemetry = TelemetryCollector(self.database)

        # Một queue và một thread duy nhất chuyên ghi Telemetry.
        self.telemetry_queue = queue.Queue()
        self.telemetry_thread = None

    def _submit_telemetry(self, method_name, *args, **kwargs) -> None:
        """Đưa một thao tác ghi Telemetry vào queue, không ghi DB tại đây."""
        self.telemetry_queue.put((method_name, args, kwargs))

    def _telemetry_worker(self) -> None:
        """Tiêu thụ tuần tự các yêu cầu ghi Telemetry."""
        while True:
            task = self.telemetry_queue.get()

            try:
                if task is None:
                    break

                method_name, args, kwargs = task
                method = getattr(self.telemetry, method_name)
                method(*args, **kwargs)

            except Exception as exc:
                print(f"Telemetry recording error: {exc}")

            finally:
                self.telemetry_queue.task_done()

    def _get_service(self, port: int) -> Optional[str]:
        service_map = {
            21: "FTP",
            22: "SSH",
            80: "HTTP",
            443: "HTTP",
        }
        return service_map.get(port)

    def _register_response_queue(
        self,
        connection_id: str,
    ) -> queue.Queue[PendingResponse]:
        with self.response_queue_lock:
            if connection_id in self.response_queues:
                raise ValueError(
                    f"Response queue already exists: {connection_id}"
                )

            response_queue: queue.Queue[PendingResponse] = queue.Queue()
            self.response_queues[connection_id] = response_queue
            return response_queue

    def _get_response_queue(
        self,
        connection_id: str,
    ) -> Optional[queue.Queue[PendingResponse]]:
        with self.response_queue_lock:
            return self.response_queues.get(connection_id)

    def _unregister_response_queue(self, connection_id: str) -> None:
        with self.response_queue_lock:
            self.response_queues.pop(connection_id, None)

    def _send_initial_banner(
        self,
        client_socket: socket.socket,
        source_ip: str,
        service: Optional[str],
    ) -> None:
        if service not in ("FTP", "SSH"):
            return

        banner = self.deception_engine.banner_provider.get_banner(
            source_ip=source_ip,
            service=service,
        )

        client_socket.sendall(banner)

    def _get_http_server_header(self, source_ip: str) -> Optional[bytes]:
        banner = self.deception_engine.banner_provider.get_banner(
            source_ip=source_ip,
            service="HTTP",
        )

        for line in banner.split(b"\r\n"):
            if line.lower().startswith(b"server:"):
                return line

        return None

    def _prepare_http_response(
        self,
        response: bytes,
        source_ip: str,
    ) -> bytes:
        server_header = self._get_http_server_header(source_ip)

        if response.startswith(b"HTTP/"):
            header_end = response.find(b"\r\n\r\n")

            if header_end == -1:
                body = b""
                headers = response.split(b"\r\n")
            else:
                headers = response[:header_end].split(b"\r\n")
                body = response[header_end + 4:]

            has_server_header = any(
                line.lower().startswith(b"server:")
                for line in headers[1:]
            )

            if server_header and not has_server_header:
                headers.insert(1, server_header)

            has_content_length = any(
                line.lower().startswith(b"content-length:")
                for line in headers[1:]
            )

            if not has_content_length:
                headers.append(
                    f"Content-Length: {len(body)}".encode("ascii")
                )

            if not any(
                line.lower().startswith(b"connection:")
                for line in headers[1:]
            ):
                headers.append(b"Connection: close")

            return b"\r\n".join(headers) + b"\r\n\r\n" + body

        headers = [
            b"HTTP/1.1 200 OK",
            b"Content-Type: text/html; charset=utf-8",
            f"Content-Length: {len(response)}".encode("ascii"),
            b"Connection: close",
        ]

        if server_header:
            headers.insert(1, server_header)

        return b"\r\n".join(headers) + b"\r\n\r\n" + response


    def _get_ssh_server(self) -> SSHHoneypotServer:
        """Create one shared SSH server and host key, safely across workers."""
        with self.ssh_server_lock:
            if self.ssh_server is None:
                host_key_path = value("ssh", "host_key_path")
                self.ssh_server = SSHHoneypotServer(
                    host_key_path=host_key_path,
                )
            return self.ssh_server

    def _record_ssh_auth_attempt(
        self,
        addr,
        connection_id: str,
        username: str,
        password: str,
        success: bool,
    ) -> None:
        """Queue the actual result of one SSH password-auth attempt."""
        event = NetworkEvent(
            timestamp=datetime.datetime.now(datetime.timezone.utc),
            source_ip=addr[0],
            source_port=addr[1],
            destination_port=22,
            protocol="AUTH",
            payload=(
                f"AUTH_SUCCESS|USERNAME={username}|PASSWORD={password}".encode()
                if success else
                f"AUTH_FAILED|USERNAME={username}|PASSWORD={password}".encode()
            ),
            connection_id=connection_id,
        )
        self.event_queue.put(event)

    def _process_ssh_login(
        self,
        addr,
        connection_id: str,
    ) -> None:
        """Record a successful SSH login using the same state transition as FTP."""
        event = NetworkEvent(
            timestamp=datetime.datetime.now(datetime.timezone.utc),
            source_ip=addr[0],
            source_port=addr[1],
            destination_port=22,
            protocol="TCP",
            payload=b"SSH_LOGIN_SUCCESS",
            connection_id=connection_id,
        )
        self.event_queue.put(event)

        response_queue = self._get_response_queue(connection_id)
        if response_queue is None:
            return

        try:
            pending = response_queue.get(
                timeout=settings.network.response_timeout
            )
        except queue.Empty:
            print(f"SSH login processing timeout: {connection_id}")
            return

        if pending.event is not event:
            print(f"SSH login event mismatch: {connection_id}")
            return

        # Authentication itself is handled by Paramiko; the policy event is
        # consumed here so it cannot remain in the per-connection queue.
        self.policy.update_action_result(
            attacker_id=addr[0],
            action=pending.instruction.action,
            success=True,
        )

    def _process_ssh_command(
        self,
        command: bytes,
        addr,
        connection_id: str,
    ) -> bytes:
        """Route an SSH shell command through the existing detection/policy path."""
        event = NetworkEvent(
            timestamp=datetime.datetime.now(datetime.timezone.utc),
            source_ip=addr[0],
            source_port=addr[1],
            destination_port=22,
            protocol="TCP",
            payload=command,
            connection_id=connection_id,
        )

        response_queue = self._get_response_queue(connection_id)
        if response_queue is None:
            raise RuntimeError(
                f"SSH response queue unavailable: {connection_id}"
            )

        self.event_queue.put(event)

        try:
            pending = response_queue.get(
                timeout=settings.network.response_timeout
            )
        except queue.Empty as exc:
            raise TimeoutError(
                f"SSH response timeout: {connection_id}"
            ) from exc

        if pending.event is not event:
            raise RuntimeError(
                f"SSH response/event mismatch: {connection_id}"
            )

        action_success = None
        try:
            response = self.deception_engine.build_response(
                instruction=pending.instruction,
                source_ip=addr[0],
                service="SSH",
                payload=command,
                evidences=pending.evidences,
            )
            if response is None:
                raise RuntimeError(
                    f"SSH command produced no response: {command!r}"
                )
            action_success = True
            return response
        except Exception:
            action_success = False
            raise
        finally:
            self.policy.update_action_result(
                attacker_id=addr[0],
                action=pending.instruction.action,
                success=action_success,
            )

    def _check_ssh_credentials(
        self,
        addr,
        connection_id: str,
        username: str,
        password: str,
    ) -> bool:
        success = self.deception_engine.honeytoken_manager.check_ssh_credentials(
            source_ip=addr[0],
            username=username,
            password=password,
            connection_id=connection_id,
        )

        result = "AUTH_SUCCESS" if success else "AUTH_FAILED"

        print(
            f"[SSH_AUTH] connection={connection_id}, "
            f"ip={addr[0]}, "
            f"username={username}, "
            f"password={password}, "
            f"result={result}"
        )

        self._record_ssh_auth_attempt(
            addr=addr,
            connection_id=connection_id,
            username=username,
            password=password,
            success=success,
        )
        return success

    def _close_authenticated_session(self, connection_id: str) -> None:
        """Forget the authenticated state when an SSH session ends."""
        with self.authenticated_sessions_lock:
            self.authenticated_sessions.discard(connection_id)

    def _run_ssh_session(
        self,
        client_socket: socket.socket,
        addr,
        connection_id: str,
    ) -> None:
        banner = self.deception_engine.banner_provider.get_banner(
            source_ip=addr[0],
            service="SSH",
        )
        try:
            self._get_ssh_server().handle_client(
                client_socket=client_socket,
                ssh_banner=banner,
                command_handler=lambda command: self._process_ssh_command(
                    command=command,
                    addr=addr,
                    connection_id=connection_id,
                ),
                login_handler=lambda: self._process_ssh_login(
                    addr=addr,
                    connection_id=connection_id,
                ),
                logout_handler=lambda: self._close_authenticated_session(connection_id),
                auth_handler=lambda username, password: self._check_ssh_credentials(
                    addr=addr,
                    username=username,
                    password=password,
                    connection_id=connection_id,
                ),
            )
        finally:
            self._close_authenticated_session(connection_id)

    def _handle_connection(
        self,
        client_socket: socket.socket,
        addr,
        connection_id: str,
    ) -> None:
        service = None

        try:
            destination_port = client_socket.getsockname()[1]
            service = self._get_service(destination_port)

            # Consume the TCP connect event before handling any service
            # traffic so its response cannot be mistaken for a later event.
            connection_queue = self._get_response_queue(connection_id)
            if connection_queue is None:
                return
            try:
                connection_pending = connection_queue.get(
                    timeout=settings.network.response_timeout
                )
            except queue.Empty:
                print(f"Timeout waiting for connection policy: {connection_id}")
                return

            if connection_pending.event.payload != b"":
                print(f"Unexpected connection event for {connection_id}")
                return

            self.deception_engine.apply_connection_action(
                connection_pending.instruction
            )

            if service == "SSH":
                self._run_ssh_session(
                    client_socket=client_socket,
                    addr=addr,
                    connection_id=connection_id,
                )
                return

            self._send_initial_banner(
                client_socket=client_socket,
                source_ip=addr[0],
                service=service,
            )

            ftp_buffer = b""
            
            while True:
                # data = client_socket.recv(settings.network.receive_buffer_size)

                # if not data:
                #     break
                if service == "FTP":
                    while b"\r\n" not in ftp_buffer:
                        chunk = client_socket.recv(
                            settings.network.receive_buffer_size
                        )

                        if not chunk:
                            break

                        ftp_buffer += chunk

                    if b"\r\n" not in ftp_buffer:
                        break

                    data, ftp_buffer = ftp_buffer.split(b"\r\n", 1)

                else:
                    data = client_socket.recv(
                        settings.network.receive_buffer_size
                    )

                    if not data:
                        break
                    
                event = NetworkEvent(
                    timestamp=datetime.datetime.now(datetime.timezone.utc),
                    source_ip=addr[0],
                    source_port=addr[1],
                    destination_port=destination_port,
                    protocol="TCP",
                    payload=data,
                    connection_id=connection_id,
                )

                self.event_queue.put(event)

                response_queue = self._get_response_queue(connection_id)

                if response_queue is None:
                    break

                try:
                    pending = response_queue.get(
                        timeout=settings.network.response_timeout
                    )
                    # print(
                    #     f"[DEQUEUE] connection={connection_id}, "
                    #     f"action={pending.instruction.action.name}"
                    # )
                except queue.Empty:
                    print(f"Timeout waiting for response: {connection_id}")
                    break

                if pending.event is not event:
                    print(f"Response/event mismatch: {connection_id}")
                    break

                # Theo dõi kết quả thực thi action
                action_success = None

                try:
                    if service == "FTP" and pending.honeytoken_status == "LOGIN_SUCCESS":
                        response = byte_values(
                            'listener', 'ftp_session'
                        )['login_success']

                    elif service == "FTP" and pending.honeytoken_status == "AUTH_FAILED":
                        response = byte_values(
                            'services', 'ftp_protocol'
                        )['pass']

                    elif service == "FTP" and pending.honeytoken_status == "POST_LOGIN_ALLOWED":
                        response = self.deception_engine.build_ftp_post_login_response(
                            pending.event.payload
                        )

                    elif service == "FTP" and pending.honeytoken_status == "POST_LOGIN_ALLOWED":
                        response = self.deception_engine.build_ftp_post_login_response(
                            pending.event.payload
                        )

                    elif service == "FTP" and pending.honeytoken_status == "RESTRICTED":
                        response = byte_values(
                            'listener', 'ftp_session'
                        )['restricted']

                    elif service == "FTP" and pending.honeytoken_status == "QUIT":
                        response = byte_values(
                            'listener', 'ftp_session'
                        )['quit']

                    else:
                        response = self.deception_engine.build_response(
                            instruction=pending.instruction,
                            source_ip=pending.event.source_ip,
                            service=service or "UNKNOWN",
                            payload=pending.event.payload,
                            evidences=pending.evidences,
                        )

                    if response is not None:
                        if service == "HTTP":
                            response = self._prepare_http_response(
                                response=response,
                                source_ip=addr[0],
                            )

                        client_socket.sendall(response)
                        action_success = True

                except Exception:
                    action_success = False
                    raise

                finally:
                    if service != "FTP":
                        self.policy.update_action_result(
                            attacker_id=pending.event.source_ip,
                            action=pending.instruction.action,
                            success=action_success,
                        )

                if service == "FTP" and (
                    pending.honeytoken_status == "QUIT"
                    or data.strip().upper().startswith(b"QUIT")
                ):
                    break

                if service in ("HTTP", "SSH"):
                    break

        except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
            pass

        except OSError as exc:
            if self.is_listening:
                print(
                    f"Socket error for {connection_id} from {addr}: {exc}"
                )

        except Exception as exc:
            print(
                f"Error handling connection {connection_id} "
                f"from {addr}: {exc}"
            )

        finally:
            try:
                client_socket.close()
            except OSError:
                pass

            if service == "FTP":
                with self.authenticated_sessions_lock:
                    self.authenticated_sessions.discard(connection_id)
                self.deception_engine.close_honeytoken_session(
                    source_ip=addr[0],
                    connection_id=connection_id,
                )

            current_thread = threading.current_thread()

            with self.thread_lock:
                if current_thread in self.worker_threads:
                    self.worker_threads.remove(current_thread)

                if client_socket in self.client_sockets:
                    self.client_sockets.remove(client_socket)

            self._unregister_response_queue(connection_id)


    def _detection_worker(self) -> None:
        while True:
            try:
                event = self.event_queue.get(timeout=1)
                print(
                    f"[Payload] connection={event.connection_id}, "
                    f"port={event.destination_port}, "
                    f"payload={event.payload}"
                )
            except queue.Empty:
                if not self.is_listening:
                    break
                continue

            try:
                is_auth_event = event.protocol == "AUTH"

                if is_auth_event:
                    auth_service = self._get_service(event.destination_port) or "UNKNOWN"

                    success = event.payload.startswith(b"AUTH_SUCCESS|")

                    evidences = self.rule_engine.process_auth_attempt(
                        event=event,
                        service=auth_service,
                        success=success,
                    )

                    honeytoken_status = "NO_MATCH"
                else:
                    with self.authenticated_sessions_lock:
                        authenticated_before = event.connection_id in self.authenticated_sessions

                    # Do not run exploit signatures against ordinary commands inside
                    # an already authenticated SSH/FTP session.
                    evidences = (
                        []
                        if authenticated_before
                        else self.rule_engine.process_event(event)
                    )
                    honeytoken_status = self.deception_engine.process_honeytoken_interaction(
                        source_ip=event.source_ip,
                        service=self._get_service(event.destination_port) or "UNKNOWN",
                        connection_id=event.connection_id,
                        payload=event.payload,
                    )

                    if honeytoken_status == "LOGIN_SUCCESS":
                        with self.authenticated_sessions_lock:
                            self.authenticated_sessions.add(event.connection_id)

                    # FTP authentication outcome is known only after the
                    # honeytoken manager validates the submitted credentials.
                    ftp_command = event.payload.strip().split(maxsplit=1)
                    if (
                        event.destination_port == 21
                        and ftp_command
                        and ftp_command[0].upper() == b"PASS"
                        and honeytoken_status in {"AUTH_FAILED", "LOGIN_SUCCESS"}
                    ):
                        auth_evidences = self.rule_engine.process_auth_attempt(
                            event=event,
                            service="FTP",
                            success=(honeytoken_status == "LOGIN_SUCCESS"),
                        )
                        evidences.extend(auth_evidences)

                state = self.attacker_tracker.update_from_event(event)

                self._submit_telemetry("record_event", event)

                for evidence in evidences:
                    self._submit_telemetry("record_detection", evidence)

                for evidence in evidences:
                    state = self.attacker_tracker.update_from_detection(
                        evidence
                    )

                if (
                    honeytoken_status == "LOGIN_SUCCESS"
                    or event.payload == b"SSH_LOGIN_SUCCESS"
                ):
                    state = self.attacker_tracker.mark_honeytoken_triggered(
                        attacker_id=event.source_ip,
                        timestamp=event.timestamp,
                    )

                self._submit_telemetry("record_attacker_state", state)

                # stage = classify_stage(state)
                stage = classify_stage(
                    state,
                    event.connection_id,
                    event.timestamp
                )
                with self.authenticated_sessions_lock:
                    session_authenticated = event.connection_id in self.authenticated_sessions
                if session_authenticated or honeytoken_status == "LOGIN_SUCCESS":
                    stage = AttackStage.POST_EXPLOITATION
                    state.current_stage = stage.value

                response_queue = (
                    self._get_response_queue(event.connection_id)
                    if not is_auth_event
                    else None
                )

                action = None
                if not is_auth_event:
                    if not event.payload:
                        # Connection-level decision: only a confirmed scan
                        # enters RECONNAISSANCE and receives SLOW_RESPONSE.
                        # Benign connects get NORMAL without creating a
                        # Q-learning experience for an UNKNOWN stage.
                        if any(item.rule_name == "PORT_SCAN" for item in evidences):
                            action = self.policy.select(
                                stage, state, store_experience=False
                            )
                        else:
                            action = AdaptiveAction.NORMAL
                    elif event.destination_port in (21, 22):
                        action = AdaptiveAction.NORMAL
                    else:
                        action = self.policy.select(
                            stage,
                            state,
                            store_experience=(response_queue is not None),
                        )

                    if session_authenticated or honeytoken_status == "LOGIN_SUCCESS":
                        action = AdaptiveAction.VULNERABLE_SERVICE

                # Every TCP connection event must release the handler's
                # connection-level wait, even when no scan was detected.
                if response_queue is not None and action is not None:
                    instruction = self.deception_engine.translate(action)
                    response_queue.put(
                        PendingResponse(
                            event=event,
                            instruction=instruction,
                            evidences=evidences,
                            honeytoken_status=honeytoken_status,
                        )
                    )

                    if event.payload or action == AdaptiveAction.SLOW_RESPONSE:
                        self._submit_telemetry(
                            "record_response",
                            source_ip=event.source_ip,
                            connection_id=event.connection_id,
                            action=instruction.action,
                            timestamp=event.timestamp,
                        )

                if (
                    event.destination_port == 21
                    and event.payload.strip().upper().startswith(b"QUIT")
                ):
                    with self.authenticated_sessions_lock:
                        self.authenticated_sessions.discard(event.connection_id)

                if session_authenticated or honeytoken_status == "LOGIN_SUCCESS":
                    print(
                        f"[SESSION] ip={event.source_ip} "
                        f"connection={event.connection_id} "
                        f"service={self._get_service(event.destination_port)} "
                        f"stage={stage.name} "
                        f"action={action.name if action else 'NONE'} "
                        f"payload={event.payload!r}"
                    )

                if evidences:
                    rule_names = ", ".join(
                        evidence.rule_name for evidence in evidences
                    )
                    severities = ", ".join(
                        sorted({evidence.severity.name for evidence in evidences})
                    )
                    print(
                        f"[DETECTION] ip={event.source_ip} "
                        f"action={action.name if action else 'NONE'} "
                        f"port={event.destination_port} "
                        f"stage={stage.name} "
                        f"severity={severities} rules={rule_names}"
                    )

            except Exception as exc:
                print(
                    f"Error processing event "
                    f"{getattr(event, 'connection_id', 'unknown')}: {exc}"
                )

            finally:
                self.event_queue.task_done()

    def start(self) -> None:
        all_ports = self.service_ports + list(self.ghost_ports)

        for port in all_ports:
            sock = None

            try:
                sock = socket.socket(
                    socket.AF_INET,
                    socket.SOCK_STREAM,
                )
                sock.setsockopt(
                    socket.SOL_SOCKET,
                    socket.SO_REUSEADDR,
                    1,
                )
                sock.bind((self.host, port))
                sock.listen(settings.network.socket_backlog)
                self.server_sockets.append(sock)
                print(f"Listening on {self.host}:{port}")

            except Exception as exc:
                print(f"Failed to create socket on port {port}: {exc}")

                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass

        if not self.server_sockets:
            print("No sockets to listen on. Exiting.")
            return

        self.is_listening = True

        # Khởi động Telemetry trước Detection để queue luôn có consumer.
        self.telemetry_thread = threading.Thread(
            target=self._telemetry_worker,
            name="TelemetryWorker",
            daemon=False,
        )
        self.telemetry_thread.start()
        print("Telemetry worker started.")

        self.detection_thread = threading.Thread(
            target=self._detection_worker,
            name="DetectionWorker",
            daemon=False,
        )
        self.detection_thread.start()
        print("Detection worker started.")

        try:
            while self.is_listening:
                try:
                    readable, _, _ = select.select(
                        self.server_sockets,
                        [],
                        [],
                        settings.network.select_timeout,
                    )
                except (OSError, ValueError):
                    if not self.is_listening:
                        break
                    raise

                for server_socket in readable:
                    if not self.is_listening:
                        break

                    try:
                        client_socket, addr = server_socket.accept()
                        port = server_socket.getsockname()[1]

                        with self.thread_lock:
                            self.connection_counter += 1
                            connection_id = f"conn_{self.connection_counter}"

                        self._register_response_queue(connection_id)

                        connection_event = NetworkEvent(
                            timestamp=datetime.datetime.now(
                                datetime.timezone.utc
                            ),
                            source_ip=addr[0],
                            source_port=addr[1],
                            destination_port=port,
                            protocol="TCP",
                            payload=b"",
                            connection_id=connection_id,
                        )

                        self.event_queue.put(connection_event)

                        worker_thread = threading.Thread(
                            target=self._handle_connection,
                            args=(
                                client_socket,
                                addr,
                                connection_id,
                            ),
                            daemon=False,
                        )

                        with self.thread_lock:
                            self.worker_threads.append(worker_thread)
                            self.client_sockets.append(client_socket)

                        worker_thread.start()

                        print(f"[CONNECT] ip={addr[0]} port={port}")

                    except OSError as exc:
                        if self.is_listening:
                            print(
                                f"Error accepting connection "
                                f"on port {port}: {exc}"
                            )

                    except Exception as exc:
                        print(
                            f"Error accepting connection: {exc}"
                        )

        finally:
            if self.is_listening:
                self.stop()

    def stop(self) -> None:
        self.is_listening = False

        for server_socket in self.server_sockets:
            try:
                server_socket.close()
            except OSError:
                pass

        self.server_sockets.clear()
        print("Stopped listening on all ports.")

        with self.thread_lock:
            client_sockets = list(self.client_sockets)

        for client_socket in client_sockets:
            try:
                client_socket.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

            try:
                client_socket.close()
            except OSError:
                pass

        current_thread = threading.current_thread()

        with self.thread_lock:
            worker_threads = list(self.worker_threads)

        for thread in worker_threads:
            if thread is not current_thread and thread.is_alive():
                thread.join()

        if (
            self.detection_thread
            and self.detection_thread is not current_thread
            and self.detection_thread.is_alive()
        ):
            self.detection_thread.join()

        # Detection đã dừng và không còn producer; gửi sentinel để worker
        # ghi hết các task còn lại rồi kết thúc.
        if self.telemetry_thread is not None:
            self.telemetry_queue.put(None)

            if (
                self.telemetry_thread is not current_thread
                and self.telemetry_thread.is_alive()
            ):
                self.telemetry_thread.join()

            self.telemetry_thread = None

        with self.thread_lock:
            self.worker_threads.clear()
            self.client_sockets.clear()

        self.detection_thread = None
