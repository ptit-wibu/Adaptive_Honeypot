import datetime
import queue
import random
import socket
import select
import threading
from detection.rules import DetectionEvidence
from network.events import NetworkEvent
from typing import Optional
from deception.engines import DeceptionInstruction

from detection.detector import RuleEngine
from attacker.tracker import AttackerTracker
from attacker.stage import classify_stage
from adaptive.policy import RuleBasePolicy
from deception.engines import DeceptionEngine, DeceptionInstruction

from dataclasses import dataclass


@dataclass
class PendingResponse:
    event: NetworkEvent
    instruction: DeceptionInstruction
    evidences: list[DetectionEvidence]


class NetworkListener:
    def __init__(self):
        self.host = "0.0.0.0"
        self.service_ports = [21, 22, 80, 443]
        #self.ghost_ports = set([1433, 1521, 3306, 5432, 6379, 27017]) | set(random.sample(range(1024, 65536), 10))
        
        self.database_ghost_ports = [1433, 1521, 3306, 5432, 6379, 27017]
        self.infrastructure_ghost_ports = [445, 3389, 5900, 9200, 11211]
        selected_database_ports = set(random.sample(self.database_ghost_ports, 2))
        selected_infrastructure_ports = set(random.sample(self.infrastructure_ghost_ports, 2))
        random_ghost_ports = set(random.sample(range(1024, 65536), 10))
        self.ghost_ports = selected_database_ports | selected_infrastructure_ports | random_ghost_ports

        self.connection_counter = 0
        self.is_listening = False
        self.server_sockets = []
        self.event_queue = queue.Queue(maxsize=10000)  

        self.detection_thread = None
        self.client_sockets = [] # connection socket đang được xử lý
        self.worker_threads = []  #worker đang chạy
        self.thread_lock = threading.Lock()  # Lock để bảo vệ truy cập vào worker_threads

        self.response_queues: dict[str, queue.Queue[PendingResponse]] = {}
        self.response_queue_lock = threading.Lock()

        self.rule_engine = RuleEngine(ghost_ports=self.ghost_ports)
        self.attacker_tracker = AttackerTracker()
        self.policy = RuleBasePolicy()
        self.deception_engine = DeceptionEngine()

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


    ## sẽ tích hợp phản hồi sau khi làm xong deception
    
    def _handle_connection(self, client_socket, addr, connection_id):
        try:
            while True:
                data = client_socket.recv(4096)
                if not data:
                    break

                event = NetworkEvent(
                    timestamp=datetime.datetime.now(datetime.timezone.utc),
                    source_ip=addr[0],
                    source_port=addr[1],
                    destination_port=client_socket.getsockname()[1],
                    protocol="TCP",
                    payload=data,
                    connection_id=connection_id,
                )

                self.event_queue.put(event)

                response_queue = self._get_response_queue(connection_id)
                if response_queue is None:
                    break

                try:
                    pending = response_queue.get(timeout=5)
                except queue.Empty:
                    print(f"Timeout waiting for response: {connection_id}")
                    break

                if pending.event is not event:
                    print(f"Response/event mismatch: {connection_id}")
                    break

                response = self._build_response(pending)
                if response:
                    client_socket.sendall(response)

        except (ConnectionResetError, ConnectionAbortedError):
            pass

        except Exception as e:
            print(f"Error handling connection {connection_id} from {addr}: {e}")

        finally:
            client_socket.close()
            current_thread = threading.current_thread()

            with self.thread_lock:
                if current_thread in self.worker_threads:
                    self.worker_threads.remove(current_thread)
                if client_socket in self.client_sockets:
                    self.client_sockets.remove(client_socket)

            self._unregister_response_queue(connection_id)
            print(f"Closed connection {connection_id} from {addr}")



    
    def _detection_worker(self):
        while True:
            try:
                event = self.event_queue.get(timeout=1)
            except queue.Empty:
                if not self.is_listening:
                    break
                continue

            try:
                evidences = self.rule_engine.process_event(event)
                state = self.attacker_tracker.update_from_event(event)

                for evidence in evidences:
                    state = self.attacker_tracker.update_from_detection(
                        evidence
                    )

                stage = classify_stage(state)

                action = self.policy.select(stage)

                if event.payload != b"":
                    instruction = self.deception_engine.translate(action)

                    response_queue = self._get_response_queue(
                        event.connection_id
                    )

                    if response_queue is not None:
                        response_queue.put(
                            PendingResponse(
                                event=event,
                                instruction=instruction,
                                evidences=evidences,
                            )
                        )
                    else:
                        print(
                            "Response queue unavailable for "
                            f"{event.connection_id}; instruction discarded."
                        )

                print(
                    f"Processed event: connection={event.connection_id}, "
                    f"attacker={event.source_ip}, "
                    f"stage={stage.name}, action={action.name}, "
                    f"evidences={len(evidences)}"
                )

            except Exception as e:
                print(
                    f"Error processing event "
                    f"{getattr(event, 'connection_id', 'unknown')}: {e}"
                )

            finally:
                self.event_queue.task_done()


    def start(self):
        all_ports = self.service_ports + list(self.ghost_ports)
        for port in all_ports:
            try:
                sock = socket.socket(
                    socket.AF_INET,
                    socket.SOCK_STREAM
                )
                    
                sock.setsockopt(socket.SOL_SOCKET,
                    socket.SO_REUSEADDR,
                    1
                )
                    
                sock.bind((self.host, port))
                sock.listen(5)
                self.server_sockets.append(sock)
                print(f"Listening on {self.host}:{port}")
                #sock.settimeout(0.5)  
                #mặc định accept() sẽ block cho đến khi có kết nối đến. settimeout để không bị chờ, nhưng nếu cỡ 20 port thì tốn 0.5x20 = 10s sau đó mới check lại cổng ý -> Không tối ưu.

            except Exception as e:
                print(f"Failed to create socket for port {port}: {e}")
                try:
                    sock.close()
                except Exception:
                    pass
                continue

        if not self.server_sockets:
            print("No sockets to listen on. Exiting.")
            return
            
        self.is_listening = True

        self.detection_thread = threading.Thread(
            target=self._detection_worker, 
            name="DetectionWorker",
            daemon=False) #detection thread không daemon, để lifecycle được quản lý rõ ràng bằng stop() + join()
                #daemon thread có thể bị dừng đột ngột khi chương trình kết thúc, khiến resource/work chưa được giải phóng hoàn toàn
        self.detection_thread.start()
        print("Detection worker started.")

        while self.is_listening:
            readable, _, _ = select.select(self.server_sockets, [], [], 0.5) #sử dụng select để kiểm tra các socket có sẵn để đọc, với timeout 0.5 giây
            for sock in readable:
                if not self.is_listening:
                    break
                try:
                    client_socket, addr = sock.accept()
                    self.connection_counter += 1
                    connection_id = f"conn_{self.connection_counter}"
                    self._register_response_queue(connection_id)
                    port = sock.getsockname()[1]

                    connection_event = NetworkEvent(
                        timestamp = datetime.datetime.now(datetime.timezone.utc),
                        source_ip = addr[0],
                        source_port = addr[1],
                        destination_port = port,
                        protocol = "TCP",
                        payload = b'',
                        connection_id = connection_id
                    )
                    self.event_queue.put(connection_event)
                    #print(f"Accepted connection from {addr} on port {port} (ID: {connection_id})")

                    worker_thread = threading.Thread(
                        target=self._handle_connection, 
                        args=(client_socket, addr, connection_id),
                        daemon = False, #worker thread không daemon, để lifecycle được quản lý rõ ràng bằng stop() + join()
                    )

                    with self.thread_lock:
                        self.worker_threads.append(worker_thread)
                        self.client_sockets.append(client_socket)
                    worker_thread.start()
                    print(f"Connection from {addr} on port {port} (ID: {connection_id})")
                        #client_socket.close()
                except Exception as e:
                    print(f"Error accepting connection on port {port}: {e}")
                    continue


    def stop(self):
        self.is_listening = False


        for sock in self.server_sockets:
            try:
                sock.close()
            except Exception as e:
                print(f"Error closing socket: {e}")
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

        with self.thread_lock:
            worker_threads = list(self.worker_threads)
        for thread in worker_threads:
            if thread.is_alive():
                thread.join()  # Chờ tất cả các worker threads kết thúc
            #self.worker_threads.clear()

        if self.detection_thread and self.detection_thread.is_alive():
            self.detection_thread.join() #Thread gọi stop() sẽ đứng chờ cho đến khi detection_thread thực sự kết thúc

        with self.thread_lock:
            self.worker_threads.clear()
            self.client_sockets.clear()
        self.detection_thread = None