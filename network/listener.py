import datetime
import queue
import random
import socket
import select
import threading
from events import NetworkEvent

class NetworkListener:
    def __init__(self):
        self.host = "0.0.0.0"
        self.service_ports = [21, 22, 80, 443]
        self.ghost_ports = set([1433, 1521, 3306, 5432, 6379, 27017]) | set(random.sample(range(1024, 65536), 10))
        self.connection_counter = 0
        self.is_listening = False
        self.sockets = []
        self.event_queue = queue.Queue(maxsize=10000)  

        self.detection_thread = None
        self.client_sockets = [] # connection socket đang được xử lý
        self.connection_threads = []  #worker đang chạy
        self.thread_lock = threading.Lock()  # Lock để bảo vệ truy cập vào connection_threads
        #Mỗi socket là một port mà listener đang lắng nghe. 
        #Khi listener được khởi động, nó sẽ tạo một socket cho mỗi port trong service_ports và ghost_ports, 
        #và thêm chúng vào danh sách self.sockets. 
        #Khi listener dừng lại, nó sẽ đóng tất cả các socket trong danh sách này.

    def _handle_connection(self, client_socket, addr, connection_id):
        try:
            while True:
                data = client_socket.recv(4096)
                if not data:
                    break
                else:
                    event = NetworkEvent(
                        timestamp = datetime.datetime.now(datetime.timezone.utc),
                        source_ip = addr[0],
                        source_port = addr[1],
                        destination_port = client_socket.getsockname()[1],
                        protocol = "TCP",
                        payload = data,
                        connection_id = connection_id
                    )
                    self.event_queue.put(event)
                    print(f"Received data from {addr}: {data} (ID: {connection_id})")
        except Exception as e:
            print(f"Error handling connection {connection_id} from {addr}: {e}")
        finally:
            client_socket.close()
            current_thread = threading.current_thread()
            with self.thread_lock:
                if current_thread in self.connection_threads:
                    self.connection_threads.remove(current_thread)
                if client_socket in self.client_sockets:
                    self.client_sockets.remove(client_socket)
            print(f"Closed connection {connection_id} from {addr}")


    def _detection_worker(self):
        while True:
            try:
                event = self.event_queue.get(timeout=1)
                #self._detect_event(event)
                #print(f"Processing event: {event}")
                #self.event_queue.task_done()
            except queue.Empty:
                #if self.event_queue.empty():
                if not self.is_listening:
                    break
                continue

            try:
                #self._detect_event(event)
                print(f"Processing event: {event}")
            except Exception as e:
                print(f"Error processing event: {e}")
            finally:
                self.event_queue.task_done()

    def start(self):
        all_ports = self.service_ports + list(self.ghost_ports)
        for port in all_ports:
            try:
                sock = socket.socket(
                    socket.AF_INET,
                    socket.SOCK_STREAM)
                    
                sock.setsockopt(socket.SOL_SOCKET,
                                socket.SO_REUSEADDR,
                                1)
                    
                sock.bind((self.host, port))
                sock.listen(5)
                self.sockets.append(sock)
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

            if not self.sockets:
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
                readable, _, _ = select.select(self.sockets, [], [], 0.5) #sử dụng select để kiểm tra các socket có sẵn để đọc, với timeout 0.5 giây
                for sock in readable:
                    if not self.is_listening:
                        break
                    try:
                        client_socket, addr = sock.accept()
                        self.connection_counter += 1
                        connection_id = f"conn_{self.connection_counter}"
                        port = sock.getsockname()[1]
                        worker_thread = threading.Thread(
                            target=self._handle_connection, 
                            args=(client_socket, addr, connection_id),
                            daemon = False, #worker thread không daemon, để lifecycle được quản lý rõ ràng bằng stop() + join()
                        )
                        with self.thread_lock:
                            self.connection_threads.append(worker_thread)
                            self.client_sockets.append(client_socket)
                        worker_thread.start()
                        print(f"Connection from {addr} on port {port} (ID: {connection_id})")
                        #client_socket.close()
                    except Exception as e:
                        print(f"Error accepting connection on port {port}: {e}")
                        continue


    def stop(self):
        self.is_listening = False


        for sock in self.sockets:
            try:
                sock.close()
            except Exception as e:
                print(f"Error closing socket: {e}")
        self.sockets.clear()
        print("Stopped listening on all ports.")

        with self.thread_lock:
            client_sockets = list(self.client_sockets)
        for client_socket in client_sockets:
            try:
                client_socket.close()
            except Exception as e:
                print(f"Error closing client socket: {e}")  

        with self.thread_lock:
            connection_threads = list(self.connection_threads)
        for thread in connection_threads:
            if thread.is_alive():
                thread.join()  # Chờ tất cả các connection threads kết thúc
            #self.connection_threads.clear()

        if self.detection_thread and self.detection_thread.is_alive():
            self.detection_thread.join() #Thread gọi stop() sẽ đứng chờ cho đến khi detection_thread thực sự kết thúc

        with self.thread_lock:
            self.connection_threads.clear()
            self.client_sockets.clear()
        self.detection_thread = None