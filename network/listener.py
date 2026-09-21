import datetime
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
                    print(f"Received data from {addr}: {data} (ID: {connection_id})")
        except Exception as e:
            print(f"Error handling connection {connection_id} from {addr}: {e}")
        finally:
            client_socket.close()
            print(f"Closed connection {connection_id} from {addr}")

    def start(self):
            all_ports = self.service_ports + list(self.ghost_ports)
            for port in all_ports:
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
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
                            daemon=True)
                        worker_thread.start()
                        print(f"Connection from {addr} on port {port} (ID: {connection_id})")
                        #client_socket.close()
                    except Exception as e:
                        print(f"Error accepting connection on port {port}: {e}")
                        continue


    def stop(self):
        self.is_listening = False
        for sock in self.sockets:
            sock.close()
        self.sockets.clear()
        print("Stopped listening on all ports.")

