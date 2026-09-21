import random
import socket


class NetworkListener:
    def __init__(self):
        self.host = "0.0.0.0"
        self.service_port = [21, 22, 80, 443]
        self.ghost_port = set([1433, 1521, 3306, 5432, 6379, 27017]) | set(random.sample(range(1024, 65536), 10))
        self.is_listening = False
        self.socket = []
#Mỗi socket là một port mà listener đang lắng nghe. 
#Khi listener được khởi động, nó sẽ tạo một socket cho mỗi port trong service_port và ghost_port, 
#và thêm chúng vào danh sách self.socket. 
#Khi listener dừng lại, nó sẽ đóng tất cả các socket trong danh sách này.
    def start(self):
        self.is_listening = True
        try:
            for port in self.service_port + list(self.ghost_port):
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind((self.host, port))
                sock.listen(5)
                self.socket.append(sock)
                print(f"Listening on {self.host}:{port}")
        except Exception as e:
            print(f"Failed to start listener: {e}")
            self.is_listening = False

    def stop(self):
        self.is_listening = False
        for sock in self.socket:
            sock.close()
        self.socket.clear()
        print("Stopped listening on all ports.")

