"""
run_all.py
Khoi dong dong thoi ca hai tang cua Adaptive Honeypot:
1. Tang Mang (NetworkListener - Port 21 FTP, Port 22 SSH)
2. Tang Web  (Standalone Web Honeypot - Port 8080)

Cach dung:
  Dung tai thu muc goc: C:\\Users\\Admin\\Desktop\\Antigravity\\DATN
  Chay lenh: python run_all.py
"""

import sys
import os
import threading
import time

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if os.path.exists(os.path.join(BASE_DIR, "Adaptive_Honeypot")):
    CORE_DIR = os.path.join(BASE_DIR, "Adaptive_Honeypot")
else:
    CORE_DIR = BASE_DIR
if CORE_DIR not in sys.path:
    sys.path.insert(0, CORE_DIR)
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from network.listener import NetworkListener
import honey_gateway

def start_network_listener():
    print("[+] Khoi dong Network Listener (FTP: 21, SSH: 22)...")
    listener = NetworkListener()
    listener.host = "0.0.0.0"
    listener.start()

def main():
    print("=" * 65)
    print("       ADAPTIVE HONEYPOT SYSTEM - FULL RUNNER")
    print("=" * 65)
    print("[*] Working Dir: (DATN Root Directory)")
    print("[*] Network Layer:  FTP (21), SSH (22)")
    print("[*] Web Layer:      HTTP (8080) - NexStore Commercial B2B")
    print("[*] Press Ctrl+C to stop all services.")
    print("=" * 65)

    # 1. Chay Network Listener trong 1 thread rieng
    t_net = threading.Thread(target=start_network_listener, daemon=True)
    t_net.start()
    time.sleep(1)

    # 2. Chay Web Honeypot Gateway
    print("[+] Khoi dong Web Honeypot Gateway (Port: 8080)...")
    try:
        honey_gateway.app.run(
            host="0.0.0.0",
            port=honey_gateway.GATEWAY_PORT,
            debug=False,
            use_reloader=False
        )
    except KeyboardInterrupt:
        print("\n[*] Dang dung he thong Honeypot...")
    finally:
        print("[*] Da tat he thong.")

if __name__ == "__main__":
    main()
