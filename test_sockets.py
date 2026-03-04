import socket
import threading
import time

def bg_server():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", 65432))
        s.listen(5)
        print("Test server listening...")
        while True:
            conn, addr = s.accept()
            print("Accepted connection from", addr)
            break
    except Exception as e:
        print("Server error:", e)

threading.Thread(target=bg_server, daemon=True).start()
time.sleep(1)

try:
    c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    c.connect(("127.0.0.1", 65432))
    print("Client connected successfully!")
except Exception as e:
    print("Client connect error:", e)
