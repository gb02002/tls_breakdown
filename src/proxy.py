import socket
import sys
import threading
import json
import base64
import binascii

from crypto_utils.connection import PROXY_PORT, SERVER_PORT


def handle_client(client_sock, server_addr):
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.connect(server_addr)

    def forward(src, dst, direction):
        while True:
            data = src.recv(4096)
            if not data:
                break
            # try JSON
            try:
                obj = json.loads(data.decode())
                print(
                    f"\n[{direction}] {type(obj).__name__}: {json.dumps(obj, indent=2)}"
                )
            except (json.JSONDecodeError, UnicodeDecodeError):
                try:
                    # base64
                    decoded = base64.b64decode(data).hex()[:64]  # покажем начало
                    print(
                        f"\n[{direction}] Encrypted (base64 len={len(data)}): {data[:50]}... (hex: {decoded}...)"
                    )
                except binascii.Error:
                    # raw bytes
                    print(
                        f"\n[{direction}] Binary data ({len(data)} bytes): {data.hex()[:64]}..."
                    )
            dst.send(data)

    threading.Thread(
        target=forward, args=(client_sock, server_sock, "CLIENT->SERVER")
    ).start()
    threading.Thread(
        target=forward, args=(server_sock, client_sock, "SERVER->CLIENT")
    ).start()


if __name__ == "__main__":
    target_port = int(sys.argv[1]) if len(sys.argv) > 1 else SERVER_PORT
    target = ("localhost", target_port)

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("", PROXY_PORT))
    listener.listen(5)
    print(f"Proxy listening on {PROXY_PORT}, forwarding to {target}")

    while True:
        client, addr = listener.accept()
        print(f"Connection from {addr}")
        threading.Thread(target=handle_client, args=(client, target)).start()
