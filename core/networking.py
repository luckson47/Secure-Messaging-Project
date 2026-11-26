
import socket
import threading
import json
import struct


class MessagingNetwork:

    def __init__(self, host, port, message_handler):
        self.host = host
        self.port = port
        self.message_handler = message_handler
        self.server_socket = None
        self.running = False

    def start_server(self):
        self.server_socket = socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        )

        self.server_socket.setsockopt(
            socket.SOL_SOCKET,
            socket.SO_REUSEADDR,
            1
        )

        self.server_socket.bind((self.host, self.port))
        self.server_socket.listen(10)

        self.running = True

        print(f"[NETWORK] Listening on {self.host}:{self.port}")

        threading.Thread(
            target=self._accept_connections,
            daemon=True
        ).start()

    def _accept_connections(self):

        while self.running:
            try:
                connection, address = self.server_socket.accept()

                threading.Thread(
                    target=self._handle_client,
                    args=(connection, address),
                    daemon=True
                ).start()

            except OSError:
                break

    def _receive_exact(self, connection, length):
        data = b""

        while len(data) < length:
            chunk = connection.recv(length - len(data))

            if not chunk:
                raise ConnectionError("Connection closed")

            data += chunk

        return data

    def _handle_client(self, connection, address):

        with connection:
            try:
                header = self._receive_exact(connection, 4)
                message_length = struct.unpack("!I", header)[0]

                if message_length > 1_000_000:
                    raise ValueError("Message too large")

                data = self._receive_exact(
                    connection,
                    message_length
                )

                message = json.loads(data.decode("utf-8"))

                self.message_handler(message, address)

                connection.sendall(b"OK")

            except Exception as error:
                print(f"[NETWORK ERROR] {error}")

    def send_message(self, destination, message):

        data = json.dumps(message).encode("utf-8")

        header = struct.pack("!I", len(data))

        with socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        ) as client:

            client.settimeout(10)

            client.connect((destination, self.port))

            client.sendall(header + data)

            response = client.recv(1024)

        return response.decode("utf-8")

    def stop(self):

        self.running = False

        if self.server_socket:
            self.server_socket.close()

        print("[NETWORK] Server stopped")
