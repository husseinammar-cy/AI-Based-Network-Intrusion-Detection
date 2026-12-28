import socket
import threading
import time
import urllib.request
import urllib.error
import argparse

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "127.0.0.1"
SERVER_PORT = 8000


class LabHandler(BaseHTTPRequestHandler):

    def send_response_data(self, status, message):
        body = message.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.send_response_data(200, "Normal traffic")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.send_response_data(401, "Invalid credentials")

    def log_message(self, *args):
        pass


def start_server():
    server = ThreadingHTTPServer(
        (HOST, SERVER_PORT),
        LabHandler
    )

    thread = threading.Thread(
        target=server.serve_forever,
        daemon=True
    )

    thread.start()
    time.sleep(1)
    return server


def normal_traffic():
    print("\n[+] Generating Normal Traffic")

    for i in range(5):
        request = urllib.request.Request(
            f"http://{HOST}:{SERVER_PORT}/"
        )

        try:
            with urllib.request.urlopen(request) as response:
                print(f"Request {i + 1}: HTTP {response.status}")
        except Exception as error:
            print("Error:", error)

        time.sleep(0.5)


def repeated_login():
    print("\n[+] Generating Repeated Login Attempts")

    for i in range(10):
        data = b"username=admin&password=wrongpassword"

        request = urllib.request.Request(
            f"http://{HOST}:{SERVER_PORT}/login",
            data=data,
            method="POST"
        )

        try:
            urllib.request.urlopen(request)
        except urllib.error.HTTPError as error:
            print(f"Login attempt {i + 1}: HTTP {error.code}")
        except Exception as error:
            print("Error:", error)

        time.sleep(0.3)


def port_scan():
    print("\n[+] Generating Local Port Scan")

    for port in range(8001, 8011):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.5)

        result = sock.connect_ex((HOST, port))

        print(f"Port {port}: {'OPEN' if result == 0 else 'CLOSED'}")

        sock.close()
        time.sleep(0.2)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--scenario",
        choices=["normal", "login", "scan"],
        required=True
    )

    args = parser.parse_args()

    print("=== AI-NIDS Traffic Generator ===")

    server = start_server()

    try:
        if args.scenario == "normal":
            normal_traffic()

        elif args.scenario == "login":
            repeated_login()

        elif args.scenario == "scan":
            port_scan()

    finally:
        server.shutdown()
        server.server_close()

    print("\n[+] Traffic generation completed.")


if __name__ == "__main__":
    main()
