"""Loopback-only compatibility reference for local Kelp discovery checking.

Production and QA traffic MUST use the authoritative Rust `nemo` runtime.
This script intentionally binds 127.0.0.1 only and implements legacy unversioned framing.
"""
import argparse
import hmac
import json
import secrets
import socket
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer
import ssl


class DiscoveryServer(HTTPServer):
    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(3)
        try:
            return self.tls.wrap_socket(connection, server_side=True), address
        except OSError:
            connection.close()
            raise


class Discovery(BaseHTTPRequestHandler):
    def respond(self, status, body, content_type="text/html; charset=utf-8"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(body)

    def dashboard(self):
        if not self.server.control_socket:
            self.send_error(503)
            return
        form = f"""<!doctype html><meta charset=utf-8><title>Kelp QA</title>
<form method="post" action="/player/growid/login/validate">
<input type="hidden" name="_token" value="{self.server.form_token}">
<label>Kelp account <input name="growId" required minlength="3" maxlength="20"></label>
<label>Password <input name="password" type="password" required minlength="12" maxlength="128"></label>
<button name="type" value="log">Log in</button>
<button name="type" value="reg">Create account</button>
</form>"""
        self.respond(200, form.encode())

    def do_GET(self):
        if urlsplit(self.path).path == "/player/login/dashboard":
            self.dashboard()
        else:
            self.send_error(404)

    def do_POST(self):
        length = self.headers.get("Content-Length", "0")
        if self.headers.get("Transfer-Encoding") or len(self.headers.get_all(
            "Content-Length", []
        )) > 1 or not length.isascii() or (
            not length.isdecimal() or len(length) > 4 or int(length) > 4096
        ):
            self.send_error(400)
            return
        payload = self.rfile.read(int(length))
        if len(payload) != int(length):
            self.send_error(400)
            return
        path = urlsplit(self.path).path
        if path == "/growtopia/server_data.php":
            body = (
                f"server|127.0.0.1\nport|{self.server.udp_port}\ntype|1\n"
                f"loginurl|{self.server.login_authority}\nmeta|-\nRTENDMARKERBS1001"
            ).encode("ascii")
            self.respond(200, body, "text/plain")
        elif path == "/player/login/dashboard":
            self.dashboard()
        elif path == "/player/growid/login/validate":
            self.validate_login(payload)
        elif path in {"/player/growid/checktoken", "/player/growid/validate/checktoken"}:
            self.respond(401, b'{"status":"failed","message":"Sign in again."}')
        else:
            self.send_error(404)

    def validate_login(self, payload):
        if not self.server.control_socket:
            self.send_error(503)
            return
        if self.headers.get_content_type() != "application/x-www-form-urlencoded":
            self.send_error(415)
            return
        try:
            fields = parse_qs(payload.decode("ascii"), errors="strict", max_num_fields=8)
            token, = fields["_token"]
            operation, = fields["type"]
            name, = fields["growId"]
            password, = fields["password"]
            if not hmac.compare_digest(token.encode("ascii"), self.server.form_token.encode()):
                self.send_error(403)
                return
            name = name.encode("ascii")
            password = password.encode()
            if operation not in {"log", "reg"} or not name.isalnum() or not (
                3 <= len(name) <= 20 and 12 <= len(password) <= 128
            ):
                raise ValueError
        except (KeyError, ValueError):
            self.send_error(400)
            return
        self.connection.settimeout(24)
        try:
            if operation == "reg" and control(self.server.control_socket, 1, name, password) != b"\x01":
                self.respond(401, b'{"status":"failed","message":"Account rejected."}')
                return
            ticket = control(self.server.control_socket, 2, name, password)
        except OSError:
            self.send_error(503)
            return
        if not ticket:
            self.respond(401, b'{"status":"failed","message":"Account rejected."}')
            return
        self.respond(200, json.dumps({
            "status": "success", "message": "Account validated.",
            "token": ticket.decode("ascii"), "url": "",
            "accountType": "growtopia", "accountAge": 2,
        }).encode())

    def log_message(self, *_args):
        pass


def control(path, operation, name, password):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(11)
        connection.connect(str(path))
        connection.sendall(bytes([operation, len(name), len(password)]) + name + password)
        with connection.makefile("rb") as response:
            header = response.read(1)
            if not header:
                raise OSError("missing Kelp response")
            if operation == 1:
                return header
            ticket = response.read(header[0])
            if len(ticket) != header[0] or any(not 33 <= byte <= 126 for byte in ticket):
                raise OSError("invalid Kelp response")
            return ticket


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--udp-port", required=True, type=int, choices=range(1, 65536),
                        metavar="PORT")
    parser.add_argument("--https-port", type=int, default=8443)
    parser.add_argument("--login-host", default="localhost")
    parser.add_argument("--control-socket", type=Path)
    args = parser.parse_args()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(args.cert, args.key)
    with DiscoveryServer(("127.0.0.1", args.https_port), Discovery) as server:
        server.udp_port = args.udp_port
        server.login_authority = args.login_host
        if server.server_port != 443:
            server.login_authority += f":{server.server_port}"
        server.tls = context
        server.control_socket = args.control_socket
        server.form_token = secrets.token_urlsafe(32)
        print(f"https://localhost:{server.server_port}/growtopia/server_data.php", flush=True)
        server.serve_forever()


if __name__ == "__main__":
    main()
