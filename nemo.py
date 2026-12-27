"""Local TLS discovery for authorized Kelp client testing."""
import argparse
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
    def do_POST(self):
        if self.path != "/growtopia/server_data.php":
            self.send_error(404)
            return
        length = self.headers.get("Content-Length", "0")
        if self.headers.get("Transfer-Encoding") or not length.isascii() or (
            not length.isdecimal() or len(length) > 4 or int(length) > 4096
        ):
            self.send_error(400)
            return
        if len(self.rfile.read(int(length))) != int(length):
            self.send_error(400)
            return
        body = (
            f"server|127.0.0.1\nport|{self.server.udp_port}\ntype|1\n"
            f"loginurl|{self.server.login_authority}\nmeta|-\nRTENDMARKERBS1001"
        ).encode("ascii")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--udp-port", required=True, type=int, choices=range(1, 65536),
                        metavar="PORT")
    parser.add_argument("--https-port", type=int, default=8443)
    parser.add_argument("--login-host", default="localhost")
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
        print(f"https://localhost:{server.server_port}/growtopia/server_data.php", flush=True)
        server.serve_forever()


if __name__ == "__main__":
    main()
