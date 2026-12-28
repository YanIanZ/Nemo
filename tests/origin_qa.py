"""Exercise a disposable HTTPS origin without external requests."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import threading
import time

from kelp_qa import service


class Handler(BaseHTTPRequestHandler):
    counts = Counter()
    leaked = False

    def log_message(self, *_):
        pass

    def do_GET(self):
        Handler.counts[self.path] += 1
        if any(h in self.headers for h in ("Authorization", "Cookie", "X-Forwarded-For")):
            Handler.leaked = True
        if self.path == "/cache/slow":
            time.sleep(3)
            return
        if self.path == "/cache/test":
            time.sleep(0.25)
        status = {"/cache/test": 200, "/cache/miss": 404, "/cache/go": 302}[self.path]
        self.send_response(status)
        self.send_header("Content-Length", "9")
        self.send_header("Location", "/cache/test")
        self.send_header("Set-Cookie", "upstream=blocked")
        self.end_headers()
        self.wfile.write(b"synthetic")


def run(root, binary):
    cert, key = root / "cert.pem", root / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-nodes", "-days", "1",
                    "-newkey", "rsa:2048", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=DNS:localhost", "-addext",
                    "basicConstraints=critical,CA:FALSE", "-keyout", key, "-out", cert],
                   check=True, stderr=subprocess.PIPE)
    key.chmod(0o600)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as origin:
        origin.socket = tls.wrap_socket(origin.socket, server_side=True)
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        config = root / "nemo.json"
        config.write_text(json.dumps(dict(
            listen="127.0.0.1:0", game="127.0.0.1:64645", login_host="localhost",
            certificate=str(cert), private_key=str(key),
            cache_origin=dict(address=f"127.0.0.1:{origin.server_port}", ca=str(cert),
                              keys=["test", "miss", "go", "slow"]))))
        with service([binary, config], os.environ) as edge:
            port = int(edge["listen"].split(":")[1])
            conn = HTTPSConnection("localhost", port, timeout=5,
                                   context=ssl.create_default_context(cafile=cert))
            def cold_read(_):
                client = HTTPSConnection("localhost", port, timeout=5,
                                         context=ssl.create_default_context(cafile=cert))
                try:
                    client.request("GET", "/cache/test")
                    response = client.getresponse()
                    assert response.status == 200 and response.read() == b"synthetic"
                finally:
                    client.close()

            with ThreadPoolExecutor(4) as pool:
                list(pool.map(cold_read, range(4)))
            for name, expected in [("test?secret=fixture", 200), ("gtps-v26-42/test", 200),
                                   ("miss", 404), ("miss", 404), ("unlisted", 404),
                                   ("go", 502), ("slow", 504), ("test", 200)]:
                conn.request("GET", "/cache/" + name, headers={
                    "Cookie": "fixture=private", "Authorization": "fixture",
                    "X-Forwarded-For": "192.0.2.1"})
                response = conn.getresponse()
                assert response.status == expected, (name, response.status)
                assert not response.getheader("Set-Cookie")
                assert response.read() == (b"synthetic" if expected == 200 else b"")
            conn.close()
            assert not Handler.leaked
            assert Handler.counts == Counter({"/cache/" + k: 1 for k in ("test", "miss", "go", "slow")})
        origin.shutdown()
    print("HTTPS origin isolation, hit, negative cache, redirect and timeout passed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        run(Path(directory), sys.argv[1] if len(sys.argv) > 1 else "target/debug/nemo")
