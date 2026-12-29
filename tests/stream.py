"""Pause 16 synthetic HTTPS readers on loopback and verify control traffic."""
from contextlib import ExitStack, closing
from http.client import HTTPSConnection
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import time

from kelp_qa import service


def run(root, binary):
    cert, key = root / "cert.pem", root / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-nodes", "-days", "1",
                    "-newkey", "rsa:2048", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=DNS:localhost", "-keyout", key,
                    "-out", cert], check=True, stderr=subprocess.PIPE)
    key.chmod(0o600)
    asset = root / "asset"
    with asset.open("wb") as f:
        f.truncate(4 * 1024 * 1024)
    cfg = root / "nemo.json"
    cfg.write_text(json.dumps(dict(
        listen="127.0.0.1:0", game="127.0.0.1:64645", login_host="localhost",
        certificate=str(cert), private_key=str(key), cache={"large": str(asset)})))
    with service([binary, cfg], os.environ) as status:
        port = int(status["listen"].split(":")[-1])
        context = ssl.create_default_context(cafile=cert)

        def connect():
            return HTTPSConnection("localhost", port, context=context, timeout=5)

        with ExitStack() as readers:
            for _ in range(16):
                conn = readers.enter_context(closing(connect()))
                conn.connect()
                conn.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
                conn.request("GET", "/cache/large")
                response = readers.enter_context(closing(conn.getresponse()))
                assert response.status == 200
                assert int(response.headers["Content-Length"]) == asset.stat().st_size
            with closing(connect()) as busy:
                busy.request("GET", "/cache/large", headers={"Range": "bytes=0-1"})
                response = busy.getresponse()
                assert response.status == 503 and response.headers["Retry-After"] == "1"
                assert not response.read()
            with closing(connect()) as control:
                control.request("GET", "/healthz")
                response = control.getresponse()
                assert response.status == 200 and response.read() == b"ready"
                control.request("POST", "/growtopia/server_data.php", b"")
                response = control.getresponse()
                assert response.status == 200 and response.read().endswith(b"RTENDMARKERBS1001")
                control.request("POST", "/player/growid/login/validate", b"fixture")
                response = control.getresponse()
                # No Kelp configured. A busy cache never adds Retry-After to login.
                assert response.status == 503 and "Retry-After" not in response.headers
                response.read()
        deadline = time.monotonic() + 3
        while True:
            with closing(connect()) as conn:
                conn.request("GET", "/cache/large", headers={"Range": "bytes=0-1"})
                response = conn.getresponse()
                if response.status == 206:
                    assert response.read() == bytes(2)
                    break
                assert response.status == 503 and time.monotonic() < deadline
            time.sleep(.05)
    print("Paused readers, overload response, control availability and disconnect recovery passed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        run(Path(tmp), sys.argv[1])
