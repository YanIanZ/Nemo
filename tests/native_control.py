"""Check the native QA wire contract using disposable TLS and a fake Kelp socket."""
from concurrent.futures import ThreadPoolExecutor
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


def run(root, binary, listener):
    cert, key = root / "cert.pem", root / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-nodes", "-days", "1",
                    "-newkey", "rsa:2048", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=DNS:localhost", "-keyout", key,
                    "-out", cert], check=True, stderr=subprocess.PIPE)
    key.chmod(0o600)
    listener.bind(str(root / "control"))
    listener.listen(2)
    listener.settimeout(5)
    config = root / "config.json"
    config.write_text(json.dumps(dict(listen="127.0.0.1:0", game="127.0.0.1:1",
                                      login_host="localhost", certificate=str(cert),
                                      private_key=str(key), control_socket=listener.getsockname())))
    context = ssl.create_default_context(cafile=cert)
    with service([binary, config], os.environ) as edge, ThreadPoolExecutor(1) as pool:
        port = int(edge["listen"].split(":")[-1])

        def dashboard():
            conn = HTTPSConnection("localhost", port, context=context, timeout=8)
            try:
                conn.request("POST", "/player/login/dashboard",
                             b"tankIDName|Test\ntankIDPass|K1.cf1.fixture\n",
                             {"Content-Type": "application/x-www-form-urlencoded"})
                response = conn.getresponse()
                body = response.read()
                assert response.status == 200 and b"cf1.fixture" not in body
                return b"Use saved login" in body
            finally:
                conn.close()

        for reply, expected in [(b"\x07browser", True), (b"\0", False)]:
            job = pool.submit(dashboard)
            with listener.accept()[0] as peer:
                peer.settimeout(3)
                frame = b"\xff\x01\x06\x04\x0bTestcf1.fixture"
                with peer.makefile("rb") as stream:
                    assert stream.read(len(frame)) == frame
                peer.sendall(reply)
            assert job.result(timeout=9) == expected
        def refresh(extra, body=b"refreshToken=test&clientData=fixture", path="/player/growid/validate/checktoken"):
            headers = {"Origin": "null", "Content-Type": "application/x-www-form-urlencoded",
                       "Cookie": "__Host-nemo_session=browser", **extra}
            headers = {k:v for k,v in headers.items() if v is not None}
            from contextlib import closing
            with closing(HTTPSConnection("localhost", port, context=context, timeout=8)) as conn:
                conn.request("POST", path, body, headers)
                response = conn.getresponse()
                response.read()
                if response.status == 303:
                    assert response.getheader("Location") == "/player/login/dashboard"
                    assert "Max-Age=0" in response.getheader("Set-Cookie")
                    conn.request("GET", "/player/login/dashboard")
                    page = conn.getresponse()
                    data = page.read()
                    assert page.status == 200 and b'name="password"' in data
                    assert b"Use saved login" not in data
                return response.status

        for extra in ({"Origin": "https://other.test"}, {"Sec-Fetch-Site": "cross-site"},
                      {"Referer": "https://other.test/"}, {"Host": "other.test"}):
            assert refresh(extra) == 403
        assert refresh({"Sec-Fetch-Site":"none"}, b"refreshToken=x&refreshToken=y&clientData=z") == 403
        assert refresh({}, path="/player/growid/login/validate") == 403
        if "--qa-native-refresh" not in sys.argv:
            assert refresh({"Sec-Fetch-Site": "none"}) == 403
            print("Native op 6 passed; native refresh exception disabled")
            return
        assert refresh({}) == 403
        native = {"Sec-Fetch-Site": "none"}
        bare = {**native, "Content-Type": None}
        start = "/player/growid/checktoken"
        assert refresh(bare, b"") == 403
        for headers, data in [(native, b"refreshToken%3Dtest%26clientData%3Dfixture="),
                              (bare, b"refreshToken=test&clientData=fixture"), (bare, b"")]:
            time.sleep(1.3)  # Respect the four-login-per-second QA budget.
            assert refresh(bare, path=start) == 307
            assert refresh(bare, b"refreshToken=x&refreshToken=y&clientData=z") == 403
            assert refresh({**bare, "Cookie": "__Host-nemo_session=other"}, b"") == 403
            job = pool.submit(refresh, headers, data)
            with listener.accept()[0] as peer:
                peer.settimeout(3)
                with peer.makefile("rb") as stream:
                    assert stream.read(12) == bytes([255, 1, 4, 0, 7]) + b"browser"
                peer.sendall(bytes([6]) + b"ticket" + bytes([7]) + b"rotated")
            assert job.result(timeout=9) == 200
            status = refresh(headers, data)
            assert status == 403, status
        time.sleep(1.3)
        assert refresh({**bare, "Cookie": None}, path=start) == 303
        assert refresh(bare, path=start) == 307
        job = pool.submit(refresh, bare, b"")
        with listener.accept()[0] as peer:
            peer.settimeout(3)
            with peer.makefile("rb") as stream:
                assert stream.read(12) == bytes([255, 1, 4, 0, 7]) + b"browser"
            peer.sendall(bytes([0]))
        assert job.result(timeout=9) == 303
    print("Native v1 op 6 accepted and denied without legacy fallback")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp, socket.socket(socket.AF_UNIX) as sock:
        run(Path(tmp), sys.argv[1], sock)
