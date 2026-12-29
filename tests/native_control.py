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

        def exchange(path, body, headers, frame, reply):
            def request():
                conn = HTTPSConnection("localhost", port, context=context, timeout=15)
                try:
                    conn.request("POST", path, body, headers)
                    response = conn.getresponse()
                    response.read()
                    return response.status, response.headers
                finally:
                    conn.close()

            job = pool.submit(request)
            with listener.accept()[0] as peer:
                peer.settimeout(3)
                with peer.makefile("rb") as stream:
                    assert stream.read(len(frame)) == frame
                if reply is None:
                    # Hold the only control worker until its real deadline.
                    # A concurrent logout cannot consume the target either.
                    status, busy = request()
                    assert status == 503 and not busy.get_all("Set-Cookie")
                    return job.result(timeout=15)
                if reply:
                    peer.sendall(reply)
            return job.result(timeout=16)

        dashboard_path = "/player/login/dashboard"
        form_type = {"Content-Type": "application/x-www-form-urlencoded"}
        for native_logout in ([False, True] if "--qa-native-refresh" in sys.argv else [False]):
            for ack in (b"\0", b"\1"):
                time.sleep(1)
                status, headers = exchange(
                    dashboard_path, b"tankIDName|Test\ntankIDPass|K1.cf1.fixture\n",
                    form_type, b"\xff\x01\x06\x04\x0bTestcf1.fixture", b"\x07browser")
                assert status == 200
                cookies = {}
                for line in headers.get_all("Set-Cookie"):
                    pair, *attributes = line.split("; ")
                    name, value = pair.split("=", 1)
                    assert {"Secure", "HttpOnly", "Path=/", "SameSite=Strict"} <= set(attributes)
                    assert not any(a.lower().startswith("domain=") for a in attributes)
                    if name.startswith("__Host-nemo_session-"):
                        session = name
                        assert "Max-Age=900" in attributes
                    if name.startswith("__Host-nemo_logout-"):
                        logout = name
                        assert "Max-Age=86400" in attributes and value != "browser"
                    cookies[name] = value
                assert set(cookies) == {"__Host-nemo_form", session, logout}
                csrf = cookies["__Host-nemo_form"]
                proof = headers["Nemo-Logout-Id"]
                # Simulate the browser dropping only its refresh credential.
                if ack == b"\1":
                    del cookies[session]
                jar = "; ".join(f"{k}={v}" for k, v in cookies.items())
                if native_logout:
                    path, body = dashboard_path, b"rid|NativeTest01"
                    request_headers = {"Origin": "null", "Sec-Fetch-Site": "none", "Cookie": jar}
                else:
                    path, body = "/player/logout", f"_token={csrf}&_login={proof}".encode()
                    request_headers = {**form_type, "Origin": f"https://localhost:{port}", "Cookie": jar}
                if not native_logout and ack == b"\1":
                    status, result = exchange(path, body, request_headers,
                                              b"\xff\x01\x05\0\x07browser", None)
                    assert status == 504 and not result.get_all("Set-Cookie")
                for reply in (b"", b"\x02", ack):
                    status, result = exchange(path, body, request_headers,
                                              b"\xff\x01\x05\0\x07browser", reply)
                    if reply != ack:
                        assert status == 503 and not result.get_all("Set-Cookie")
                    else:
                        assert status == (200 if native_logout else 204 if ack == b"\1" else 401)
                        erased = {line.split("=")[0] for line in result.get_all("Set-Cookie")
                                  if "Max-Age=0" in line}
                        assert erased == {session, logout}
                        for line in result.get_all("Set-Cookie"):
                            if "Max-Age=0" in line:
                                assert {"Secure", "HttpOnly", "Path=/", "SameSite=Strict"} <= set(line.split("; "))
                                assert "domain=" not in line.lower()
        print("Cookie flags, logout-only retry after EOF and invalid ACK, and definitive cleanup passed")
        time.sleep(2)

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
