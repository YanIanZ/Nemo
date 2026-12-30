"""Hold a disposable Unix backend open and verify failure attribution and recovery."""
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPSConnection
import json
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time


def run(binary, root):
    config = json.loads((root / "nemo.json").read_text())
    context = ssl.create_default_context(cafile=config["certificate"])
    with tempfile.TemporaryDirectory(dir="/tmp") as directory, socket.socket(socket.AF_UNIX) as sock:
        config.update(trace_auth=True, control_socket=directory + "/qa.sock")
        sock.bind(config["control_socket"])
        sock.listen(1)
        sock.settimeout(8)
        path = Path(directory) / "config.json"
        path.write_text(json.dumps(config))
        with subprocess.Popen([binary, path], stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            try:
                port = int(json.loads(proc.stdout.readline())["listen"].split(":")[1])

                def refresh(origin="https://localhost:" + str(port)):
                    conn = HTTPSConnection("localhost", port, context=context, timeout=17)
                    try:
                        conn.request("POST", "/player/growid/validate/checktoken", b"refreshToken%3Dprivate-token%26clientData%3Dprivate-body=",
                                     {"Cookie": "__Host-nemo_session=private-cookie", "Origin": origin})
                        response = conn.getresponse()
                        response.read()
                        return response.status
                    finally:
                        conn.close()

                assert refresh("https://invalid.test") == 403
                with ThreadPoolExecutor(1) as pool:
                    pending = pool.submit(refresh)
                    with sock.accept()[0] as stalled:
                        assert stalled.recv(3, socket.MSG_WAITALL) == bytes([255, 1, 4])
                        assert refresh() == 503
                        # A slow upload must not inherit the longer control budget.
                        slow = HTTPSConnection("localhost", port, context=context, timeout=8)
                        try:
                            slow.request("POST", "/player/growid/validate/checktoken",
                                         b"x", {"Content-Length": "2"})
                            assert slow.getresponse().status == 408
                        finally:
                            slow.close()
                        assert pending.result(timeout=10) == 504
                    recovered = pool.submit(refresh)
                    with sock.accept()[0] as peer:
                        head = peer.recv(5, socket.MSG_WAITALL)
                        assert head[:2] == bytes([255, 1])
                        head = head[2:]
                        peer.recv(head[2], socket.MSG_WAITALL)
                        peer.sendall(b"\x00")
                        assert recovered.result(timeout=3) == 200
                    def registration():
                        conn = HTTPSConnection("localhost", port, context=context, timeout=30)
                        try:
                            token = "R" * 48
                            form = f"_token={token}&growId=QaUser&password=private-password&type=reg"
                            conn.request("POST", "/player/growid/login/validate", form, {
                                "Content-Type": "application/x-www-form-urlencoded",
                                "Cookie": "__Host-nemo_form=" + token})
                            result = conn.getresponse()
                            result.read()
                            return result.status
                        finally:
                            conn.close()

                    job = pool.submit(registration)
                    for op, reply in [(1, bytes([1])), (3, bytes([4]) + b"game" + bytes([7]) + b"browser")]:
                        with sock.accept()[0] as peer:
                            head = peer.recv(5, socket.MSG_WAITALL)
                            assert head[:2] == bytes([255, 1])
                            head = head[2:]
                            assert head[0] == op
                            peer.recv(head[1] + head[2], socket.MSG_WAITALL)
                            time.sleep(2.7)
                            peer.sendall(reply)
                    assert job.result(timeout=5) == 200
            finally:
                if proc.poll() is None:
                    proc.send_signal(signal.SIGINT)
                _, log = proc.communicate(timeout=10)
            assert proc.returncode == 0
            assert b"private-" not in log and b"invalid.test" not in log
            events = [json.loads(line) for line in log.splitlines()]
            assert [e["status"] for e in events] == [403, 503, 408, 504, 200, 200]
            assert events[1]["refresh_shape"] == "wrapped_form"
            assert events[2]["elapsed_ms"] >= 4900
            assert events[3]["elapsed_ms"] >= 10900
            assert all(e["endpoint"] == "refresh" and not e["issued_session_cookie"] for e in events[:-1])
            assert events[-1]["elapsed_ms"] >= 5300 and events[-1]["issued_session_cookie"]
            print("Origin denial, busy worker, body and control deadlines, recovery, slow registration and redacted trace passed")


if __name__ == "__main__":
    run(sys.argv[1], Path(sys.argv[2]))
