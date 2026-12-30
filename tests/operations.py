"""Loopback-only smoke load, admission recovery and in-flight shutdown."""
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPSConnection
import json
from pathlib import Path
import select
import signal
import ssl
import subprocess
import sys
import time


def event(process):
    assert select.select([process.stdout], [], [], 8)[0], "event timeout"
    return json.loads(process.stdout.readline())


def run(process, root):
    port = int(event(process)["listen"].split(":")[-1])
    context = ssl.create_default_context(cafile=root / "cert.pem")

    def connect():
        return HTTPSConnection("localhost", port, context=context, timeout=7)

    def burst(_):
        conn = connect()
        for _ in range(10):
            conn.request("GET", "/healthz")
            result = conn.getresponse()
            assert result.status == 200 and result.read() == b"ready"
        conn.close()

    started = time.monotonic()
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(burst, range(8)))
    print(f"80 loopback health responses, 8 workers, {time.monotonic()-started:.3f}s")
    conn = connect()
    statuses = []
    for _ in range(16):
        conn.request("POST", "/player/growid/login/validate", b"fixture")
        result = conn.getresponse()
        statuses.append(result.status)
        result.read()
    assert 429 in statuses and set(statuses) == {429, 503}, statuses
    time.sleep(0.6)
    conn.request("POST", "/player/growid/login/validate", b"fixture")
    result = conn.getresponse()
    assert result.status == 503  # no Kelp configured, reached the handler again
    result.read()
    process.send_signal(signal.SIGUSR1)
    report = event(process)
    assert report["event"] == "metrics" and report["login_ip_drops"] > 0
    assert sum(report["handler_counts"]) == 97
    assert "fixture" not in str(report)
    conn.putrequest("POST", "/growtopia/server_data.php")
    conn.putheader("Content-Length", "2")
    conn.putheader("Expect", "100-continue")
    conn.endheaders()
    # Wait for Hyper to poll the body before requesting shutdown.
    stream = conn.sock.makefile("rb")
    assert stream.readline().startswith(b"HTTP/1.1 100")
    assert stream.readline() == b"\r\n"
    stream.close()
    process.send_signal(signal.SIGTERM)
    time.sleep(0.05)
    conn.send(b"ok")
    response = conn.getresponse()
    assert response.status == 200 and response.read().endswith(b"RTENDMARKERBS1001")
    conn.close()
    rest, _ = process.communicate(timeout=8)
    assert process.returncode == 0
    assert json.loads(rest.splitlines()[-1])["event"] == "shutdown"
    print("Live metrics, login admission recovery and in-flight drain passed")


if __name__ == "__main__":
    root = Path(sys.argv[2])
    with subprocess.Popen([sys.argv[1], root / "nemo.json"], stdout=subprocess.PIPE,
                          bufsize=0) as process:
        try:
            run(process, root)
        finally:
            if process.poll() is None:
                process.kill()
