"""Check cumulative signal snapshots on a local TLS child with synthetic data."""
from http.client import HTTPSConnection
import json
from pathlib import Path
import select
import signal
import ssl
import subprocess
import sys
import tempfile


def read_event(proc, expected):
    if not select.select([proc.stdout], [], [], 6)[0]:
        raise TimeoutError(f"missing {expected} event")
    event = json.loads(proc.stdout.readline())
    assert event["event"] == expected
    return event


def snapshot(proc):
    proc.send_signal(signal.SIGUSR1)
    read_event(proc, "metrics")  # Existing Sentinel consumer must see this first.
    stats = read_event(proc, "pulse")
    assert stats["schema"] == 1 and "private-fixture" not in json.dumps(stats)
    bounds = stats["bounds_us"]
    assert bounds == sorted(set(bounds))
    for counters in stats["routes"].values():
        assert len(counters["bins"]) == len(bounds) + 1
        assert sum(counters["bins"]) == counters["responses"]
        assert counters["cancelled"] == 0
    return stats


def run(binary, root):
    cert, key = root / "cert.pem", root / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-nodes", "-days", "1",
                    "-newkey", "rsa:2048", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=DNS:localhost", "-keyout", key,
                    "-out", cert], check=True, stderr=subprocess.PIPE, timeout=10)
    key.chmod(0o600)
    fixture = root / "asset"
    fixture.write_bytes(bytes(range(64)))
    config = root / "nemo.json"
    config.write_text(json.dumps(dict(listen="127.0.0.1:0", game="127.0.0.1:1",
                                      login_host="localhost", certificate=str(cert),
                                      private_key=str(key), cache={"test": str(fixture)})))
    with subprocess.Popen([binary, config], stdout=subprocess.PIPE, bufsize=0) as proc:
        try:
            port = int(read_event(proc, "ready")["listen"].split(":")[-1])
            first = snapshot(proc)
            assert all(not c["responses"] for c in first["routes"].values())
            conn = HTTPSConnection("localhost", port, timeout=5,
                                   context=ssl.create_default_context(cafile=cert))
            try:
                def send(method, path, status, **headers):
                    headers["Cookie"] = "private-fixture=private-fixture"
                    conn.request(method, path, b"private-fixture" if method == "POST" else None,
                                 headers)
                    response = conn.getresponse()
                    body = response.read()
                    assert response.status == status, (status, response.status)
                    return body

                assert send("GET", "/healthz", 200) == b"ready"
                send("POST", "/growtopia/server_data.php", 200)
                send("POST", "/player/growid/login/validate", 503)
                send("POST", "/player/logout", 403)
                send("GET", "/private-fixture", 404)
                assert send("GET", "/cache/test?private-fixture", 200) == fixture.read_bytes()
                assert send("GET", "/cache/test", 206, Range="bytes=1-3") == b"\x01\x02\x03"
                send("GET", "/cache/test", 304, **{"If-None-Match": "*"})
                send("GET", "/cache/test", 416, Range="bytes=99-")
                send("GET", "/cache/private-fixture", 404)
                report = snapshot(proc)
                assert report["cache"] == dict(full=1, partial=1, not_modified=1, missing=1,
                                               unsatisfiable=1, rate_limited=0, unavailable=0,
                                               other=0, selected_bytes=67)
                routes = report["routes"]
                assert {key: value["responses"] for key, value in routes.items()} == dict(
                    health=1, discovery=1, dashboard=0, login=1, refresh=0, logout=1,
                    cache=5, other=1)
                assert routes["login"]["http_5xx"] == 1
                assert routes["cache"]["http_4xx"] == 2
                assert routes["logout"]["http_4xx"] == 1
                send("GET", "/healthz", 200)
                final = snapshot(proc)
                assert final["routes"]["health"]["responses"] == 2
                assert final["cache"] == report["cache"]
            finally:
                conn.close()
            proc.send_signal(signal.SIGINT)
            proc.communicate(timeout=8)
            assert proc.returncode == 0
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
    print("Pulse route histograms, cache outcomes, redaction and SIGUSR1 snapshots passed.")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(sys.argv[1]).resolve(), Path(tmp))
