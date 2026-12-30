"""Verify 0.7.0 download acceleration: cold/warm/invalidation, precompressed sidecars, and disk-streamed large assets."""
from collections import Counter
from contextlib import closing
import gzip
import hashlib
from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import select
import signal
import ssl
import subprocess
import sys
import tempfile
import threading
import time


def wait_event(proc, name):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        assert select.select([proc.stdout], [], [], 2)[0], f"timeout waiting for {name}"
        ev = json.loads(proc.stdout.readline())
        if ev.get("event") == name:
            return ev
    raise TimeoutError(name)


def run(root, binary):
    cert, key = root / "cert.pem", root / "key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-nodes",
            "-days",
            "1",
            "-newkey",
            "rsa:2048",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost",
            "-addext",
            "basicConstraints=critical,CA:FALSE",
            "-keyout",
            key,
            "-out",
            cert,
        ],
        check=True,
        stderr=subprocess.PIPE,
    )
    key.chmod(0o600)

    state = {"version": b"origin-v1", "hits": Counter()}

    class OriginHandler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            state["hits"][self.path] += 1
            body = state["version"] + b":" + self.path.encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    # Prepare compressible manifest + real gzip & synthetic brotli sidecars:
    raw_json = (json.dumps({"items": list(range(400))}) + "\n").encode()
    json_file = root / "catalog.json"
    json_file.write_bytes(raw_json)
    gz_payload = gzip.compress(raw_json, compresslevel=9)
    assert len(gz_payload) < len(raw_json)
    (root / "catalog.json.gz").write_bytes(gz_payload)
    br_payload = b"BR1:" + hashlib.sha256(raw_json).digest()
    (root / "catalog.json.br").write_bytes(br_payload)

    # Prepare a 6 MiB large disk-backed bundle (> 4 MiB in-memory per-file cap):
    large_bytes = (bytes(range(251)) * 25050)[: 6 * 1024 * 1024]
    large_sha = hashlib.sha256(large_bytes).hexdigest()
    large_file = root / "world.bundle"
    large_file.write_bytes(large_bytes)

    server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_tls.load_cert_chain(cert, key)
    client_tls = ssl.create_default_context(cafile=cert)

    with ThreadingHTTPServer(("127.0.0.1", 0), OriginHandler) as origin:
        origin.socket = server_tls.wrap_socket(origin.socket, server_side=True)
        threading.Thread(target=origin.serve_forever, daemon=True).start()

        cfg_path = root / "nemo.json"
        cfg_data = dict(
            listen="127.0.0.1:0",
            game="127.0.0.1:64645",
            login_host="localhost",
            certificate=str(cert),
            private_key=str(key),
            cache={"meta/catalog.json": str(json_file)},
            large_assets={"bundles/world.bundle": str(large_file)},
            cache_origin=dict(
                address=f"127.0.0.1:{origin.server_port}",
                ca=str(cert),
                keys=["cold_key", "warm_key"],
                warm_keys=["warm_key"],
            ),
        )
        cfg_path.write_text(json.dumps(cfg_data))

        with subprocess.Popen([binary, cfg_path], stdout=subprocess.PIPE, bufsize=0) as proc:
            try:
                ready = wait_event(proc, "ready")
                port = int(ready["listen"].rsplit(":", 1)[1])

                # Wait briefly for background warm_keys task to populate warm_key:
                deadline = time.monotonic() + 3
                while state["hits"]["/cache/warm_key"] == 0 and time.monotonic() < deadline:
                    time.sleep(0.02)
                assert state["hits"]["/cache/warm_key"] == 1
                assert state["hits"]["/cache/cold_key"] == 0

                with closing(HTTPSConnection("localhost", port, context=client_tls, timeout=8)) as conn:
                    # 1. Warm cache hit requires 0 new origin requests:
                    conn.request("GET", "/cache/warm_key")
                    r = conn.getresponse()
                    assert r.status == 200 and r.read() == b"origin-v1:/cache/warm_key"
                    assert state["hits"]["/cache/warm_key"] == 1

                    # 2. Cold cache miss fetches once, second read hits origin cache:
                    conn.request("GET", "/cache/cold_key")
                    r = conn.getresponse()
                    assert r.status == 200 and r.read() == b"origin-v1:/cache/cold_key"
                    assert state["hits"]["/cache/cold_key"] == 1
                    conn.request("GET", "/cache/cold_key")
                    r = conn.getresponse()
                    assert r.status == 200 and r.read() == b"origin-v1:/cache/cold_key"
                    assert state["hits"]["/cache/cold_key"] == 1

                    # 3. Stock client (no Accept-Encoding) receives exact raw bytes:
                    conn.request("GET", "/cache/meta/catalog.json")
                    r = conn.getresponse()
                    assert r.status == 200 and r.getheader("Content-Encoding") is None
                    assert r.getheader("Vary") == "Accept-Encoding"
                    raw_etag = r.getheader("ETag")
                    assert r.read() == raw_json

                    # 4. Gzip negotiation decodes to exact raw bytes with distinct -gz ETag:
                    conn.request("GET", "/cache/meta/catalog.json", headers={"Accept-Encoding": "gzip"})
                    r = conn.getresponse()
                    assert r.status == 200 and r.getheader("Content-Encoding") == "gzip"
                    gz_etag = r.getheader("ETag")
                    assert gz_etag != raw_etag and gz_etag.endswith('-gz"')
                    assert gzip.decompress(r.read()) == raw_json

                    # 5. Brotli negotiation selects br when both gzip and br are offered:
                    conn.request("GET", "/cache/meta/catalog.json", headers={"Accept-Encoding": "gzip, br"})
                    r = conn.getresponse()
                    assert r.status == 200 and r.getheader("Content-Encoding") == "br"
                    assert r.read() == br_payload

                    # 6. Range request bypasses compression and slices exact decoded bytes:
                    conn.request(
                        "GET",
                        "/cache/meta/catalog.json",
                        headers={"Accept-Encoding": "gzip, br", "Range": "bytes=10-49"},
                    )
                    r = conn.getresponse()
                    assert r.status == 206 and r.getheader("Content-Encoding") is None
                    assert r.read() == raw_json[10:50]

                    # 7. 6 MiB disk-backed large bundle: HEAD, Range resume, and full SHA-256 stream:
                    conn.request("HEAD", "/cache/bundles/world.bundle")
                    r = conn.getresponse()
                    assert r.status == 200 and int(r.getheader("Content-Length")) == len(large_bytes)
                    bundle_etag = r.getheader("ETag")
                    assert bundle_etag == f'"{large_sha}"'
                    assert r.read() == b""

                    conn.request(
                        "GET",
                        "/cache/bundles/world.bundle",
                        headers={"Range": "bytes=1048576-1049599", "If-Range": bundle_etag},
                    )
                    r = conn.getresponse()
                    assert r.status == 206
                    assert r.read() == large_bytes[1048576:1049600]

                    conn.request("GET", f"/cache/sha256/{large_sha}")
                    r = conn.getresponse()
                    assert r.status == 200 and "immutable" in r.getheader("Cache-Control", "")
                    assert hashlib.sha256(r.read()).hexdigest() == large_sha

                # 8. Selective cache invalidation / atomic reload via SIGHUP:
                state["version"] = b"origin-v2"
                proc.send_signal(signal.SIGHUP)
                ev = wait_event(proc, "tls_reload")
                assert ev["ok"] is True and ev["zy_cache_reloaded"] is True

                with closing(HTTPSConnection("localhost", port, context=client_tls, timeout=8)) as conn:
                    conn.request("GET", "/cache/cold_key")
                    r = conn.getresponse()
                    assert r.status == 200 and r.read() == b"origin-v2:/cache/cold_key"
                    assert state["hits"]["/cache/cold_key"] == 2
            finally:
                if proc.poll() is None:
                    proc.send_signal(signal.SIGINT)
                    proc.communicate(timeout=8)
                assert proc.returncode == 0
        origin.shutdown()
    print("Cold/warm/invalidation cache lifecycle, precompressed br/gzip sidecars, and 6 MiB disk streaming passed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        run(Path(tmp).resolve(), Path(sys.argv[1]).resolve())
