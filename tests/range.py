"""Exercise local and immutable byte ranges with disposable loopback TLS."""
from contextlib import closing
import hashlib
from http.client import HTTPSConnection
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile

from kelp_qa import service


def run(root, binary):
    cert, key = root / "cert.pem", root / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-nodes", "-days", "1",
                    "-newkey", "rsa:2048", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=DNS:localhost", "-keyout", key,
                    "-out", cert], check=True, stderr=subprocess.PIPE)
    key.chmod(0o600)
    data = bytes(range(256)) * 32
    catalog = root / "items.dat"
    catalog.write_bytes(data)
    checksum = 0x55555555
    for value in data:
        checksum = (((checksum << 5) | (checksum >> 27)) + value) & 0xffffffff
    digest = hashlib.sha256(data).hexdigest()
    asset = root / "asset"
    asset.write_bytes(b"asset")
    cfg = root / "nemo.json"
    cfg.write_text(json.dumps(dict(
        listen="127.0.0.1:0", game="127.0.0.1:64645", login_host="localhost",
        certificate=str(cert), private_key=str(key), catalog=dict(distribution="authorized_local"), items_dat=str(catalog),
        cache={"game/a": str(asset)})))
    authorized = cfg.read_text()
    for policy in ({}, {"distribution": "authorized_local", "expected_sha256": "0" * 64}):
        cfg.write_text(json.dumps({**json.loads(authorized), "catalog": policy}))
        with service([binary, cfg], os.environ) as status:
            port = int(status["listen"].split(":")[-1])
            with closing(HTTPSConnection("localhost", port, timeout=5,
                                 context=ssl.create_default_context(cafile=cert))) as conn:
                for key in (f"gtps-item-dat/{checksum}.dat", "sha256/" + digest):
                    conn.request("GET", "/cache/" + key)
                    resp = conn.getresponse()
                    assert resp.status == 404 and not resp.read()
    cfg.write_text(authorized)
    with service([binary, cfg], os.environ) as status:
        port = int(status["listen"].split(":")[-1])
        connection = HTTPSConnection("localhost", port, timeout=5,
                                     context=ssl.create_default_context(cafile=cert))

        def get(path, expected, body, **headers):
            connection.request("GET", "/cache/" + path, headers=headers)
            response = connection.getresponse()
            payload = response.read()
            assert response.status == expected, (response.status, expected, path)
            assert payload == body, (len(payload), len(body))
            if expected in (200, 206, 416):
                assert int(response.headers["Content-Length"]) == len(body)
                assert response.headers["Accept-Ranges"] == "bytes"
            return response.headers

        try:
            path = "sha256/" + digest
            tag = f'"{digest}"'
            for name in (path, f"gtps-item-dat/{checksum}.dat",
                         f"gtps-v26-{checksum}/game/items.dat"):
                h = get(name, 206, data[4:19], Range="bytes=4-18")
                assert h["ETag"] == tag
                assert h["Content-Range"] == f"bytes 4-18/{len(data)}"
                assert ("immutable" in h["Cache-Control"]) == (name == path)
            get(path, 206, data[-10:], Range="bytes=-10")
            get(path, 206, data[8000:], Range="bytes=8000-")
            get(path, 206, data[8190:], Range="bytes=8190-99999", **{"If-Range": tag})
            for stale in ('"stale"', "W/" + tag, "Sun, 06 Nov 1994 08:49:37 GMT"):
                h = get(path, 200, data, Range="bytes=2-8", **{"If-Range": stale})
                assert "Content-Range" not in h
            get(path, 304, b"", Range="bytes=3-6", **{"If-None-Match": "W/" + tag})
            for bad in ("bytes=8192-", "bytes=-0", "bytes=1-3,5-7", "bytes=b-"):
                h = get(path, 416, b"", Range=bad)
                assert h["Content-Range"] == f"bytes */{len(data)}"
            get("sha256/" + hashlib.sha256(b"asset").hexdigest(), 200, b"asset")
            get("sha256/" + "0"*64, 404, b"")
            get("gtps-v26-1/" + path, 404, b"")
        finally:
            connection.close()
    print("HTTPS byte ranges, validators, immutable aliases and namespace checks passed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        run(Path(tmp), sys.argv[1])
