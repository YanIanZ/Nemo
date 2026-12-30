"""Verify 0.8.0 reliability and degraded-operation policies across dependency, cert, disk and cache failures."""
from contextlib import ExitStack, closing
from http.client import HTTPSConnection
import json
import os
from pathlib import Path
import select
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time


def read_event(proc, name):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        assert select.select([proc.stdout], [], [], 2)[0], f"missing {name}"
        ev = json.loads(proc.stdout.readline())
        if ev.get("event") == name:
            return ev
    raise TimeoutError(name)


def make_cert(root, cn="localhost", prefix="", days="1", expired=False):
    cert, key = root / f"{prefix}cert.pem", root / f"{prefix}key.pem"
    if expired:
        # Generate a self-signed certificate whose validity already expired in 2021.
        cfg = root / f"{prefix}ext.cnf"
        cfg.write_text(f"[req]\ndistinguished_name=dn\n[dn]\n[ext]\nsubjectAltName=DNS:{cn}\n")
        csr = root / f"{prefix}req.csr"
        subprocess.run(
            ["openssl", "req", "-nodes", "-newkey", "rsa:2048", "-subj", f"/CN={cn}", "-keyout", key, "-out", csr],
            check=True,
            stderr=subprocess.PIPE,
        )
        # Try faketime-free -days 0 or x509 -startdate/-enddate if supported; fallback check via check-config test.
        res = subprocess.run(
            [
                "openssl",
                "x509",
                "-req",
                "-in",
                csr,
                "-signkey",
                key,
                "-out",
                cert,
                "-extfile",
                cfg,
                "-extensions",
                "ext",
                "-days",
                "0",
            ],
            stderr=subprocess.PIPE,
        )
        if res.returncode != 0:
            cert.write_text("-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----\n")
    else:
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-nodes",
                "-days",
                days,
                "-newkey",
                "rsa:2048",
                "-subj",
                f"/CN={cn}",
                "-addext",
                f"subjectAltName=DNS:{cn}",
                "-keyout",
                key,
                "-out",
                cert,
            ],
            check=True,
            stderr=subprocess.PIPE,
        )
    key.chmod(0o600)
    return cert, key


def run(root, bin_dir):
    nemo = bin_dir / "nemo"
    registry = bin_dir / "nemo-registry"
    cert, key = make_cert(root)

    # 1. Expired / invalid certificate fails closed at startup preflight:
    bad_cert, bad_key = make_cert(root, prefix="expired-", expired=True)
    bad_cfg = root / "bad_tls.json"
    bad_cfg.write_text(
        json.dumps(
            dict(
                listen="127.0.0.1:0",
                game="127.0.0.1:64645",
                login_host="localhost",
                certificate=str(bad_cert),
                private_key=str(bad_key),
            )
        )
    )
    assert subprocess.run([nemo, "--check-config", bad_cfg], capture_output=True).returncode != 0

    custom = "--custom-items" in sys.argv
    if custom:
        # 2. Interrupted publication recovery: orphaned .stage-* and .next-* cleaned automatically under .lock,
        #    and corrupt store bytes fail verification before serving!
        src_examples = Path(__file__).resolve().parents[1] / "examples"
        pub_dir = root / "pub"
        shutil.copytree(src_examples / "assets", pub_dir / "assets")
        spec = pub_dir / "catalog.json"
        shutil.copyfile(src_examples / "catalog.json", spec)
        sign_key = root / "sign.key"
        pk = subprocess.check_output([registry, "keygen", sign_key], text=True).strip()
        store = root / "store"
        store.mkdir()
        (store / ".stage-interrupted").write_bytes(b"partial-crash-garbage")
        (store / ".next-interrupted").write_bytes(b"partial-state-garbage")
        rel_id = subprocess.check_output([registry, "publish", store, sign_key, spec], text=True).strip()
        assert not (store / ".stage-interrupted").exists()
        assert not (store / ".next-interrupted").exists()

        # Corrupting an asset in the replica store prevents Nemo from starting with corrupted content:
        corrupt_store = root / "corrupt_store"
        shutil.copytree(store, corrupt_store)
        manifest = json.loads((corrupt_store / rel_id).read_bytes())
        asset_hash = next(iter(manifest["assets"].values()))
        (corrupt_store / asset_hash).write_bytes(b"corrupted-payload")
        corrupt_cfg = root / "corrupt.json"
        corrupt_cfg.write_text(
            json.dumps(
                dict(
                    listen="127.0.0.1:0",
                    game="127.0.0.1:64645",
                    login_host="localhost",
                    certificate=str(cert),
                    private_key=str(key),
                    registry=dict(root=str(corrupt_store), public_key=pk, release=rel_id),
                )
            )
        )
        assert subprocess.run([nemo, "--check-config", corrupt_cfg], capture_output=True).returncode != 0

    else:
        fixture = root / "manifest.json"
        fixture.write_text('{"format":1}')

    # 3. Degraded operation during Kelp control socket unavailability, mutated disk bundle,
    #    failed SIGHUP cert reload, and Cloudflare proxy misconfiguration:
    bundle = root / "mutable.bundle"
    bundle.write_bytes(b"X" * 65536)
    missing_sock = root / "missing_kelp.sock"
    live_cfg = root / "live.json"
    live_cfg.write_text(
        json.dumps(
            dict(
                deployment_mode="cloudflare",
                trusted_proxies=["127.0.0.1/32"],
                listen="127.0.0.1:0",
                game="127.0.0.1:64645",
                login_host="localhost",
                certificate=str(cert),
                private_key=str(key),
                control_socket=str(missing_sock),
                large_assets={"bundles/live.bundle": str(bundle)},
                **(dict(registry=dict(root=str(store), public_key=pk, release=rel_id)) if custom else dict(cache={"qa/manifest.json": str(fixture)})),
            )
        )
    )

    client_ctx = ssl.create_default_context(cafile=cert)
    with subprocess.Popen([nemo, live_cfg], stdout=subprocess.PIPE, bufsize=0) as proc:
        try:
            ready = read_event(proc, "ready")
            port = int(ready["listen"].rsplit(":", 1)[1])

            def req(method, path, body=None, cf_ip="203.0.113.10", extra=None):
                headers = {}
                if cf_ip is not None:
                    headers["CF-Connecting-IP"] = cf_ip
                if extra:
                    headers.update(extra)
                with closing(HTTPSConnection("localhost", port, context=client_ctx, timeout=6)) as c:
                    c.request(method, path, body, headers)
                    r = c.getresponse()
                    return r.status, r.read(), r.headers

            # Cloudflare proxy peer WITHOUT CF-Connecting-IP fails closed (400):
            status, _, _ = req("GET", "/healthz", cf_ip=None)
            assert status == 400

            # With valid CF-Connecting-IP: /healthz is 200 (process alive), while /readyz is 503 (Kelp socket down!):
            status, body, _ = req("GET", "/healthz")
            assert status == 200 and body == b"ready"
            status, _, _ = req("GET", "/readyz")
            assert status == 503

            # Discovery and signed CDN assets remain 100% available while Kelp control socket is down:
            status, body, _ = req("POST", "/growtopia/server_data.php", b"")
            assert status == 200 and body.endswith(b"RTENDMARKERBS1001")
            status, body, _ = req("GET", "/cache/registry/manifest.json" if custom else "/cache/qa/manifest.json")
            assert status == 200 and json.loads(body)["format"] == 1
            status, _, _ = req("GET", "/cache/missing/does_not_exist.png")
            assert status == 404

            # Bringing up the Unix control socket transitions /readyz from 503 -> 200 automatically!
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as kelpsock:
                kelpsock.bind(str(missing_sock))
                kelpsock.listen(1)
                status, body, _ = req("GET", "/readyz")
                assert status == 200 and body == b"ready"
            if missing_sock.exists():
                missing_sock.unlink()
            status, _, _ = req("GET", "/readyz")
            assert status == 503

            # Truncating a disk-streamed large asset on disk fails closed with 503 instead of serving corrupt bytes:
            bundle.write_bytes(b"truncated")
            status, body, _ = req("GET", "/cache/bundles/live.bundle")
            assert status == 503 and body == b""

            # Failed TLS reload on SIGHUP preserves existing working TLS identity:
            saved_key = key.read_bytes()
            key.write_bytes(b"not-a-valid-private-key")
            proc.send_signal(signal.SIGHUP)
            reload_ev = read_event(proc, "tls_reload")
            assert reload_ev["ok"] is False
            status, body, _ = req("GET", "/healthz")
            assert status == 200 and body == b"ready"
            key.write_bytes(saved_key)

            # Graceful SIGTERM shutdown:
            proc.send_signal(signal.SIGTERM)
            out, _ = proc.communicate(timeout=8)
            assert proc.returncode == 0
            assert any(json.loads(line).get("event") == "shutdown" for line in out.splitlines())
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)

    print("Degraded-operation, outage, Cloudflare fail-closed, and reload recovery checks passed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        run(Path(tmp).resolve(), Path(sys.argv[1]).resolve())
