"""Consolidated 0.9.1-beta qualification preflight and progressive concurrency/soak runner."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import gzip
import hashlib
from http.client import HTTPException, HTTPSConnection
import ipaddress
import json
import math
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
import threading
import time


PROGRESSIVE_TIERS = (100, 500, 1000, 2500, 5000)
SOAK_PROFILES_SECS = {
    "30m": 1800,
    "2h": 7200,
    "8h": 28800,
    "24h": 86400,
}


def wait_event(proc, name, timeout_s=10):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        assert select.select([proc.stdout], [], [], 2)[0], f"timeout waiting for {name}"
        ev = json.loads(proc.stdout.readline())
        if ev.get("event") == name:
            return ev
    raise TimeoutError(name)


def make_cert(root, cn="localhost"):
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


def sample_rss_kib(pid):
    return int(subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)], text=True).strip())


def sample_open_fds(pid):
    out = subprocess.check_output(["lsof", "-p", str(pid)], text=True)
    return max(0, len(out.splitlines()) - 1)


def run_preflight(root, bin_dir, kelp_target=None, custom_items=False):
    nemo = bin_dir / "nemo"
    registry = bin_dir / "nemo-registry"
    cert, key = make_cert(root)
    checks = {}
    repo_root = Path(__file__).resolve().parents[1]

    # 1. Custom item policy check (disabled by default; optional --custom-items gate)
    registry_cfg = {}
    if custom_items:
        pub_dir = root / "pub"
        shutil.copytree(repo_root / "examples/assets", pub_dir / "assets")
        spec = pub_dir / "catalog.json"
        shutil.copyfile(repo_root / "examples/catalog.json", spec)
        sign_key = root / "sign.key"
        pk = subprocess.check_output([registry, "keygen", sign_key], text=True).strip()
        store = root / "store"
        rel_id = subprocess.check_output([registry, "publish", store, sign_key, spec], text=True).strip()
        subprocess.run([registry, "verify", store, pk, rel_id], check=True, stdout=subprocess.DEVNULL)
        registry_cfg["registry"] = dict(root=str(store), public_key=pk, release=rel_id)
        checks["custom_item_registry_publish_verify"] = "PASS"
    else:
        disabled_cfg = root / "disabled_custom.json"
        disabled_cfg.write_text(
            json.dumps(
                dict(
                    listen="127.0.0.1:0",
                    game="127.0.0.1:64645",
                    login_host="localhost",
                    certificate=str(cert),
                    private_key=str(key),
                    registry=dict(root="/tmp/r", public_key="00", release="11"),
                )
            )
        )
        rej = subprocess.run([nemo, "--check-config", disabled_cfg], capture_output=True, text=True)
        assert rej.returncode != 0
        checks["custom_items_disabled_by_default"] = "PASS"

    # 2. Authorized read-only official items.dat header fixture, sidecar asset, and large disk-streamed bundle
    items_bytes = (27).to_bytes(2, "little") + (128).to_bytes(4, "little") + (bytes(range(256)) * 64)
    items_file = root / "items.dat"
    items_file.write_bytes(items_bytes)
    items_sha = hashlib.sha256(items_bytes).hexdigest()
    checksum = 0x55555555
    for b in items_bytes:
        checksum = (((checksum << 5) | (checksum >> 27)) + b) & 0xFFFFFFFF

    manifest_raw = b'{"qualify":true,"entries":[' + b",".join(b"1" for _ in range(512)) + b"]}"
    manifest_file = root / "bundle.json"
    manifest_file.write_bytes(manifest_raw)
    Path(str(manifest_file) + ".gz").write_bytes(gzip.compress(manifest_raw, compresslevel=9))

    large_bytes = b"Q" * (2 * 1024 * 1024)
    large_file = root / "world.bundle"
    large_file.write_bytes(large_bytes)

    ipdb = root / "ipdb.json"
    ipdb.write_text(json.dumps([{"cidr": "127.0.0.0/8", "kind": "qa_wireguard"}]))

    cfg_path = root / "qualify.json"
    cfg_path.write_text(
        json.dumps(
            dict(
                deployment_mode="local",
                security=dict(local_ip_db=str(ipdb)),
                status_page=dict(enabled=True, service_name="Nemo Qualification"),
                catalog=dict(
                    distribution="authorized_local",
                    expected_version=27,
                    expected_checksum=checksum,
                    expected_sha256=items_sha,
                    supported_client_version="5.63",
                    require_compatible_for_ready=True,
                ),
                listen="127.0.0.1:0",
                game="127.0.0.1:64645",
                login_host="localhost",
                certificate=str(cert),
                private_key=str(key),
                items_dat=str(items_file),
                cache={"manifests/bundle.json": str(manifest_file)},
                large_assets={"bundles/world.bundle": str(large_file)},
                **registry_cfg,
            )
        )
    )
    preflight = subprocess.run([nemo, "--check-config", cfg_path], capture_output=True, text=True, check=True)
    preflight_ev = json.loads(preflight.stdout.strip())
    assert preflight_ev["event"] == "config_valid" and preflight_ev["mode"] == "local"
    assert preflight_ev["catalog_status"] == "AVAILABLE"
    checks["config_tls_and_official_catalog_preflight"] = "PASS"

    ctx = ssl.create_default_context(cafile=cert)
    with subprocess.Popen([nemo, cfg_path], stdout=subprocess.PIPE, bufsize=0) as proc:
        try:
            ready = wait_event(proc, "ready")
            port = int(ready["listen"].rsplit(":", 1)[1])

            with closing(HTTPSConnection("localhost", port, context=ctx, timeout=8)) as c:
                c.connect()
                # Health, readiness, and opt-in status endpoint
                c.request("GET", "/healthz")
                r = c.getresponse()
                assert r.status == 200 and r.read() == b"ready"
                c.request("GET", "/readyz")
                r = c.getresponse()
                assert r.status == 200 and r.read() == b"ready"
                c.request("GET", "/api/status")
                r = c.getresponse()
                status_json = json.loads(r.read())
                assert r.status == 200 and status_json["catalog"]["status"] == "AVAILABLE"
                checks["health_readiness_and_redacted_status"] = "PASS"

                # Authorized client discovery
                c.request("POST", "/growtopia/server_data.php", b"")
                r = c.getresponse()
                body = r.read()
                assert r.status == 200 and body.endswith(b"RTENDMARKERBS1001")
                checks["authorized_client_discovery"] = "PASS"

                # Authorized items.dat delivery & ETag revalidation
                c.request("GET", f"/cache/gtps-v26-{checksum}/game/items.dat")
                r = c.getresponse()
                etag = r.getheader("ETag")
                assert r.status == 200 and r.read() == items_bytes
                c.request("GET", f"/cache/gtps-v26-{checksum}/game/items.dat", headers={"If-None-Match": etag})
                r = c.getresponse()
                r.read()
                assert r.status == 304
                checks["authorized_items_dat_delivery"] = "PASS"

                # Precompressed sidecar negotiation + stock client raw preservation
                c.request("GET", "/cache/manifests/bundle.json", headers={"Accept-Encoding": "gzip"})
                r = c.getresponse()
                gz_payload = r.read()
                assert r.status == 200 and r.getheader("Content-Encoding") == "gzip"
                assert gzip.decompress(gz_payload) == manifest_raw
                c.request("GET", "/cache/manifests/bundle.json")
                r = c.getresponse()
                assert r.status == 200 and r.getheader("Content-Encoding") is None and r.read() == manifest_raw
                checks["precompressed_sidecar_and_raw_compat"] = "PASS"

                # Download interruption recovery via Range + If-Range
                c.request("HEAD", "/cache/bundles/world.bundle")
                r = c.getresponse()
                r.read()
                bundle_etag = r.getheader("ETag")
                assert r.status == 200 and int(r.getheader("Content-Length")) == len(large_bytes)
                c.request(
                    "GET",
                    "/cache/bundles/world.bundle",
                    headers={"Range": "bytes=1048576-", "If-Range": bundle_etag},
                )
                r = c.getresponse()
                tail = r.read()
                assert r.status == 206 and len(tail) == 1048576 and tail == large_bytes[1048576:]
                checks["download_interruption_range_recovery"] = "PASS"

                # Request hygiene & traversal block
                c.request("GET", "/cache/../cert.pem")
                r = c.getresponse()
                r.read()
                assert r.status == 400
                checks["request_hygiene_and_traversal_block"] = "PASS"

            # SIGHUP atomic TLS + cache + catalog reload
            proc.send_signal(signal.SIGHUP)
            rel_ev = wait_event(proc, "tls_reload")
            assert rel_ev["ok"] is True and rel_ev["zy_cache_reloaded"] is True
            assert rel_ev["zy_catalog_status"] == "AVAILABLE"
            checks["atomic_tls_cache_and_catalog_reload"] = "PASS"

            # SIGUSR1 telemetry
            proc.send_signal(signal.SIGUSR1)
            wait_event(proc, "metrics")
            wait_event(proc, "pulse")
            checks["sentinel_and_pulse_telemetry"] = "PASS"

            proc.send_signal(signal.SIGTERM)
            out, _ = proc.communicate(timeout=8)
            assert proc.returncode == 0
            assert any(json.loads(line).get("event") == "shutdown" for line in out.splitlines())
            checks["graceful_sigterm_shutdown"] = "PASS"
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)

    if kelp_target is not None:
        subprocess.run(
            [
                sys.executable,
                "-B",
                str(repo_root / "tests/kelp_qa.py"),
                str(kelp_target),
                "--protocol",
                "230",
                "--handoff",
                "--observers",
                "--nemo",
                str(nemo),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        checks["paired_kelp_login_refresh_logout_and_two_player"] = "PASS"
    else:
        checks["paired_kelp_login_refresh_logout_and_two_player"] = "SKIPPED_NO_KELP_TARGET"

    report = {
        "package": "nemo-0.9.1-beta-qualification-preflight",
        "version": ready.get("version"),
        "checks": checks,
        "deferred_external_gates": [
            "Live Cloudflare edge CDN/WAF/Turnstile verification (requires owner Cloudflare zone & secret)",
            "Live ProxyCheck.io v3 reputation lookup (requires owner API key; zero paid calls in CI)",
            "Progressive 100->5000 multi-IP concurrency & 30m/2h/8h/24h soak on isolated QA network",
            "Two-player stock client visual avatar rendering & independent third-party security review",
        ],
    }
    print(json.dumps(report, indent=2))


QA_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
    )
)


def soak_target(address):
    host, separator, port = address.rpartition(":")
    if not separator or not host or not port.isdigit() or not 1 <= int(port) <= 65535:
        raise SystemExit("Expected --target-listen HOST:PORT")
    ip = ipaddress.IPv4Address(socket.gethostbyname(host))
    if not any(ip in network for network in QA_NETWORKS):
        raise SystemExit("Refusing soak target outside isolated loopback/RFC1918 QA infrastructure")
    return str(ip), int(port)


class SoakConnection(HTTPSConnection):
    """Pin every TCP connect to the checked IP. Keep Host and TLS SNI separate."""

    def __init__(self, target, login_host, context):
        super().__init__(login_host, target[1], context=context, timeout=8)
        self.target = target
        self.tls = context

    def connect(self):
        with socket.create_connection(self.target, self.timeout) as raw:
            self.sock = self.tls.wrap_socket(raw, server_hostname=self.host)


class Latencies:
    """Bounded histogram with 64 buckets per doubling of microseconds."""

    def __init__(self):
        self.buckets = Counter()
        self.total_us = self.max_us = self.count = 0

    def record(self, us):
        step = 1 << max(0, us.bit_length() - 7)
        self.buckets[us | (step - 1)] += 1
        self.count += 1
        self.total_us += us
        self.max_us = max(self.max_us, us)

    def percentile_ms(self, percent):
        rank = math.ceil(self.count * percent / 100)
        for upper, count in sorted(self.buckets.items()):
            rank -= count
            if rank <= 0:
                return min(upper, self.max_us) / 1000
        return None


def run_soak(args):
    """Run only against an isolated, authorized QA endpoint."""
    if args.duration_secs <= 0 or args.think_ms < 0:
        raise SystemExit("Duration must be positive and think time nonnegative")
    target = soak_target(args.target_listen)
    ctx = ssl.create_default_context(cafile=args.ca)
    latencies = Latencies()
    statuses = Counter()
    lock = threading.Lock()

    def worker(wid):
        sent = False
        headers = {}
        if args.simulate_trusted_proxy:
            headers["X-Forwarded-For"] = f"10.254.{wid // 250 + 1}.{wid % 250 + 1}"
        try:
            if wid >= 40:
                time.sleep(min(2.5, (wid - 39) * 0.035))
            with closing(SoakConnection(target, args.login_host, ctx)) as conn:
                requests_on_connection = 0
                while time.monotonic() < stop_at:
                    if requests_on_connection >= 120:
                        conn.close()
                    if conn.sock is None:
                        requests_on_connection = 0
                        conn.connect()
                    started = time.perf_counter_ns()
                    conn.request("POST", "/growtopia/server_data.php", b"", headers)
                    with conn.getresponse() as resp:
                        resp.read()
                    elapsed_us = (time.perf_counter_ns() - started) // 1000
                    with lock:
                        latencies.record(elapsed_us)
                        statuses[resp.status] += 1
                    requests_on_connection += 1
                    sent = True
                    if args.think_ms:
                        time.sleep(args.think_ms / 1000)
        except (OSError, HTTPException):
            return "transport_error"
        return "completed" if sent else "empty"

    rss_start = sample_rss_kib(args.pid) if args.pid else None
    fds_start = sample_open_fds(args.pid) if args.pid else None
    t0_wall = time.perf_counter()
    stop_at = time.monotonic() + args.duration_secs
    with ThreadPoolExecutor(max_workers=args.concurrency) as pool:
        workers = Counter(pool.map(worker, range(args.concurrency)))
    wall_s = time.perf_counter() - t0_wall
    rss_end = sample_rss_kib(args.pid) if args.pid else None
    fds_end = sample_open_fds(args.pid) if args.pid else None

    n = latencies.count
    failed = (
        workers["completed"] != args.concurrency
        or not n
        or statuses[200] != n
        or (fds_start is not None and fds_end > fds_start + 4)
    )
    summary = {
        "mode": "soak",
        "concurrency": args.concurrency,
        "duration_secs": round(wall_s, 2),
        "requests_total": n,
        "rps": round(n / wall_s, 2) if wall_s > 0 else 0.0,
        "status_counts": statuses,
        "worker_transport_errors": workers["transport_error"],
        "empty_workers": workers["empty"],
        "latency_ms": {
            "mean": round(latencies.total_us / n / 1000, 3) if n else None,
            "p50": latencies.percentile_ms(50),
            "p95": latencies.percentile_ms(95),
            "p99": latencies.percentile_ms(99),
            "p99_9": latencies.percentile_ms(99.9) if n >= 1000 else None,
            "max": latencies.max_us / 1000 if n else None,
        },
        "process_drift": {
            "rss_start_mib": round(rss_start / 1024.0, 2) if rss_start is not None else None,
            "rss_end_mib": round(rss_end / 1024.0, 2) if rss_end is not None else None,
            "fds_start": fds_start,
            "fds_end": fds_end,
        },
    }
    print(json.dumps(summary, indent=2))
    if failed:
        raise SystemExit("Soak failed. Check worker, response and file descriptor counts.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=["preflight", "soak"], default="preflight")
    parser.add_argument(
        "--bin-dir",
        type=Path,
        default=Path(os.environ.get("CARGO_TARGET_DIR", "target")) / "debug",
    )
    parser.add_argument("--kelp-target", type=Path, default=None)
    parser.add_argument("--custom-items", action="store_true")
    parser.add_argument("--target-listen", default="127.0.0.1:8443")
    parser.add_argument("--login-host", default="localhost")
    parser.add_argument("--ca", type=Path, default=None)
    parser.add_argument("--concurrency", type=int, default=100, choices=PROGRESSIVE_TIERS)
    parser.add_argument("--duration-secs", type=int, default=10)
    parser.add_argument("--soak-profile", choices=list(SOAK_PROFILES_SECS), default=None)
    parser.add_argument("--think-ms", type=int, default=50)
    parser.add_argument("--simulate-trusted-proxy", action="store_true")
    parser.add_argument("--pid", type=int, default=None)
    args = parser.parse_args()
    if args.soak_profile:
        args.duration_secs = SOAK_PROFILES_SECS[args.soak_profile]
    if args.mode == "preflight":
        with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
            run_preflight(Path(tmp).resolve(), args.bin_dir.resolve(), args.kelp_target, args.custom_items)
    else:
        if args.ca is None:
            raise SystemExit("--ca is required for --mode soak")
        run_soak(args)


if __name__ == "__main__":
    main()
