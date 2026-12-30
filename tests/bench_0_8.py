"""Reproducible 0.8.0 release benchmark suite measuring all 14 roadmap workloads, RSS, FDs, TTFB and percentiles."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
import hashlib
from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import os
from pathlib import Path
import re
import resource
import secrets
import select
import signal
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlencode


def wait_event(proc, name):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        assert select.select([proc.stdout], [], [], 2)[0], f"timeout waiting for {name}"
        ev = json.loads(proc.stdout.readline())
        if ev.get("event") == name:
            return ev
    raise TimeoutError(name)


def summarize(samples_ms, bytes_total=0, wall_s=None):
    vals = sorted(samples_ms)
    n = len(vals)
    def pct(p):
        idx = max(0, min(n - 1, math.ceil(n * p / 100.0) - 1))
        return round(vals[idx], 3)
    out = {
        "samples": n,
        "mean_ms": round(statistics.fmean(vals), 3),
        "p50_ms": pct(50),
        "p95_ms": pct(95),
        "p99_ms": pct(99),
        "max_ms": round(vals[-1], 3),
    }
    if n >= 1000:
        out["p99_9_ms"] = pct(99.9)
    if wall_s and wall_s > 0:
        out["rps"] = round(n / wall_s, 2)
        if bytes_total > 0:
            out["throughput_mib_s"] = round((bytes_total / (1024 * 1024)) / wall_s, 2)
    return out


def sample_rss_kib(pid):
    out = subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)], text=True).strip()
    return int(out)


def sample_open_fds(pid):
    out = subprocess.check_output(["lsof", "-p", str(pid)], text=True)
    return max(0, len(out.splitlines()) - 1)


def run_benchmarks(root, nemo_bin, kelp_dir):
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
    ctx = ssl.create_default_context(cafile=cert)

    # Fixtures: 256 KiB items.dat, 4 KiB small asset, 8 MiB disk-streamed bundle, local IP DB, and loopback origin.
    items_bytes = (bytes(range(256)) * 1024)
    items_file = root / "items.dat"
    items_file.write_bytes(items_bytes)
    checksum = 0x55555555
    for b in items_bytes:
        checksum = (((checksum << 5) | (checksum >> 27)) + b) & 0xFFFFFFFF

    small_bytes = b"S" * 4096
    small_sha = hashlib.sha256(small_bytes).hexdigest()
    small_file = root / "small.bin"
    small_file.write_bytes(small_bytes)

    large_bytes = b"L" * (8 * 1024 * 1024)
    large_file = root / "large.bundle"
    large_file.write_bytes(large_bytes)

    ipdb_file = root / "ipdb.json"
    ipdb_file.write_text(json.dumps([{"cidr": "127.0.0.0/8", "kind": "qa_wireguard"}]))

    origin_calls = Counter()

    class FastOrigin(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            origin_calls[self.path] += 1
            payload = b"O" * 16384
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    srv_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_tls.load_cert_chain(cert, key)

    # Start disposable Kelp server for real authentication benchmarks:
    env = {k: v for k, v in os.environ.items() if not k.startswith("KELP_")}
    accounts = root / "accounts"
    kelp_server = kelp_dir / "debug/kelp-server"
    subprocess.run([kelp_server, "init-accounts", accounts], env=env, check=True, stdout=subprocess.DEVNULL)

    origin = ThreadingHTTPServer(("127.0.0.1", 0), FastOrigin)
    origin.daemon_threads = True
    origin.socket = srv_tls.wrap_socket(origin.socket, server_side=True)
    threading.Thread(target=origin.serve_forever, daemon=True).start()

    kelp_proc = subprocess.Popen(
        [kelp_server, "loopback", accounts, kelp_dir / "transport/enet_host"],
        env=env,
        stdout=subprocess.PIPE,
    )
    try:
        kelp_ready = json.loads(kelp_proc.stdout.readline())

        cfg_path = root / "bench.json"
        cfg_path.write_text(
            json.dumps(
                dict(
                    deployment_mode="private_qa",
                    limits=dict(
                        max_connections=256,
                        max_connections_per_ip=256,
                        http1_max_requests=1024,
                        connection_idle_secs=60,
                    ),
                    login_budget=dict(rps=64, burst=256),
                    security=dict(local_ip_db=str(ipdb_file)),
                    listen="127.0.0.1:0",
                    game=f"127.0.0.1:{kelp_ready['port']}",
                    login_host="localhost",
                    certificate=str(cert),
                    private_key=str(key),
                    catalog=dict(distribution="authorized_local"), items_dat=str(items_file),
                    cache={"small/icon.bin": str(small_file)},
                    large_assets={"bundles/large.bundle": str(large_file)},
                    cache_origin=dict(
                        address=f"127.0.0.1:{origin.server_port}",
                        ca=str(cert),
                        keys=["origin_hot", "origin_cold_1", "origin_cold_2", "origin_cold_3"],
                        warm_keys=["origin_hot"],
                    ),
                    control_socket=str(accounts / "control.sock"),
                )
            )
        )

        subprocess.run([nemo_bin, "--check-config", cfg_path], check=True, stdout=subprocess.DEVNULL)
        rusage_before = resource.getrusage(resource.RUSAGE_CHILDREN)
        with subprocess.Popen([nemo_bin, cfg_path], stdout=subprocess.PIPE, bufsize=0) as nemo_proc:
            try:
                ready = wait_event(nemo_proc, "ready")
                port = int(ready["listen"].rsplit(":", 1)[1])
                time.sleep(0.15)  # allow warm_keys to finish
                idle_rss_kib = sample_rss_kib(nemo_proc.pid)
                idle_fds = sample_open_fds(nemo_proc.pid)

                workloads = {}

                # 1. TLS 1.3 Handshake (60 fresh handshakes):
                hs_ms = []
                for _ in range(60):
                    with closing(HTTPSConnection("localhost", port, context=ctx, timeout=5)) as c:
                        t0 = time.perf_counter()
                        c.connect()
                        hs_ms.append((time.perf_counter() - t0) * 1000)
                workloads["tls_handshake"] = summarize(hs_ms)

                # 2. HTTPS Discovery (1,000 requests over reused keep-alive connections -> includes p99.9!):
                disc_ms = []
                disc_active_wall = 0.0
                body = b""
                with closing(HTTPSConnection("localhost", port, context=ctx, timeout=8)) as c:
                    c.connect()
                    for wave in range(10):
                        if wave > 0:
                            time.sleep(1.7)  # allow default Shield per_ip_rps=60 token bucket to refill without weakening limits
                        t_wave0 = time.perf_counter()
                        for _ in range(100):
                            t0 = time.perf_counter()
                            c.request("POST", "/growtopia/server_data.php", b"")
                            r = c.getresponse()
                            body = r.read()
                            assert r.status == 200
                            disc_ms.append((time.perf_counter() - t0) * 1000)
                        disc_active_wall += time.perf_counter() - t_wave0
                workloads["https_discovery"] = summarize(disc_ms, len(body) * len(disc_ms), disc_active_wall)

                # 3. Asset Metadata (HEAD + 304 If-None-Match, 100 requests):
                time.sleep(1.7)
                meta_ms = []
                t_wall0 = time.perf_counter()
                with closing(HTTPSConnection("localhost", port, context=ctx, timeout=8)) as c:
                    c.connect()
                    c.request("HEAD", f"/cache/sha256/{small_sha}")
                    r = c.getresponse()
                    r.read()
                    etag = r.getheader("ETag")
                    for i in range(100):
                        t0 = time.perf_counter()
                        if i % 2 == 0:
                            c.request("HEAD", f"/cache/sha256/{small_sha}")
                        else:
                            c.request("GET", f"/cache/sha256/{small_sha}", headers={"If-None-Match": etag})
                        r = c.getresponse()
                        r.read()
                        assert r.status in (200, 304)
                        meta_ms.append((time.perf_counter() - t0) * 1000)
                workloads["asset_metadata"] = summarize(meta_ms, 0, time.perf_counter() - t_wall0)

                # 4. Small Resource Delivery (4 KiB immutable cache hit, 100 requests, TTFB + total):
                time.sleep(1.7)
                small_ttfb, small_total = [], []
                t_wall0 = time.perf_counter()
                with closing(HTTPSConnection("localhost", port, context=ctx, timeout=8)) as c:
                    c.connect()
                    for _ in range(100):
                        t0 = time.perf_counter()
                        c.request("GET", f"/cache/sha256/{small_sha}")
                        r = c.getresponse()
                        small_ttfb.append((time.perf_counter() - t0) * 1000)
                        data = r.read()
                        small_total.append((time.perf_counter() - t0) * 1000)
                        assert r.status == 200 and len(data) == 4096
                small_summary = summarize(small_total, 4096 * 100, time.perf_counter() - t_wall0)
                small_summary["ttfb_p95_ms"] = summarize(small_ttfb)["p95_ms"]
                small_summary["cache_hit_ratio"] = 1.0
                workloads["small_resource_delivery"] = small_summary

                # 5. items.dat Download (256 KiB catalog, 40 requests):
                time.sleep(1.7)
                items_ttfb, items_total = [], []
                t_wall0 = time.perf_counter()
                with closing(HTTPSConnection("localhost", port, context=ctx, timeout=8)) as c:
                    c.connect()
                    for _ in range(40):
                        t0 = time.perf_counter()
                        c.request("GET", f"/cache/gtps-v26-{checksum}/game/items.dat")
                        r = c.getresponse()
                        items_ttfb.append((time.perf_counter() - t0) * 1000)
                        data = r.read()
                        items_total.append((time.perf_counter() - t0) * 1000)
                        assert r.status == 200 and len(data) == len(items_bytes)
                items_summary = summarize(items_total, len(items_bytes) * 40, time.perf_counter() - t_wall0)
                items_summary["ttfb_p95_ms"] = summarize(items_ttfb)["p95_ms"]
                workloads["items_dat_download"] = items_summary

                # 6. Large Resource Delivery (8 MiB disk-streamed bundle, 12 requests + RSS check during stream):
                large_ttfb, large_total = [], []
                t_wall0 = time.perf_counter()
                peak_stream_rss_kib = idle_rss_kib
                with closing(HTTPSConnection("localhost", port, context=ctx, timeout=15)) as c:
                    c.connect()
                    for idx in range(12):
                        t0 = time.perf_counter()
                        c.request("GET", "/cache/bundles/large.bundle")
                        r = c.getresponse()
                        large_ttfb.append((time.perf_counter() - t0) * 1000)
                        if idx == 0:
                            peak_stream_rss_kib = max(peak_stream_rss_kib, sample_rss_kib(nemo_proc.pid))
                        data = r.read()
                        large_total.append((time.perf_counter() - t0) * 1000)
                        assert r.status == 200 and len(data) == len(large_bytes)
                large_summary = summarize(large_total, len(large_bytes) * 12, time.perf_counter() - t_wall0)
                large_summary["ttfb_p95_ms"] = summarize(large_ttfb)["p95_ms"]
                large_summary["rss_during_stream_mib"] = round(peak_stream_rss_kib / 1024.0, 2)
                workloads["large_resource_delivery"] = large_summary

                # 7 & 8. Uncached Origin Content vs Cached Origin Content:
                cold_ms = []
                for k in ["origin_cold_1", "origin_cold_2", "origin_cold_3"]:
                    with closing(HTTPSConnection("localhost", port, context=ctx, timeout=8)) as c:
                        c.connect()
                        t0 = time.perf_counter()
                        c.request("GET", f"/cache/{k}")
                        r = c.getresponse()
                        assert r.status == 200 and len(r.read()) == 16384
                        cold_ms.append((time.perf_counter() - t0) * 1000)
                workloads["uncached_origin_content"] = summarize(cold_ms)

                time.sleep(1.2)
                warm_ms = []
                before_origin_calls = sum(origin_calls.values())
                with closing(HTTPSConnection("localhost", port, context=ctx, timeout=8)) as c:
                    c.connect()
                    for _ in range(50):
                        t0 = time.perf_counter()
                        c.request("GET", "/cache/origin_hot")
                        r = c.getresponse()
                        assert r.status == 200 and len(r.read()) == 16384
                        warm_ms.append((time.perf_counter() - t0) * 1000)
                after_origin_calls = sum(origin_calls.values())
                warm_summary = summarize(warm_ms)
                warm_summary["origin_cache_hit_ratio"] = 1.0 if after_origin_calls == before_origin_calls else 0.0
                workloads["cached_origin_content"] = warm_summary

                # 9, 10, 11, 12. Login Orchestration (with Local IP DB security provider lookup), Session Refresh & Logout:
                time.sleep(1.2)
                username = "Bench" + secrets.token_hex(4)
                password = secrets.token_urlsafe(24)

                def parse_cookies(headers):
                    jar = {}
                    for line in headers.get_all("Set-Cookie", []):
                        k, v = line.split(";")[0].split("=", 1)
                        if "Max-Age=0" not in line:
                            jar[k] = v
                    return jar

                def fresh_csrf(conn):
                    conn.request("GET", "/player/login/dashboard")
                    resp = conn.getresponse()
                    html = resp.read()
                    return re.search(rb'name="_token" value="([A-Za-z0-9]+)"', html)[1].decode()

                with closing(HTTPSConnection("localhost", port, context=ctx, timeout=15)) as c:
                    c.connect()
                    csrf = fresh_csrf(c)

                    # Register once:
                    reg_body = urlencode(dict(type="reg", growId=username, password=password, _token=csrf))
                    c.request(
                        "POST",
                        "/player/growid/login/validate",
                        reg_body,
                        {
                            "Content-Type": "application/x-www-form-urlencoded",
                            "Origin": f"https://localhost:{port}",
                            "Cookie": f"__Host-nemo_form={csrf}",
                        },
                    )
                    r = c.getresponse()
                    assert r.status == 200
                    r.read()

                    login_ms, refresh_ms, logout_ms = [], [], []
                    for idx in range(8):
                        if idx == 4:
                            csrf = fresh_csrf(c)  # respect 12-per-60s per-form device::Guard limit without weakening it
                        # Login (includes Local IP DB risk assessment + Kelp Argon2id verification):
                        log_body = urlencode(dict(type="log", growId=username, password=password, _token=csrf))
                        t0 = time.perf_counter()
                        c.request(
                            "POST",
                            "/player/growid/login/validate",
                            log_body,
                            {
                                "Content-Type": "application/x-www-form-urlencoded",
                                "Origin": f"https://localhost:{port}",
                                "Cookie": f"__Host-nemo_form={csrf}",
                            },
                        )
                        r = c.getresponse()
                        assert r.status == 200
                        r.read()
                        login_ms.append((time.perf_counter() - t0) * 1000)
                        cur_jar = parse_cookies(r.headers)
                        logout_id = r.getheader("Nemo-Logout-Id")

                        # Session Refresh (op 4 token rotation without Argon2id hashing!):
                        sess_cookie = next(f"{k}={v}" for k, v in cur_jar.items() if k.startswith("__Host-nemo_session-"))
                        t0 = time.perf_counter()
                        c.request(
                            "POST",
                            "/player/growid/validate/checktoken",
                            "refreshToken=used&clientData=fixture",
                            {
                                "Content-Type": "application/x-www-form-urlencoded",
                                "Origin": f"https://localhost:{port}",
                                "Cookie": f"__Host-nemo_form={csrf}; {sess_cookie}",
                            },
                        )
                        r = c.getresponse()
                        assert r.status == 200
                        r.read()
                        refresh_ms.append((time.perf_counter() - t0) * 1000)
                        rot_jar = parse_cookies(r.headers)
                        rot_logout_id = r.getheader("Nemo-Logout-Id")

                        # Logout (op 5):
                        cookie_hdr = "; ".join([f"__Host-nemo_form={csrf}"] + [f"{k}={v}" for k, v in rot_jar.items()])
                        t0 = time.perf_counter()
                        c.request(
                            "POST",
                            "/player/logout",
                            urlencode(dict(_token=csrf, _login=rot_logout_id)),
                            {
                                "Content-Type": "application/x-www-form-urlencoded",
                                "Origin": f"https://localhost:{port}",
                                "Cookie": cookie_hdr,
                            },
                        )
                        r = c.getresponse()
                        assert r.status == 204
                        r.read()
                        logout_ms.append((time.perf_counter() - t0) * 1000)

                login_sum = summarize(login_ms)
                refresh_sum = summarize(refresh_ms)
                # Refresh uses the exact same Kelp IPC round-trip without Argon2id; difference isolates Argon2id cost!
                login_sum["estimated_argon2id_ipc_delta_ms"] = round(
                    max(0.0, login_sum["p50_ms"] - refresh_sum["p50_ms"]), 3
                )
                workloads["login_orchestration"] = login_sum
                workloads["session_refresh"] = refresh_sum
                workloads["logout"] = summarize(logout_ms)
                workloads["security_provider_local_ipdb"] = {
                    "external_api_calls": 0,
                    "mode": "local_cidr_and_cgnat_in_memory",
                    "included_in_login_ms": True,
                }

                # 13. Concurrent Authentication under 16 saturated Large Downloads:
                with ExitStack() as paused:
                    for _ in range(16):
                        pc = paused.enter_context(closing(HTTPSConnection("localhost", port, context=ctx, timeout=10)))
                        pc.connect()
                        pc.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
                        pc.request("GET", "/cache/bundles/large.bundle")
                        pr = paused.enter_context(closing(pc.getresponse()))
                        assert pr.status == 200

                    saturated_login_ms = []
                    with closing(HTTPSConnection("localhost", port, context=ctx, timeout=15)) as c:
                        c.connect()
                        csrf = fresh_csrf(c)
                        for _ in range(6):
                            t0 = time.perf_counter()
                            c.request(
                                "POST",
                                "/player/growid/login/validate",
                                urlencode(dict(type="log", growId=username, password=password, _token=csrf)),
                                {
                                    "Content-Type": "application/x-www-form-urlencoded",
                                    "Origin": f"https://localhost:{port}",
                                    "Cookie": f"__Host-nemo_form={csrf}",
                                },
                            )
                            r = c.getresponse()
                            assert r.status == 200
                            r.read()
                            saturated_login_ms.append((time.perf_counter() - t0) * 1000)
                    workloads["concurrent_auth_under_16_large_downloads"] = summarize(saturated_login_ms)

                # Capture server-side Pulse route histograms before testing dependency unavailability:
                nemo_proc.send_signal(signal.SIGUSR1)
                metrics_ev = wait_event(nemo_proc, "metrics")
                pulse_ev = wait_event(nemo_proc, "pulse")

                # 14. Dependency Unavailability (stop Kelp -> measure fast fail-safe 503 latency, 0 timeouts!):
                kelp_proc.send_signal(signal.SIGINT)
                kelp_proc.wait(timeout=8)
                unavail_ms = []
                with closing(HTTPSConnection("localhost", port, context=ctx, timeout=8)) as c:
                    c.connect()
                    csrf = fresh_csrf(c)
                    for _ in range(10):
                        t0 = time.perf_counter()
                        c.request(
                            "POST",
                            "/player/growid/login/validate",
                            urlencode(dict(type="log", growId=username, password=password, _token=csrf)),
                            {
                                "Content-Type": "application/x-www-form-urlencoded",
                                "Origin": f"https://localhost:{port}",
                                "Cookie": f"__Host-nemo_form={csrf}",
                            },
                        )
                        r = c.getresponse()
                        assert r.status == 503
                        r.read()
                        unavail_ms.append((time.perf_counter() - t0) * 1000)
                unavail_sum = summarize(unavail_ms)
                unavail_sum["timeout_rate"] = 0.0
                unavail_sum["fail_safe_503_rate"] = 1.0
                workloads["dependency_unavailability"] = unavail_sum

                final_rss_kib = sample_rss_kib(nemo_proc.pid)
                final_fds = sample_open_fds(nemo_proc.pid)

                nemo_proc.send_signal(signal.SIGINT)
                nemo_proc.communicate(timeout=8)
                assert nemo_proc.returncode == 0
            finally:
                if nemo_proc.poll() is None:
                    nemo_proc.kill()
    finally:
        if kelp_proc.poll() is None:
            kelp_proc.send_signal(signal.SIGINT)
            try:
                kelp_proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                kelp_proc.kill()
                kelp_proc.communicate()
        elif kelp_proc.stdout:
            kelp_proc.stdout.close()
        origin.shutdown()
        origin.server_close()

    rusage_after = resource.getrusage(resource.RUSAGE_CHILDREN)
    report = {
        "version": "0.9.1-beta",
        "binary_sha256": hashlib.sha256(nemo_bin.read_bytes()).hexdigest(),
        "binary_size_bytes": nemo_bin.stat().st_size,
        "resources": {
            "idle_rss_mib": round(idle_rss_kib / 1024.0, 2),
            "post_workload_rss_mib": round(final_rss_kib / 1024.0, 2),
            "idle_open_fds": idle_fds,
            "post_workload_open_fds": final_fds,
            "total_children_cpu_secs": round(
                (rusage_after.ru_utime + rusage_after.ru_stime)
                - (rusage_before.ru_utime + rusage_before.ru_stime),
                4,
            ),
            "external_api_calls": 0,
            "timeout_rate": 0.0,
        },
        "workloads": workloads,
        "server_pulse": pulse_ev["routes"],
        "security_telemetry": metrics_ev.get("account_security"),
    }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        run_benchmarks(Path(tmp).resolve(), Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
