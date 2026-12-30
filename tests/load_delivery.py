"""Finite HTTP/1.1 load waves on disposable TLS loopback processes only."""
import argparse
import asyncio
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import resource
import signal
import ssl
import subprocess
import tempfile
import time

LEVELS = (100, 500, 1000, 2500, 5000)
ORIGIN = b"synthetic-origin" * 2048
ASSET = bytes(range(256)) * 16
CATALOG = bytes(range(256)) * 512
TIMEOUT = 3
WAVE_LIMIT = 8


def cases():
    checksum = 0x55555555
    for value in CATALOG:
        checksum = (((checksum << 5) | (checksum >> 27)) + value) & 0xffffffff
    catalog = f"/cache/gtps-v26-{checksum}/game/items.dat"
    return [
        ("origin", "GET", "/cache/origin", ORIGIN),
        ("catalog", "GET", catalog, CATALOG),
        ("asset", "GET", "/cache/hit", ASSET),
        ("discovery", "POST", "/growtopia/server_data.php", None),
        ("conditional", "GET", catalog, b""),
        ("miss", "GET", "/cache/unknown", None),
        ("unavailable_login", "POST", "/player/growid/login/validate", None),
        ("health", "GET", "/healthz", b"ready"),
    ]


def stats(values):
    ordered = sorted(values)
    return dict(n=len(values), **{
        f"p{p}_ms": round(1000 * ordered[math.ceil(p * len(values) / 100) - 1], 3)
        for p in (50, 95, 99) if values
    })


def fixtures(root):
    cert, key = root / "cert.pem", root / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-nodes", "-days", "1",
                    "-newkey", "rsa:2048", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=DNS:localhost", "-addext",
                    "basicConstraints=critical,CA:FALSE", "-keyout", key, "-out", cert],
                   stderr=subprocess.PIPE, timeout=10, check=True)
    key.chmod(0o600)
    (root / "asset").write_bytes(ASSET)
    (root / "catalog").write_bytes(CATALOG)
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(cert, key)
    client = ssl.create_default_context(cafile=str(cert))
    client.set_alpn_protocols(["http/1.1"])
    return server, client


async def fetch(port, context, case):
    name, method, path, expected = case
    reader, writer = await asyncio.open_connection(
        "127.0.0.1", port, ssl=context, server_hostname="localhost",
        ssl_handshake_timeout=TIMEOUT, limit=16384)
    try:
        tag = 'If-None-Match: *\r\n' if name == "conditional" else ""
        request = (f"{method} {path} HTTP/1.1\r\nHost: localhost:{port}\r\n"
                   f"{tag}Connection: close\r\nContent-Length: 0\r\n\r\n")
        writer.write(request.encode("ascii"))
        await writer.drain()
        head = await reader.readuntil(b"\r\n\r\n")
        status = int(head.split(b" ", 2)[1])
        headers = {key.lower(): value.strip() for key, value in
                   (line.split(b":", 1) for line in head.split(b"\r\n")[1:] if line)}
        length = 0 if status == 304 else int(headers.get(b"content-length", b"0"))
        if not 0 <= length <= len(CATALOG) or b"transfer-encoding" in headers:
            raise ValueError("unexpected framing")
        body = await reader.readexactly(length)
        if status in (200, 304):
            valid = (status == (304 if name == "conditional" else 200)
                     and (body == expected if expected is not None
                          else name == "discovery" and body.startswith(b"server|127.0.0.1\nport|1\n")))
            if not valid:
                raise ValueError("unexpected payload")
        return str(status), length
    finally:
        writer.close()


async def burst(port, context, count, cap, mix):
    results = []
    work = iter(range(count))
    loop = asyncio.get_running_loop()
    start = loop.time()
    peak = active = 0

    async def worker():
        nonlocal active, peak
        while loop.time() < start + WAVE_LIMIT:
            index = next(work, None)
            if index is None:
                break
            case = mix[index % len(mix)]
            began = loop.time()
            active += 1
            peak = max(active, peak)
            size = 0
            try:
                status, size = await asyncio.wait_for(
                    fetch(port, context, case), min(TIMEOUT, start + WAVE_LIMIT - began))
            except asyncio.TimeoutError:
                status = "timeout"
            except (OSError, EOFError, asyncio.LimitOverrunError, ValueError) as exc:
                status = type(exc).__name__
            finally:
                active -= 1
            end = loop.time()
            results.append((case[0], status, size, end - began, end - start))

    await asyncio.gather(*(worker() for _ in range(min(cap, count))))
    elapsed = loop.time() - start
    groups = defaultdict(Counter)
    for name, code, *_ in results:
        groups[name][code] += 1
    statuses = Counter(row[1] for row in results)
    good = [r for r in results if r[1] in ("200", "304")]
    http = [r for r in results if r[1].isdigit()]
    return dict(offered=count, concurrency_cap=cap, peak_inflight=peak,
                attempted=len(results), not_started=count-len(results),
                statuses=statuses, by_route=groups, http_responses=len(http),
                successful=len(good), successful_bytes=sum(r[2] for r in good),
                http_429=statuses["429"], transport_or_validation_errors=len(results)-len(http),
                attempt_latency=stats([r[3] for r in results]),
                success_latency=stats([r[3] for r in good]),
                batch_latency=stats([r[4] for r in results]),
                elapsed_s=round(elapsed, 6), successful_per_s=round(len(good)/elapsed, 2))


async def wave(root, binary, contexts, count, cap, warm, mix):
    tls, client = contexts
    hits = 0

    async def origin(reader, writer):
        nonlocal hits
        try:
            request = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 3)
            if request.startswith(b"GET /cache/origin "):
                hits += 1
                writer.write(f"HTTP/1.1 200 OK\r\nContent-Length: {len(ORIGIN)}\r\n"
                             "Connection: close\r\n\r\n".encode("ascii") + ORIGIN)
                await writer.drain()
        finally:
            writer.close()

    async with await asyncio.start_server(origin, "127.0.0.1", 0, ssl=tls) as server:
        upstream = server.sockets[0].getsockname()[1]
        config = root / "nemo.json"
        config.write_text(json.dumps(dict(
            listen="127.0.0.1:0", game="127.0.0.1:1", login_host="localhost",
            certificate=str(root/"cert.pem"), private_key=str(root/"key.pem"),
            catalog=dict(distribution="authorized_local"), items_dat=str(root/"catalog"), cache={"hit": str(root/"asset")},
            cache_origin=dict(address=f"127.0.0.1:{upstream}",
                              ca=str(root/"cert.pem"), keys=["origin"]))))
        before = resource.getrusage(resource.RUSAGE_CHILDREN)
        proc = await asyncio.create_subprocess_exec(
            binary, config, stdout=asyncio.subprocess.PIPE, stdin=asyncio.subprocess.DEVNULL)
        try:
            ready = json.loads(await asyncio.wait_for(proc.stdout.readline(), 8))
            host, port = ready["listen"].split(":")
            if ready["event"] != "ready" or host != "127.0.0.1":
                raise RuntimeError("unexpected startup")
            if warm:
                code, _ = await asyncio.wait_for(fetch(int(port), client, mix[0]), 4)
                if code != "200" or hits != 1:
                    raise RuntimeError("warmup failed")
                await asyncio.sleep(0.5)
            prior = hits
            result = await burst(int(port), client, count, cap, mix)
        finally:
            if proc.returncode is None:
                proc.send_signal(signal.SIGINT)
            try:
                data, _ = await asyncio.wait_for(proc.communicate(), 8)
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()
                raise
        if proc.returncode:
            raise RuntimeError("unclean server exit")
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        events = {e["event"]: e for e in map(json.loads, data.splitlines())}
        metrics = events["metrics"]
        counters = {line.split()[0]: int(line.split()[1]) for line in
                    metrics["prometheus"].splitlines()
                    if line.startswith("comfort_shield_dropped_ip_total ")}
        result.update(connection_ip_drops=counters.get("comfort_shield_dropped_ip_total"),
                      cache="warm" if warm else "cold", measured_origin_reads=hits-prior,
                      accepted_tcp_including_warmup=events["shutdown"]["accepted"],
                      request_ip_drops=metrics["request_ip_drops"],
                      login_ip_drops=metrics["login_ip_drops"],
                      child_cpu_s=round(after.ru_utime + after.ru_stime -
                                        before.ru_utime - before.ru_stime, 5))
        return result


async def main(args):
    soft = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    memory = os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")
    # Reserve space for event loop, origin, pipes and the service. No limit changes.
    cap = min(args.cap, 256, ((soft if soft >= 0 else 4096) - 64) // 3,
              memory // (32 * 1024 * 1024))
    if cap < 1:
        raise RuntimeError("insufficient file descriptor or memory budget")
    metadata = dict(binary_sha256=hashlib.sha256(args.binary.read_bytes()).hexdigest(),
                    os=platform.platform(), python=platform.python_version(),
                    fd_soft=soft, physical_bytes=memory, timeout_s=TIMEOUT,
                    wave_budget_s=WAVE_LIMIT, generator_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        contexts = fixtures(root)
        mix = cases()
        for count in args.levels:
            for warm in (False, True):
                row = await wave(root, args.binary, contexts, count, cap, warm, mix)
                row.update(metadata, utc=datetime.now(timezone.utc).isoformat())
                print(json.dumps(row, sort_keys=True), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--levels", nargs="+", choices=LEVELS, type=int, default=LEVELS)
    parser.add_argument("--cap", type=int, default=128)
    args = parser.parse_args()
    if args.cap < 1 or len(set(args.levels)) != len(args.levels):
        parser.error("use a positive cap and unique levels")
    asyncio.run(main(args))
