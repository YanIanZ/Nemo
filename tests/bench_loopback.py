"""Disposable HTTP/1.1 smoke benchmark. No external target or account data."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPSConnection
import json
import math
import os
from pathlib import Path
import resource
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

from kelp_qa import service


def percentiles(samples):
    values = sorted(samples)
    return {f"p{p}_ms": round(values[math.ceil(len(values)*p/100)-1]*1000, 3)
            for p in (50, 95, 99)}


def run(root, binary):
    cert, key = root / "cert.pem", root / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-nodes", "-days", "1",
                    "-newkey", "rsa:2048", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=DNS:localhost",
                    "-addext", "basicConstraints=critical,CA:FALSE",
                    "-keyout", key, "-out", cert], check=True, stderr=subprocess.PIPE)
    key.chmod(0o600)
    ctx = ssl.create_default_context(cafile=cert)
    asset = root / "fixture"
    asset.write_bytes(bytes(4096))
    config = root / "bench.json"
    with socket.socket() as unavailable:
        unavailable.bind(("127.0.0.1", 0))
        config.write_text(json.dumps(dict(
            listen="127.0.0.1:0", game="127.0.0.1:1", login_host="localhost",
            certificate=str(cert), private_key=str(key), cache={"hit": str(asset)},
            cache_origin=dict(address="127.0.0.1:%d" % unavailable.getsockname()[1],
                              ca=str(cert), keys=["failed"]))))
        for path, method in [("/healthz", "GET"), ("/cache/hit", "GET"),
                             ("/cache/miss", "GET"), ("/cache/failed", "GET"),
                             ("/player/growid/login/validate", "POST")]:
            barrier = threading.Barrier(4, timeout=8)
            before = resource.getrusage(resource.RUSAGE_CHILDREN)
            with service([binary, config], os.environ) as edge:
                port = int(edge["listen"].split(":")[-1])

                def worker(_):
                    conn = HTTPSConnection("localhost", port, context=ctx, timeout=6)
                    try:
                        start = time.perf_counter()
                        conn.connect()
                        handshake = time.perf_counter() - start
                        barrier.wait()
                        results = []
                        for _ in range(10):
                            start = time.perf_counter()
                            conn.request(method, path, b"")
                            response = conn.getresponse()
                            response.read()
                            results.append((response.status, time.perf_counter() - start))
                        return handshake, results
                    finally:
                        conn.close()

                with ThreadPoolExecutor(4) as pool:
                    start = time.perf_counter()
                    rows = list(pool.map(worker, range(4)))
                    elapsed = time.perf_counter() - start
            after = resource.getrusage(resource.RUSAGE_CHILDREN)
            statuses, times = zip(*(r for _, batch in rows for r in batch))
            print(json.dumps(dict(path=path, statuses=Counter(statuses),
                                  requests_per_second=round(len(times)/elapsed, 2),
                                  concurrent_tls=4, connect=percentiles([r[0] for r in rows]),
                                  http=percentiles(times), cpu_seconds=round(
                                      after.ru_utime + after.ru_stime -
                                      before.ru_utime - before.ru_stime, 4),
                                  children_peak_rss_native_units=after.ru_maxrss)))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        run(Path(directory), sys.argv[1] if len(sys.argv) > 1 else "target/debug/nemo")
