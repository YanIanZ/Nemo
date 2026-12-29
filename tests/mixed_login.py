"""Paired loopback Kelp authentication with paused readers. Never uses real accounts."""
from contextlib import ExitStack, closing
from http.client import HTTPSConnection
from http.cookiejar import CookieJar
from pathlib import Path
import hashlib
import json
import os
import re
import secrets
import ssl
import statistics
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlencode
from urllib.request import HTTPSHandler, HTTPCookieProcessor, ProxyHandler, build_opener

from kelp_qa import service


def run(tmp, target, binary, readers):
    env = {k: v for k, v in os.environ.items() if not k.startswith("KELP_")}
    cert, key = tmp / "cert.pem", tmp / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-nodes", "-days", "1",
                    "-newkey", "rsa:2048", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=DNS:localhost", "-keyout", key,
                    "-out", cert], check=True, stderr=subprocess.PIPE)
    key.chmod(0o600)
    accounts = tmp / "accounts"
    server = target / "debug/kelp-server"
    subprocess.run([server, "init-accounts", accounts], env=env, check=True,
                   stdout=subprocess.DEVNULL)
    ctx = ssl.create_default_context(cafile=cert)
    asset = tmp / "fixture"
    asset.write_bytes(bytes(4 * 1024 * 1024))
    with service([server, "loopback", accounts, target / "transport/enet_host"], env) as game:
        cfg = tmp / "qa.json"
        cfg.write_text(json.dumps(dict(
            listen="127.0.0.1:0", game="127.0.0.1:" + str(game["port"]),
            login_host="localhost", certificate=str(cert), private_key=str(key),
            cache={"large": str(asset)}, control_socket=str(accounts / "control.sock"))))
        with service([binary, cfg], env) as edge, ExitStack() as stack:
            port = int(edge["listen"].split(":")[-1])
            url = "https://localhost:" + str(port)
            client = build_opener(ProxyHandler({}), HTTPSHandler(context=ctx),
                                  HTTPCookieProcessor(CookieJar()))
            with client.open(url+"/player/login/dashboard", b"", timeout=8) as r:
                token = re.search(rb'name="_token" value="([a-zA-Z0-9]+)"', r.read())[1]
            user, secret = "Qa"+secrets.token_hex(6), secrets.token_urlsafe(24)

            def submit(action):
                form = urlencode(dict(type=action, growId=user, password=secret, _token=token))
                start = time.perf_counter()
                with client.open(url+"/player/growid/login/validate", form.encode(), timeout=8) as r:
                    assert r.status == 200
                    ticket = json.load(r)["token"].encode()
                duration = round((time.perf_counter()-start)*1000, 3)
                subprocess.run([target / "transport/enet_client", str(game["port"])],
                               input=ticket, env=dict(env, KELP_QA_EXPECT_NAME=user),
                               stdout=subprocess.DEVNULL, check=True, timeout=8)
                return duration

            submit("reg")
            for _ in range(readers):
                c = stack.enter_context(closing(HTTPSConnection("localhost", port,
                                                               context=ctx, timeout=8)))
                c.request("GET", "/cache/large")
                r = stack.enter_context(closing(c.getresponse()))
                assert r.status == 200 and r.length == asset.stat().st_size
            samples = [submit("log") for _ in range(4)]
            print(json.dumps(dict(paused=readers, login_ms=samples,
                                  median=statistics.median(samples),
                                  binary=hashlib.sha256(binary.read_bytes()).hexdigest())),
                  flush=True)


if __name__ == "__main__":
    for count in [0, 16]:
        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            run(Path(directory).resolve(), Path(sys.argv[1]), Path(sys.argv[2]), count)
