"""Run saved-world regression with local QA binaries and disposable state."""
import argparse
from contextlib import contextmanager
from http.client import HTTPSConnection
import json
import os
from pathlib import Path
import select
import signal
import ssl
import subprocess
import sys
import tempfile
import uuid
from urllib.error import HTTPError
from urllib.request import build_opener, HTTPSHandler, ProxyHandler, Request


def check_catalog(url, cert, catalog, checksum):
    client = build_opener(ProxyHandler({}), HTTPSHandler(context=ssl.create_default_context(cafile=str(cert))))
    for key in (f"gtps-item-dat/{checksum}.dat", f"gtps-v26-{checksum}/items.dat",
                f"gtps-v26-{checksum}/game/items.dat"):
        path = url + "/cache/" + key
        with client.open(path, timeout=8) as response:
            assert response.headers.get_content_type() == "application/octet-stream"
            assert response.read() == catalog.read_bytes()
            tag = response.headers["ETag"]
        try:
            client.open(Request(path, headers={"If-None-Match": tag}), timeout=8)
        except HTTPError as error:
            assert error.code == 304
        else:
            raise AssertionError("expected conditional cache response")
    try:
        client.open(url + f"/cache/gtps-v26-{checksum ^ 1}/items.dat", timeout=8)
    except HTTPError as error:
        assert error.code == 404
    else:
        raise AssertionError("wrong catalog advertised")
    print("HTTPS items.dat, aliases, conditional requests and unknown checksum passed")



@contextmanager
def service(argv, env):
    with subprocess.Popen(argv, env=env, stdout=subprocess.PIPE) as child:
        try:
            if not select.select([child.stdout], [], [], 10)[0]:
                raise TimeoutError("service startup")
            status = json.loads(child.stdout.readline())
            assert status["event"] == "ready"
            yield status
        finally:
            if child.poll() is None:
                child.send_signal(signal.SIGINT)
            try:
                child.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                child.kill()
                raise
            if child.returncode:
                raise RuntimeError(f"{argv[0]} exited with {child.returncode}")


def run(tmp, args):
    env = {k: v for k, v in os.environ.items() if not k.startswith("KELP_")}
    if args.resume_menu:
        args.native_resume = True
    if args.native_resume and (args.observers or args.late_logout):
        raise ValueError("run native and browser regressions separately")
    if args.native_resume:
        env["KELP_QA_NATIVE_RESUME"] = "1"
    if args.handoff:
        env["KELP_QA_HANDOFF"] = "1"
    env["KELP_QA_PROTOCOL"] = args.protocol
    catalog = tmp / "items.dat"
    catalog.write_bytes(bytes(range(256)) * 64)
    checksum = 0x55555555
    for byte in catalog.read_bytes():
        checksum = (((checksum << 5) | (checksum >> 27)) + byte) & 0xffffffff
    env["KELP_QA_CDN_HOST"] = "localhost"
    env["KELP_QA_EXPECT_HASH"] = str(checksum)
    env["KELP_QA_ITEMS"] = str(catalog)
    cert, key = tmp / "cert.pem", tmp / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-nodes", "-days", "1",
                    "-newkey", "rsa:2048", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=DNS:localhost", "-keyout", key,
                    "-out", cert], check=True, stderr=subprocess.PIPE)
    key.chmod(0o600)
    if args.webkit or args.webkit_restart:
        subprocess.run(["swiftc", "-swift-version", "6", Path(__file__).with_name("webview.swift"),
                        "-o", tmp / "probe"], check=True)
        subprocess.run(["openssl", "x509", "-in", cert, "-outform", "DER",
                        "-out", tmp / "leaf.der"], check=True)
    accounts = tmp / "accounts"
    server = args.target / "debug/kelp-server"
    transport = args.target / "transport"
    subprocess.run([server, "init-accounts", accounts], env=env, check=True)
    with service([server, "loopback", accounts, transport / "enet_host"], env) as game:
        port = str(game["port"])
        config = tmp / "qa.json"
        config.write_text(json.dumps(dict(
            listen="127.0.0.1:0", game="127.0.0.1:" + port, login_host="localhost", trace_auth=args.trace_auth,
            certificate=str(cert), private_key=str(key), catalog=dict(distribution="authorized_local"), items_dat=str(catalog),
            control_socket=str(accounts / "control.sock"))))
        with service([args.nemo, config], env) as edge:
            url = "https://localhost:" + edge["listen"].split(":")[-1]
            check_catalog(url, cert, catalog, checksum)
            if args.webkit or args.webkit_restart:
                probe = [tmp / "probe", url, tmp / "leaf.der",
                         (transport / "enet_client").resolve(), port]
                if args.webkit:
                    subprocess.run(probe, check=True, env=env, timeout=60)
                if args.webkit_restart:
                    profile = str(uuid.uuid4())
                    menu_env = dict(env, KELP_QA_EXPECT_NAME="MenuQaTester")
                    try:
                        for phase in ("register", "resume"):
                            subprocess.run([*probe, profile, phase], check=True,
                                           env=menu_env, timeout=60)
                    finally:
                        subprocess.run([*probe, profile, "cleanup"], check=True,
                                       env=menu_env, timeout=15)
        # Browser probes and scripted requests must not inherit one another's
        # admission counters. They still share the same Kelp process and TLS identity.
        with service([args.nemo, config], env) as edge:
            url = "https://localhost:" + edge["listen"].split(":")[-1]
            subprocess.run([sys.executable, "-B", Path(__file__).with_name("kelp_login.py"),
                            url, cert, transport / "enet_client", port, "--saved-world",
                            *(["--late-logout"] if args.late_logout else []),
                            *(["--native-resume"] if args.native_resume else []),
                            *(["--resume-menu"] if args.resume_menu else []),
                            *(["--observers"] if args.observers else [])],
                           check=True, env=env, timeout=1050 if args.late_logout else 120)
        # Only this disposable listener treats loopback as its trusted ingress.
        proxy = json.loads(config.read_text())
        proxy["trusted_proxies"] = ["127.0.0.1"]
        config.write_text(json.dumps(proxy))
        with service([args.nemo, config], env) as edge:
            context = ssl.create_default_context(cafile=str(cert))
            for chain, expected in [(("bad",), 400), (("192.0.2.1", "192.0.2.2"), 400),
                                    (("192.0.2.1",), 200), ((), 200)]:
                conn = HTTPSConnection("localhost", int(edge["listen"].split(":")[-1]),
                                       context=context, timeout=5)
                try:
                    conn.putrequest("GET", "/healthz")
                    for hop in chain:
                        conn.putheader("X-Forwarded-For", hop)
                    conn.endheaders()
                    with conn.getresponse() as response:
                        assert response.status == expected
                finally:
                    conn.close()
            print("Trusted proxy identity rejection and recovery passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
    parser.add_argument("--late-logout", action="store_true", help="wait for the real 15 minute browser expiry")
    parser.add_argument("--native-resume", action="store_true")
    parser.add_argument("--resume-menu", action="store_true")
    parser.add_argument("--trace-auth", action="store_true")
    parser.add_argument("--observers", action="store_true")
    parser.add_argument("--handoff", action="store_true", help="require one loopback ENet redirect before menu")
    parser.add_argument("--webkit", action="store_true")
    parser.add_argument("--webkit-restart", action="store_true",
                        help="macOS 14+ menu-only login across two WebKit processes")
    parser.add_argument("--protocol", choices=["228", "230"], default="228")
    parser.add_argument(
        "--nemo",
        type=Path,
        default=Path(os.environ.get("CARGO_TARGET_DIR", "target")) / "debug/nemo",
    )
    with tempfile.TemporaryDirectory(dir="/tmp") as directory:
        run(Path(directory).resolve(), parser.parse_args())
