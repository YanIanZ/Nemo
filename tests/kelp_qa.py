"""Run saved-world regression with local QA binaries and disposable state."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import uuid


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
    if args.handoff:
        env["KELP_QA_HANDOFF"] = "1"
    env["KELP_QA_PROTOCOL"] = args.protocol
    catalog = tmp / "items.dat"
    catalog.write_bytes(bytes(6))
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
            certificate=str(cert), private_key=str(key),
            control_socket=str(accounts / "control.sock"))))
        with service([args.nemo, config], env) as edge:
            url = "https://localhost:" + edge["listen"].split(":")[-1]
            if args.webkit or args.webkit_restart:
                probe = [tmp / "probe", url, tmp / "leaf.der",
                         (transport / "enet_client").resolve(), port]
                if args.webkit:
                    subprocess.run(probe, check=True, env=env, timeout=60)
                if args.webkit_restart:
                    profile = str(uuid.uuid4())
                    menu_env = dict(env, KELP_QA_EXPECT_NAME="menuqatester")
                    try:
                        for phase in ("register", "resume"):
                            subprocess.run([*probe, profile, phase], check=True,
                                           env=menu_env, timeout=60)
                    finally:
                        subprocess.run([*probe, profile, "cleanup"], check=True,
                                       env=menu_env, timeout=15)
            subprocess.run([sys.executable, "-B", Path(__file__).with_name("kelp_login.py"),
                            url, cert, transport / "enet_client", port, "--saved-world",
                            *(["--observers"] if args.observers else [])],
                           check=True, env=env, timeout=120)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
    parser.add_argument("--trace-auth", action="store_true")
    parser.add_argument("--observers", action="store_true")
    parser.add_argument("--handoff", action="store_true", help="require one loopback ENet redirect before menu")
    parser.add_argument("--webkit", action="store_true")
    parser.add_argument("--webkit-restart", action="store_true",
                        help="macOS 14+ menu-only login across two WebKit processes")
    parser.add_argument("--protocol", choices=["228", "230"], default="228")
    parser.add_argument("--nemo", type=Path, default=Path("target/debug/nemo"))
    with tempfile.TemporaryDirectory(dir="/tmp") as directory:
        run(Path(directory).resolve(), parser.parse_args())
