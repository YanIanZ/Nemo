"""Real ban, restart and re-login regression with Kelp's loopback QA helpers.

Usage: python3 -B tests/kelp_lifecycle.py KELP_SOURCE KELP_TARGET NEMO
"""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import subprocess
import sys
import tempfile

from kelp_qa import service

def run(tmp, source, target, nemo):
    sys.path.insert(0, str(source / "tools"))
    from listener_qa import request
    from nemo_accept_qa import Browser
    from world_qa import Player

    class RememberedPlayer(Player):
        grant = None

        def packet(self, data):
            if b"SetHasGrowID" in data:
                self.grant = re.search(rb"K1\.cf1\.[A-Za-z0-9._~-]+$", data)[0]
            super().packet(data)

    env = {k: v for k, v in os.environ.items() if not k.startswith("KELP_")}
    cert, key = tmp / "cert.pem", tmp / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-nodes", "-days", "1", "-newkey", "rsa:2048",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                    "-keyout", key, "-out", cert], check=True, stderr=subprocess.PIPE)
    key.chmod(0o600)
    context = ssl.create_default_context(cafile=str(cert))
    items = tmp / "items.dat"
    items.write_bytes(secrets.token_bytes(4096))
    accounts = tmp / "accounts"
    server = target / "debug/kelp-server"
    transport = target / "transport"
    subprocess.run([server, "init-accounts", accounts], check=True, env=env)
    env.update(KELP_QA_ITEMS=str(items), KELP_QA_NATIVE_RESUME="1", KELP_QA_SOCIAL="toolkit")
    game = [server, "loopback", accounts, transport / "enet_host"]
    secret = secrets.token_urlsafe(24)
    with service(game, env):
        assert request(accounts, 1, secret.encode(), b"Alpha") == 1
    env["KELP_QA_OPERATORS"] = "Alpha"
    with service(game, env) as ready, ExitStack() as clients:
        port = str(ready["port"])
        config = tmp / "qa.json"
        config.write_text(json.dumps(dict(listen="127.0.0.1:0", game="127.0.0.1:" + port,
            certificate=str(cert), private_key=str(key), login_host="localhost",
            control_socket=str(accounts / "control.sock"))))

        def play(name, ticket):
            player = RememberedPlayer(transport / "enet_pipe", port, name, ticket)
            clients.callback(player.quit)
            player.join("KELP")
            return player

        with service([nemo, config], env) as edge:
            browser = Browser(int(edge["listen"].split(":")[-1]), context)
            browser.login("Charlie", secret, new=True)
            assert browser.logout() == 204
            victim = play("Charlie", browser.login("Charlie", secret))
            assert victim.grant
        with service([nemo, config], env) as edge:
            browser.port = int(edge["listen"].split(":")[-1])
            # Unrecognized in-memory handles cannot resolve across a restart.
            assert browser.logout() == 403
            victim.ask("/who", "Charlie", panel=True)
            print("Immediate re-login and continued gameplay over Nemo restart passed")
            admin = Browser(browser.port, context)
            operator = play("Alpha", admin.login("Alpha", secret))
            operator.ask("/tempban Charlie 1h fixture", "Charlie is banned for 1h")
            victim.wait(lambda: victim.closed, "ban disconnect")
            assert browser.refresh().get("status") == "error"
            fresh = Browser(browser.port, context)
            status, page = fresh.send("POST", "/player/login/dashboard",
                b"tankIDName|Charlie\ntankIDPass|" + victim.grant + b"\n")
            assert status == 200 and b"Use saved login" not in page and not fresh.login_id
            print("Ban disconnected active player and denied refresh and remembered login")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="/tmp") as directory:
        run(Path(directory).resolve(), *(Path(arg).resolve() for arg in sys.argv[1:]))
