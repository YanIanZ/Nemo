"""Drive Kelp's stock enet_pipe for remembered-login QA. Keep grants in memory."""
import os
from pathlib import Path
import re
import subprocess


def enter(client, port, name, ticket, menu_only):
    pipe = Path(client).with_name("enet_pipe")
    protocol = os.environ["KELP_QA_PROTOCOL"].encode()
    login = b"ltoken|" + ticket
    handoff = os.environ.get("KELP_QA_HANDOFF") == "1"
    for redirect in ([True, False] if handoff else [False]):
        with subprocess.Popen([pipe, port, "12"], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE) as peer:
            def receive():
                line = peer.stdout.readline()
                assert line and line != b"closed\n", "game connection closed"
                return bytes.fromhex(line.decode())

            def send(data):
                peer.stdin.write((b"\x02\0\0\0" + data).hex().encode() + b"\n")
                peer.stdin.flush()

            assert receive()[0] == 1
            send(b"protocol|" + protocol + b"\n" + login)
            if not redirect:
                assert b"OnSuperMainStartAcceptLogon" in receive()
            identity = receive()
            assert b"SetHasGrowID" in identity and name.encode() in identity
            grant = re.search(rb"K1\.cf1\.[A-Za-z0-9._~-]+$", identity)
            assert grant, "missing remembered grant"
            if redirect:
                destination = receive()
                assert b"OnSendToServer" in destination
                assert int.from_bytes(destination[83:87], "little") == int(port)
                match = re.search(rb"127\.0\.0\.1\|0\|(H1\.[a-f0-9]{32})", destination)
                assert match
                login = b"UUIDToken|" + match[1]
                continue
            assert b"SetHasAccountSecured" in receive()
            assert b"OnRequestWorldSelectMenu" in receive()
            if not menu_only:
                send(b"action|join_request\nname|KELP")
                world = receive()
                assert world[4] == 4 and world[68:72] == b"KELP"
                for _ in range(32):
                    if b"Welcome to" in receive():
                        break
                else:
                    raise AssertionError("world entry not confirmed")
            return grant[0]
