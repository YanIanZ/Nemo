"""Real isolated Nemo + Kelp, stock WebKit logout sequence. No real account data."""
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import subprocess
import sys
import tempfile
import time
from contextlib import closing
from http.client import HTTPSConnection
from urllib.parse import urlencode

from kelp_qa import service


def run(tmp, target, nemo):
    env = {k:v for k,v in os.environ.items() if not k.startswith("KELP_")}
    env.update(KELP_QA_NATIVE_RESUME="1", KELP_QA_HANDOFF="1", KELP_QA_PROTOCOL="230")
    cert, key = tmp / "cert.pem", tmp / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-nodes", "-days", "1", "-newkey",
                    "rsa:2048", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                    "-keyout", key, "-out", cert], check=True, stderr=subprocess.PIPE)
    key.chmod(0o600)
    catalog = tmp / "items.dat"
    catalog.write_bytes(bytes(6))
    env["KELP_QA_ITEMS"] = str(catalog)
    accounts = tmp / "accounts"
    kelp = target / "debug/kelp-server"
    subprocess.run([kelp, "init-accounts", accounts], check=True, env=env)
    context = ssl.create_default_context(cafile=str(cert))
    with service([kelp, "loopback", accounts, target / "transport/enet_host"], env) as game:
        config = tmp / "config.json"
        config.write_text(json.dumps(dict(listen="127.0.0.1:0", game=f"127.0.0.1:{game['port']}",
            login_host="localhost", certificate=str(cert), private_key=str(key),
            control_socket=str(accounts / "control.sock"))))
        with service([nemo, config], env) as edge:
            port = int(edge["listen"].split(":")[-1])
            origin = f"https://localhost:{port}"
            native = {"Origin":"null", "Sec-Fetch-Site":"none"}
            form = {"Origin":origin, "Content-Type":"application/x-www-form-urlencoded"}
            dashboard = "/player/login/dashboard"
            def post(path, data, headers, status=200):
                with closing(HTTPSConnection("localhost", port, context=context, timeout=15)) as c:
                    c.request("POST", path, data, headers)
                    r = c.getresponse()
                    body = r.read()
                    assert r.status == status, (path, r.status)
                    return body, r.headers.get_all("Set-Cookie", [])
            def manual(cookie=""):
                page, cookies = post(dashboard, b"rid|ResumeTest01\nhwid|Hardware01\n",
                                     {**native, "Cookie":cookie})
                assert b'name="password"' in page and b"Use saved login" not in page
                assert any("Max-Age=0" in c for c in cookies)
                return re.search(rb'name="_token" value="([A-Za-z0-9]+)"', page)[1].decode()
            def register(user, csrf):
                data = urlencode(dict(type="reg", growId=user, password=secrets.token_urlsafe(24), _token=csrf))
                content, cookies = post("/player/growid/login/validate", data,
                                        {**form, "Cookie":"__Host-nemo_form="+csrf})
                assert json.loads(content)["status"] == "success"
                return next(c.split(";")[0] for c in cookies if c.startswith("__Host-nemo_session="))
            first = register("FirstTester", manual())
            post(dashboard, b"", {"Cookie":first, "Origin":"https://other.test"}, 403)
            csrf = manual(first)
            stale, _ = post("/player/growid/validate/checktoken", b"", {**form,"Cookie":first})
            assert json.loads(stale)["status"] == "error"
            second = register("OtherTester", csrf)
            assert second != first
            live, _ = post("/player/growid/validate/checktoken", b"", {**form,"Cookie":second})
            assert json.loads(live)["status"] == "success"
            print("Logout -> manual form, stale replay blocked, different account accepted")
            # Each attempt has a fresh form and a different claimed forwarded IP.
            for i in range(2):
                time.sleep(1.1)
                csrf = manual()
                data = urlencode(dict(type="reg", growId="DeviceTest"+str(i),
                                      password=secrets.token_urlsafe(24), _token=csrf))
                post("/player/growid/login/validate", data, {**form,
                     "Cookie":"__Host-nemo_form="+csrf, "X-Forwarded-For":f"192.0.2.{i+1}"},
                     200 if i == 0 else 429)
            print("Device registration budget retained across form and forwarded-IP changes")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="/tmp") as directory:
        run(Path(directory).resolve(), Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
