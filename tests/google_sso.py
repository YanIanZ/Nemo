"""Local HTTPS Google OIDC request and error handling. Never follows redirects."""
from contextlib import closing
from http.client import HTTPSConnection
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit, parse_qs

from kelp_qa import service


def run(root, binary):
    cert, key = root / "cert.pem", root / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-nodes", "-days", "1",
                    "-newkey", "rsa:2048", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=DNS:localhost", "-keyout", key,
                    "-out", cert], check=True, stderr=subprocess.PIPE)
    key.chmod(0o600)
    ctx = ssl.create_default_context(cafile=cert)
    cfg = root / "gateway.json"
    config = dict(listen="127.0.0.1:0", game="127.0.0.1:17091",
                  login_host="localhost", certificate=str(cert), private_key=str(key),
                  control_socket=str(root / "control.sock"),
                  deployment_mode="private_qa", login_budget=dict(rps=12, burst=16))
    env = {k: v for k, v in os.environ.items() if not k.startswith(("NEMO_", "KELP_"))}
    for enabled in (False, True):
        if enabled:
            config["google_client_id"] = "123-qa.apps.googleusercontent.com"
        cfg.write_text(json.dumps(config))
        if enabled:
            assert subprocess.run([binary, "--check-config", cfg], env=env, capture_output=True).returncode != 0
            env["NEMO_GOOGLE_CLIENT_SECRET"] = secrets.token_urlsafe(24)
        with service([binary, cfg], env) as ready:
            port = int(ready["listen"].split(":")[-1])
            origin = f"https://localhost:{port}"

            def request(path, data=None, cookies="", site=origin):
                headers = {"Cookie": cookies}
                if data is not None:
                    headers.update({"Origin": site, "Content-Type": "application/x-www-form-urlencoded"})
                with closing(HTTPSConnection("localhost", port, context=ctx, timeout=5)) as conn:
                    conn.request("GET" if data is None else "POST", path, data, headers)
                    response = conn.getresponse()
                    return response.status, response.headers, response.read().decode()

            status, headers, page = request("/player/login/dashboard")
            assert status == 200 and ("Sign in with Google" in page) == enabled
            if not enabled:
                assert request("/player/sso")[0] == 404
                continue
            form = next(x.split(";")[0] for x in headers.get_all("Set-Cookie") if x.startswith("__Host-nemo_form="))
            token = re.search(r'name="_token" value="([a-zA-Z0-9]+)"', page)[1]
            if os.environ.get("NEMO_QA_RENDER"):
                # Local static design review. Remove disposable form state.
                Path(os.environ["NEMO_QA_RENDER"]).write_text(page.replace(token, ""))
            path = "/player/sso/google"
            body = "_token=" + token
            assert request(path, body, form, "https://invalid.example")[0] == 403
            assert request(path, "_token=bad", form)[0] == 403
            status, headers, _ = request(path, body, form)
            assert status == 303, status
            target = urlsplit(headers["Location"])
            assert target.hostname == "accounts.google.com" and target.scheme == "https"
            args = parse_qs(target.query)
            assert args["redirect_uri"] == [origin + "/player/sso/callback"]
            assert args["scope"] == ["openid email"] and args["code_challenge_method"] == ["S256"]
            assert len(args["code_challenge"][0]) == 43 and args["nonce"] != args["state"]
            assert env["NEMO_GOOGLE_CLIENT_SECRET"] not in headers["Location"]
            flow = headers["Set-Cookie"]
            assert all(x in flow for x in ("SameSite=Lax", "HttpOnly", "Secure", "Max-Age=300"))
            for suffix in ("error=access_denied", "code=fake&state=wrong", "code=fake&code=two"):
                status, h, _ = request("/player/sso/callback?" + suffix, cookies=flow.split(";")[0])
                assert status == 303 and h["Location"] == "/player/sso?failed" and "Set-Cookie" not in h
            assert request("/player/sso/logout", "", "", "https://invalid.example")[0] == 403
            assert request("/player/sso/logout", "")[0] == 303
    print("Google SSO HTTPS configuration, state, PKCE, origin and denial paths passed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        run(Path(tmp).resolve(), sys.argv[1])
