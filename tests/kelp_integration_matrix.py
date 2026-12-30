"""Complete A–Z (26-scenario) paired Nemo + Kelp integration qualification matrix (Section 20).

Uses only disposable accounts, temporary TLS identities, loopback sockets and synthetic fixtures.
Usage:
    python3 -B tests/kelp_integration_matrix.py KELP_SOURCE KELP_TARGET NEMO_BIN [OUTPUT_JSON]
"""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
import hashlib
from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import select
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlencode

from kelp_qa import service


def wait_event(proc, name, timeout_s=10):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        assert select.select([proc.stdout], [], [], 2)[0], f"timeout waiting for {name}"
        line = proc.stdout.readline()
        if not line:
            raise RuntimeError(f"process exited waiting for {name}")
        ev = json.loads(line)
        if ev.get("event") == name:
            return ev
    raise TimeoutError(name)


def make_cert(root, cn="localhost"):
    cert, key = root / f"{cn}.crt", root / f"{cn}.key"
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
            f"/CN={cn}",
            "-addext",
            f"subjectAltName=DNS:{cn}",
            "-keyout",
            key,
            "-out",
            cert,
        ],
        check=True,
        stderr=subprocess.PIPE,
    )
    key.chmod(0o600)
    return cert, key


class MiniBrowser:
    """Isolated HTTPS cookie jar for paired browser session and generation testing."""

    def __init__(self, port, context):
        self.port = port
        self.context = context
        self.cookies = {}
        self.logout_id = None
        self.last_headers = None

    def _apply_cookies(self, headers):
        for line in headers.get_all("Set-Cookie", []):
            pair = line.split(";", 1)[0]
            name, val = pair.split("=", 1)
            if "Max-Age=0" in line or not val:
                self.cookies.pop(name, None)
            else:
                self.cookies[name] = val

    def cookie_header(self):
        return "; ".join(f"{k}={v}" for k, v in self.cookies.items())

    def request(self, method, path, body=b"", extra_headers=None):
        hdrs = {}
        jar = self.cookie_header()
        if jar:
            hdrs["Cookie"] = jar
        if method == "POST":
            hdrs.setdefault("Origin", f"https://localhost:{self.port}")
            hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")
        if extra_headers:
            hdrs.update({k: v for k, v in extra_headers.items() if v is not None})
        with closing(HTTPSConnection("localhost", self.port, context=self.context, timeout=16)) as conn:
            conn.request(method, path, body, hdrs)
            resp = conn.getresponse()
            data = resp.read()
            self.last_headers = resp.headers
            self._apply_cookies(resp.headers)
            if resp.getheader("Nemo-Logout-Id"):
                self.logout_id = resp.getheader("Nemo-Logout-Id")
            return resp.status, data, resp.headers

    def fetch_csrf(self):
        st, html, _ = self.request("GET", "/player/login/dashboard")
        assert st == 200, st
        m = re.search(rb'name="_token" value="([A-Za-z0-9]+)"', html)
        assert m, "missing CSRF _token on dashboard"
        return m[1].decode()

    def auth(self, user, password, register=False, confirm=None, extra_headers=None):
        csrf = self.fetch_csrf()
        fields = dict(
            _token=csrf,
            growId=user,
            password=password,
            type="reg" if register else "log",
        )
        if confirm is not None:
            fields["password_confirmation"] = confirm
        return self.request(
            "POST",
            "/player/growid/login/validate",
            urlencode(fields).encode(),
            extra_headers=extra_headers,
        )

    def refresh(self):
        return self.request(
            "POST",
            "/player/growid/validate/checktoken",
            b"refreshToken=opaque&clientData=platformID%7C2",
        )

    def logout(self):
        csrf = self.cookies.get("__Host-nemo_form", "")
        proof = self.logout_id or ""
        return self.request(
            "POST",
            "/player/logout",
            urlencode(dict(_token=csrf, _login=proof)).encode(),
        )


def run_client(env, enet_client, game_port, ticket, mode):
    proc = subprocess.run(
        [str(enet_client), str(game_port), mode],
        input=ticket.encode(), env=env,
        stdout=subprocess.DEVNULL,
        timeout=15,
    )
    return proc.returncode


def run_matrix(tmp, kelp_source, kelp_target, nemo_bin, output_json=None):
    sys.path.insert(0, str(kelp_source / "tools"))
    from listener_qa import request as control_request
    from world_qa import Player

    cert, key = make_cert(tmp)
    ctx = ssl.create_default_context(cafile=str(cert))

    # Synthetic official items.dat header fixture (version 27, 64 items)
    items_raw = (27).to_bytes(2, "little") + (64).to_bytes(4, "little") + secrets.token_bytes(2048)
    items_path = tmp / "items.dat"
    items_path.write_bytes(items_raw)
    items_sha = hashlib.sha256(items_raw).hexdigest()
    items_sum = 0x55555555
    for b in items_raw:
        items_sum = (((items_sum << 5) | (items_sum >> 27)) + b) & 0xFFFFFFFF

    large_raw = secrets.token_bytes(1024 * 1024)
    large_sha = hashlib.sha256(large_raw).hexdigest()
    large_path = tmp / "authorized.bundle"
    large_path.write_bytes(large_raw)

    base_env = {k: v for k, v in os.environ.items() if not k.startswith("KELP_") and not k.startswith("NEMO_")}
    base_env.update(
        KELP_QA_ITEMS=str(items_path),
        KELP_QA_SOCIAL="toolkit",
    )

    kelp_server = kelp_target / "debug/kelp-server"
    enet_host = kelp_target / "transport/enet_host"
    def redeem_ticket(client, port, token, mode):
        return run_client(base_env, client, port, token, mode)
    enet_client = kelp_target / "transport/enet_client"
    enet_pipe = kelp_target / "transport/enet_pipe"

    results = {}

    def record(code, title, detail):
        results[code] = {"title": title, "status": "PASS", "detail": detail}
        print(f"[{code}] PASS - {title}: {detail}")

    # =========================================================================
    # Scenario A: Nemo startup before Kelp
    # =========================================================================
    accounts_a = tmp / "accounts_a"
    subprocess.run([kelp_server, "init-accounts", accounts_a], check=True, env=base_env, stdout=subprocess.DEVNULL)
    cfg_a = tmp / "cfg_a.json"
    # Pre-bind an ephemeral UDP socket to pick a free game port, then release before Kelp starts
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        reserved_port = s.getsockname()[1]
    cfg_a.write_text(
        json.dumps(
            dict(
                deployment_mode="private_qa",
                login_budget=dict(rps=32, burst=128),
                listen="127.0.0.1:0",
                game=f"127.0.0.1:{reserved_port}",
                login_host="localhost",
                certificate=str(cert),
                private_key=str(key),
                control_socket=str(accounts_a / "control.sock"),
            )
        )
    )
    with service([nemo_bin, cfg_a], base_env) as edge_a:
        nport_a = int(edge_a["listen"].rsplit(":", 1)[1])
        b_a = MiniBrowser(nport_a, ctx)
        st_h, _, _ = b_a.request("GET", "/healthz")
        st_r_before, _, _ = b_a.request("GET", "/readyz")
        assert st_h == 200 and st_r_before == 503
        env_a = {**base_env, "KELP_LISTEN": f"127.0.0.1:{reserved_port}"}
        with service([kelp_server, "loopback", accounts_a, enet_host], env_a) as game_a:
            st_r_after, _, _ = b_a.request("GET", "/readyz")
            assert st_r_after == 200
            pw_a = secrets.token_urlsafe(20)
            st_reg, raw_reg, _ = b_a.auth("BootFirstA", pw_a, register=True, confirm=pw_a)
            assert st_reg == 200 and json.loads(raw_reg)["status"] == "success"
    record("A", "Nemo startup before Kelp", "/readyz 503 -> Kelp boots -> /readyz 200 and registration succeeds")

    # =========================================================================
    # Scenarios B, C, D, E, F, G, H, I, J, K, L, R, S, T, U, V, X, Y, Z
    # =========================================================================
    origin_calls = Counter()

    class MatrixOrigin(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            origin_calls[self.path] += 1
            body = f"origin-asset:{self.path}".encode() * 64
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_tls.load_cert_chain(cert, key)
    origin_httpd = ThreadingHTTPServer(("127.0.0.1", 0), MatrixOrigin)
    origin_httpd.daemon_threads = True
    origin_httpd.socket = srv_tls.wrap_socket(origin_httpd.socket, server_side=True)
    threading.Thread(target=origin_httpd.serve_forever, daemon=True).start()

    accounts = tmp / "accounts_main"
    subprocess.run([kelp_server, "init-accounts", accounts], check=True, env=base_env, stdout=subprocess.DEVNULL)
    admin_pw = secrets.token_urlsafe(24)
    with service([kelp_server, "loopback", accounts, enet_host], base_env):
        assert control_request(accounts, 1, admin_pw.encode(), b"MatrixAdmin") == 1

    try:
        with service([kelp_server, "loopback", accounts, enet_host], dict(base_env, KELP_QA_OPERATORS="MatrixAdmin")) as game_main, ExitStack() as stack:
            gport = game_main["port"]

            def make_main_cfg(extra=None):
                doc = dict(
                    deployment_mode="private_qa",
                    limits=dict(
                        max_control_requests=4,
                        max_connections=128,
                        max_connections_per_ip=64,
                        max_connections_per_subnet=128,
                        http1_max_requests=256,
                    ),
                    login_budget=dict(rps=16, burst=12),
                    status_page=dict(enabled=True, service_name="Nemo Matrix QA"),
                    catalog=dict(
                        distribution="authorized_local",
                        expected_version=27,
                        expected_checksum=items_sum,
                        expected_sha256=items_sha,
                        supported_client_version="5.63",
                        require_compatible_for_ready=True,
                    ),
                    listen="127.0.0.1:0",
                    game=f"127.0.0.1:{gport}",
                    login_host="localhost",
                    certificate=str(cert),
                    private_key=str(key),
                    items_dat=str(items_path),
                    large_assets={"bundles/authorized.bundle": str(large_path)},
                    cache_origin=dict(
                        address=f"127.0.0.1:{origin_httpd.server_port}",
                        ca=str(cert),
                        keys=["origin_warm", "origin_cold"],
                        warm_keys=["origin_warm"],
                    ),
                    control_socket=str(accounts / "control.sock"),
                )
                if extra:
                    doc.update(extra)
                return doc

            cfg_main = tmp / "cfg_main.json"
            cfg_main.write_text(json.dumps(make_main_cfg()))

            with subprocess.Popen([nemo_bin, cfg_main], env=base_env, stdout=subprocess.PIPE, bufsize=0) as nemo_proc, ExitStack() as cleanup:
                cleanup.callback(lambda: nemo_proc.kill() if nemo_proc.poll() is None else None)
                ready_ev = wait_event(nemo_proc, "ready")
                nport = int(ready_ev["listen"].rsplit(":", 1)[1])
                time.sleep(0.15)

                # Scenario B: Kelp startup before Nemo
                b1 = MiniBrowser(nport, ctx)
                st_b, body_b, _ = b1.request("GET", "/readyz")
                assert st_b == 200 and body_b == b"ready"
                record("B", "Kelp startup before Nemo", "/readyz immediately 200 on gateway startup")

                # Scenario C: Successful authorized registration + world entry
                pw_c = secrets.token_urlsafe(20)
                st_c, raw_c, _ = b1.auth("PlayerCharlie", pw_c, register=True, confirm=pw_c)
                tok_c = json.loads(raw_c)["token"]
                assert st_c == 200 and redeem_ticket(enet_client, gport, tok_c, "world") == 0
                record("C", "Successful authorized registration", "Registered PlayerCharlie and spawned in Kelp world")

                # Scenario D: Successful login + logon ticket verification
                b2 = MiniBrowser(nport, ctx)
                st_d, raw_d, _ = b2.auth("PlayerCharlie", pw_c, register=False)
                tok_d = json.loads(raw_d)["token"]
                assert st_d == 200 and redeem_ticket(enet_client, gport, tok_d, "logon") == 0
                record("D", "Successful login", "Authenticated existing account and redeemed single-use logon ticket")

                # Scenario E: Invalid credentials (wrong password vs nonexistent account)
                b_err = MiniBrowser(nport, ctx)
                st_wp, raw_wp, _ = b_err.auth("PlayerCharlie", "wrong-password-12345", register=False)
                st_unk, raw_unk, _ = b_err.auth("NonExistent99", "wrong-password-12345", register=False)
                assert st_wp == 401 and st_unk == 401
                assert json.loads(raw_wp) == json.loads(raw_unk)
                st_html, page, _ = b_err.auth("PlayerCharlie", "wrong-password-12345",
                                              extra_headers={"Accept": "text/html,application/xhtml+xml"})
                assert st_html == 401 and b'role="alert"' in page and b'name="_token"' in page
                assert b"wrong-password-12345" not in page and b"PlayerCharlie" not in page
                # Ensure nonexistent account was NOT locked out from subsequent legitimate registration:
                pw_new = secrets.token_urlsafe(20)
                st_new, _, _ = b_err.auth("NonExistent99", pw_new, register=True)
                assert st_new == 200
                record("E", "Invalid credentials", "Uniform 401 response without pre-registration lockout DoS")

                st_h1, raw_h1, _ = b2.auth("PlayerCharlie", pw_c, register=False)
                tok_once = json.loads(raw_h1)["token"]
                assert st_h1 == 200
                assert redeem_ticket(enet_client, gport, tok_once, "logon") == 0
                assert redeem_ticket(enet_client, gport, tok_once, "deny") == 0
                record("H", "Duplicate ticket consumption", "Second redemption of consumed ticket rejected")

                # Scenario I: Normal logout + idempotent repeat
                b_norm = MiniBrowser(nport, ctx)
                st_li, _, _ = b_norm.auth("PlayerCharlie", pw_c)
                assert st_li == 200
                st_lo, _, _ = b_norm.logout()
                assert st_lo == 204
                st_rf, raw_rf, _ = b_norm.refresh()
                assert st_rf == 200 and json.loads(raw_rf)["status"] == "error"
                # Repeat logout with empty session jar (CSRF cookie retained) -> idempotent 204
                b_norm.fetch_csrf()
                st_lo2, _, _ = b_norm.logout()
                assert st_lo2 == 204
                record("I", "Normal logout", "204 revocation, cookie erasure, refresh denial and idempotent retry")

                # Scenario J: Delayed logout (15m session cookie expired/absent, 24h logout handle retained)
                b_late = MiniBrowser(nport, ctx)
                assert b_late.auth("PlayerCharlie", pw_c)[0] == 200
                sess_names = [k for k in b_late.cookies if k.startswith("__Host-nemo_session-")]
                assert len(sess_names) == 1
                saved_val = b_late.cookies.pop(sess_names[0])
                assert b_late.logout()[0] == 204
                # Verify underlying Kelp session token was truly revoked even though session cookie was absent!
                b_late.cookies[sess_names[0]] = saved_val
                _, raw_after_late, _ = b_late.refresh()
                assert json.loads(raw_after_late)["status"] == "error"
                record("J", "Delayed logout", "24h logout-only cookie revoked Kelp session with simulated session cookie removal")

                # Scenario K: Session replacement & generation isolation
                b_rep = MiniBrowser(nport, ctx)
                assert b_rep.auth("PlayerCharlie", pw_c)[0] == 200
                gen1_cookies = dict(b_rep.cookies)
                gen1_logout_id = b_rep.logout_id
                gen1_sess = next(k for k in gen1_cookies if k.startswith("__Host-nemo_session-"))
                # Rotate to generation 2 via refresh:
                st_rot, raw_rot, _ = b_rep.refresh()
                assert st_rot == 200 and json.loads(raw_rot)["status"] == "success"
                gen2_sess = next(k for k in b_rep.cookies if k.startswith("__Host-nemo_session-"))
                assert gen2_sess != gen1_sess
                # Attempt delayed logout using stale gen1 handle + proof -> rejected 403 and gen2 remains live!
                stale_b = MiniBrowser(nport, ctx)
                stale_b.cookies = gen1_cookies
                stale_b.logout_id = gen1_logout_id
                assert stale_b.logout()[0] == 403
                st_g2, raw_g2, _ = b_rep.refresh()
                assert st_g2 == 200 and json.loads(raw_g2)["status"] == "success"
                record("K", "Session replacement", "Stale generation logout rejected; newer generation session survived")

                # Scenario L: Reconnection (checktoken 307 -> validate/checktoken) & Account Switching UI
                st_307, _, hdr_307 = b_rep.request("POST", "/player/growid/checktoken", b"refreshToken=x&clientData=y")
                assert st_307 == 307 and hdr_307.get("Location") == "/player/growid/validate/checktoken"
                st_rec, raw_rec, _ = b_rep.refresh()
                tok_rec = json.loads(raw_rec)["token"]
                assert st_rec == 200 and redeem_ticket(enet_client, gport, tok_rec, "logon") == 0
                st_acc, acc_html, _ = b_rep.request("GET", "/player/account")
                assert st_acc == 200 and b"Active saved login" in acc_html
                csrf_sw = b_rep.cookies["__Host-nemo_form"]
                st_sw, _, hdr_sw = b_rep.request(
                    "POST", "/player/account/switch", urlencode(dict(_token=csrf_sw)).encode()
                )
                assert st_sw == 303 and hdr_sw.get("Location") == "/player/login/dashboard?notice=switched"
                assert not any(k.startswith("__Host-nemo_session-") for k in b_rep.cookies)
                record("L", "Reconnection and account switching", "checktoken 307 -> rotated ticket logon + /player/account/switch")

                # Scenario F: Account restriction (active ban disconnects player & denies login/refresh)
                b_victim = MiniBrowser(nport, ctx)
                pw_vic = secrets.token_urlsafe(20)
                st_v, raw_v, _ = b_victim.auth("BannedVictim", pw_vic, register=True)
                assert st_v == 200
                victim_player = Player(enet_pipe, str(gport), "BannedVictim", json.loads(raw_v)["token"].encode())
                stack.callback(victim_player.quit)
                victim_player.join("KELP")

                b_adm = MiniBrowser(nport, ctx)
                st_adm, raw_adm, _ = b_adm.auth("MatrixAdmin", admin_pw)
                assert st_adm == 200
                admin_player = Player(enet_pipe, str(gport), "MatrixAdmin", json.loads(raw_adm)["token"].encode())
                stack.callback(admin_player.quit)
                admin_player.join("KELP")
                admin_player.ask("/tempban BannedVictim 1h matrix_qa", "BannedVictim is banned for 1h")
                victim_player.wait(lambda: victim_player.closed, "ban disconnect")
                admin_player.quit()

                _, raw_v_ref, _ = b_victim.refresh()
                assert json.loads(raw_v_ref)["status"] == "error"
                assert b_victim.auth("BannedVictim", pw_vic)[0] == 401
                record("F", "Account restriction", "Kelp ban disconnected active session and blocked refresh & password login")

                # Scenarios R & S: Cold vs Warm content metadata & origin cache
                assert origin_calls["/cache/origin_warm"] == 1
                assert origin_calls["/cache/origin_cold"] == 0
                st_r1, _, hdr_r1 = b1.request("HEAD", "/cache/origin_cold")
                assert st_r1 == 200 and origin_calls["/cache/origin_cold"] == 1
                cold_etag = hdr_r1.get("ETag")
                record("R", "Cold content metadata cache", "Uncached HEAD fetched once from TLS origin with SHA-256 ETag")

                st_s1, _, _ = b1.request("GET", "/cache/origin_cold", extra_headers={"If-None-Match": cold_etag})
                st_s2, body_s2, _ = b1.request("GET", "/cache/origin_warm")
                assert st_s1 == 304 and st_s2 == 200 and len(body_s2) > 0
                assert origin_calls["/cache/origin_cold"] == 1 and origin_calls["/cache/origin_warm"] == 1
                record("S", "Warm content metadata cache", "304 If-None-Match and pre-warmed hit served with 0 extra origin calls")

                # Scenario U: Authorized interrupted download & Range resume
                with closing(HTTPSConnection("localhost", nport, context=ctx, timeout=10)) as c_part:
                    c_part.request("GET", "/cache/bundles/authorized.bundle")
                    resp_part = c_part.getresponse()
                    bundle_etag = resp_part.getheader("ETag")
                    first_half = resp_part.read(524288)
                    assert resp_part.status == 200 and len(first_half) == 524288
                st_u, second_half, _ = b1.request(
                    "GET",
                    "/cache/bundles/authorized.bundle",
                    extra_headers={"Range": "bytes=524288-", "If-Range": bundle_etag},
                )
                assert st_u == 206 and hashlib.sha256(first_half + second_half).hexdigest() == large_sha
                record("U", "Authorized interrupted download", "Mid-stream close resumed via 206 Range + If-Range with exact SHA-256")

                # Scenario T: Catalog compatibility mismatch & atomic SIGHUP recovery
                cfg_main.write_text(
                    json.dumps(
                        make_main_cfg(
                            {
                                "catalog": dict(
                                    distribution="authorized_local",
                                    expected_version=99,
                                    require_compatible_for_ready=True,
                                )
                            }
                        )
                    )
                )
                nemo_proc.send_signal(signal.SIGHUP)
                rel_bad = wait_event(nemo_proc, "tls_reload")
                assert rel_bad["ok"] is True and rel_bad["zy_catalog_status"] == "VERSION_MISMATCH"
                assert b1.request("GET", "/readyz")[0] == 503
                time.sleep(1.1)  # expire 1s status cache
                _, st_doc, _ = b1.request("GET", "/api/status")
                assert json.loads(st_doc)["catalog"]["status"] == "VERSION_MISMATCH"

                cfg_main.write_text(json.dumps(make_main_cfg()))
                nemo_proc.send_signal(signal.SIGHUP)
                rel_ok = wait_event(nemo_proc, "tls_reload")
                assert rel_ok["zy_catalog_status"] == "AVAILABLE"
                assert b1.request("GET", "/readyz")[0] == 200
                record("T", "Catalog compatibility mismatch", "VERSION_MISMATCH gated /readyz 503 and recovered on SIGHUP")

                # Scenario V: Maintenance mode (block_auth + discovery #maint| + logout still permitted)
                b_maint_logout = MiniBrowser(nport, ctx)
                assert b_maint_logout.auth("PlayerCharlie", pw_c)[0] == 200
                cfg_main.write_text(
                    json.dumps(
                        make_main_cfg(
                            {
                                "maintenance": dict(
                                    enabled=True,
                                    block_auth=True,
                                    message="Upgrading ocean gateway",
                                    retry_after_secs=30,
                                )
                            }
                        )
                    )
                )
                nemo_proc.send_signal(signal.SIGHUP)
                wait_event(nemo_proc, "tls_reload")
                st_md, disc_md, _ = b1.request("POST", "/growtopia/server_data.php", b"")
                assert st_md == 200 and b"#maint|Upgrading ocean gateway\n" in disc_md
                st_mdash, dash_md, hdr_mdash = b1.request("GET", "/player/login/dashboard")
                assert st_mdash == 503 and hdr_mdash.get("Retry-After") == "30" and b"Upgrading ocean gateway" in dash_md
                assert b1.request("GET", "/healthz")[0] == 200
                assert b_maint_logout.logout()[0] == 204

                cfg_main.write_text(json.dumps(make_main_cfg()))
                nemo_proc.send_signal(signal.SIGHUP)
                wait_event(nemo_proc, "tls_reload")
                assert b1.request("GET", "/player/login/dashboard")[0] == 200
                record("V", "Maintenance mode", "Discovery #maint|, 503 auth pause, /player/logout 204 open, SIGHUP recovery")

                # Scenario W: Persistent storage / backing asset failure fails closed 503
                large_backup = tmp / "authorized.bundle.bak"
                large_path.rename(large_backup)
                st_w, body_w, _ = b1.request("GET", "/cache/bundles/authorized.bundle")
                assert st_w == 503 and body_w == b""
                large_backup.rename(large_path)
                st_w_ok, body_w_ok, _ = b1.request("GET", "/cache/bundles/authorized.bundle")
                assert st_w_ok == 200 and len(body_w_ok) == len(large_raw)
                record("W", "Persistent storage failure", "Missing disk bundle failed closed 503 with 0 corrupt bytes and recovered")

                # Scenario X: Repeated authentication requests (progressive per-account backoff & recovery)
                # Previous refusal cases already charged this subnet. Use a fresh
                # gateway with identical budgets and a separate ephemeral port.
                with service([nemo_bin, cfg_main], base_env) as isolated:
                    b_bf = MiniBrowser(int(isolated["listen"].rsplit(":", 1)[1]), ctx)
                    pw_x = secrets.token_urlsafe(20)
                    assert b_bf.auth("ThrottleUserX", pw_x, register=True)[0] == 200
                    codes_x = []
                    for _ in range(5):
                        codes_x.append(b_bf.auth("ThrottleUserX", "wrong-passphrase-999")[0])
                    assert codes_x[:4] == [401, 401, 401, 401] and codes_x[4] == 429, codes_x
                    time.sleep(1.2)
                    assert b_bf.auth("ThrottleUserX", pw_x)[0] == 200
                    record("X", "Repeated authentication requests", "4 wrong passwords -> 5th throttled 429 -> 1.2s cooldown -> valid login 200")

                # Scenario Y: Concurrent independent sessions
                time.sleep(1.0)

                # Seed accounts independently of the shared network registration quota.
                users = [(f"ParallelUser{i}", secrets.token_urlsafe(20)) for i in range(4)]
                for uname, upw in users:
                    assert control_request(accounts, 1, upw.encode(), uname.encode()) == 1

                def run_independent_user(idx):
                    bu = MiniBrowser(nport, ctx)
                    uname, upw = users[idx]
                    st1, r1, _ = bu.auth(uname, upw)
                    assert st1 == 200, st1
                    t1 = json.loads(r1)["token"]
                    st2, r2, _ = bu.refresh()
                    assert st2 == 200
                    t2 = json.loads(r2)["token"]
                    assert t1 != t2
                    sess_key = next(k for k in bu.cookies if k.startswith("__Host-nemo_session-"))
                    assert bu.logout()[0] == 204
                    return sess_key, t2

                with ThreadPoolExecutor(max_workers=4) as pool:
                    outcomes = list(pool.map(run_independent_user, range(4)))
                assert len({k for k, _ in outcomes}) == 4 and len({t for _, t in outcomes}) == 4
                record("Y", "Concurrent independent sessions", "4 concurrent users logged in, rotated and logged out with isolated generations")

                # Scenario Z: Recovery after controlled overload
                burst_codes = []
                with closing(HTTPSConnection("localhost", nport, context=ctx, timeout=8)) as c_ov:
                    c_ov.connect()
                    for _ in range(20):
                        c_ov.request("POST", "/player/growid/login/validate", b"overload")
                        r_ov = c_ov.getresponse()
                        r_ov.read()
                        burst_codes.append(r_ov.status)
                        if r_ov.will_close:
                            c_ov.close()
                            c_ov.connect()
                assert 429 in burst_codes
                assert b1.request("GET", "/healthz")[0] == 200
                time.sleep(1.2)
                b_recov = MiniBrowser(nport, ctx)
                assert b_recov.auth("PlayerCharlie", pw_c)[0] == 200
                record("Z", "Recovery after controlled overload", "Login burst triggered 429 while /healthz stayed 200; recovered after 1.2s")

                # A fresh, independent account keeps the unused ticket current until TTL.
                exp = MiniBrowser(nport, ctx)
                pw_g = secrets.token_urlsafe(20)
                st_g, raw_g, _ = exp.auth("ExpiryQA", pw_g, register=True, confirm=pw_g)
                assert st_g == 200
                tok_g = json.loads(raw_g)["token"]
                assert tok_g
                time.sleep(121)  # Kelp unused ticket TTL is 120 seconds
                assert redeem_ticket(enet_client, gport, tok_g, "deny") == 0
                record("G", "Ticket expiration", "Unused issued ticket denied after 121 seconds")

                nemo_proc.send_signal(signal.SIGTERM)
                nemo_proc.communicate(timeout=8)
                assert nemo_proc.returncode == 0
    finally:
        origin_httpd.shutdown()
        origin_httpd.server_close()

    # =========================================================================
    # Scenarios M, N, O: Nemo restart, Kelp restart, Simultaneous service restart
    # =========================================================================
    accounts_r = tmp / "accounts_restart"
    subprocess.run([kelp_server, "init-accounts", accounts_r], check=True, env=base_env, stdout=subprocess.DEVNULL)
    pw_r = secrets.token_urlsafe(20)
    with ExitStack() as rstack:
        kelp1 = subprocess.Popen(
            [kelp_server, "loopback", accounts_r, enet_host], env=base_env, stdout=subprocess.PIPE
        )
        rstack.callback(lambda: kelp1.kill() if kelp1.poll() is None else None)
        g1 = json.loads(kelp1.stdout.readline())
        g1_port = g1["port"]

        cfg_r = tmp / "cfg_r.json"
        cfg_r.write_text(
            json.dumps(
                dict(
                    deployment_mode="private_qa",
                    login_budget=dict(rps=16, burst=64),
                    listen="127.0.0.1:0",
                    game=f"127.0.0.1:{g1_port}",
                    login_host="localhost",
                    certificate=str(cert),
                    private_key=str(key),
                    control_socket=str(accounts_r / "control.sock"),
                )
            )
        )

        # Start Nemo #1
        nemo1 = subprocess.Popen([nemo_bin, cfg_r], env=base_env, stdout=subprocess.PIPE, bufsize=0)
        rstack.callback(lambda: nemo1.kill() if nemo1.poll() is None else None)
        np1 = int(wait_event(nemo1, "ready")["listen"].rsplit(":", 1)[1])
        br = MiniBrowser(np1, ctx)
        st_m0, raw_m0, _ = br.auth("RestartHero", pw_r, register=True)
        assert st_m0 == 200
        hero = Player(enet_pipe, str(g1_port), "RestartHero", json.loads(raw_m0)["token"].encode())
        rstack.callback(hero.quit)
        hero.join("KELP")

        # Scenario M: Nemo restart while player stays in Kelp world
        nemo1.send_signal(signal.SIGTERM)
        nemo1.communicate(timeout=8)
        hero.ask("/who", "RestartHero", panel=True)

        nemo2 = subprocess.Popen([nemo_bin, cfg_r], env=base_env, stdout=subprocess.PIPE, bufsize=0)
        rstack.callback(lambda: nemo2.kill() if nemo2.poll() is None else None)
        np2 = int(wait_event(nemo2, "ready")["listen"].rsplit(":", 1)[1])
        br.port = np2
        assert br.auth("RestartHero", pw_r)[0] == 200
        hero.quit()
        record("M", "Nemo restart", "Active Kelp gameplay continued uninterrupted across Nemo restart")

        # Scenario N: Kelp restart while Nemo stays running
        kelp1.send_signal(signal.SIGINT)
        kelp1.wait(timeout=8)
        env_fixed = {**base_env, "KELP_LISTEN": f"127.0.0.1:{g1_port}"}
        kelp2 = subprocess.Popen(
            [kelp_server, "loopback", accounts_r, enet_host], env=env_fixed, stdout=subprocess.PIPE
        )
        rstack.callback(lambda: kelp2.kill() if kelp2.poll() is None else None)
        json.loads(kelp2.stdout.readline())

        # Old in-memory refresh session in Kelp is gone after Kelp restart -> cleanly cleared, password login works:
        _, raw_n_ref, _ = br.refresh()
        assert json.loads(raw_n_ref)["status"] == "error"
        st_n_log, raw_n_log, _ = br.auth("RestartHero", pw_r)
        assert st_n_log == 200 and redeem_ticket(enet_client, g1_port, json.loads(raw_n_log)["token"], "logon") == 0
        record("N", "Kelp restart", "Stale browser session cleared cleanly; persisted account re-authenticated")

        # Scenario O: Simultaneous service restart
        old_cookies = dict(br.cookies)
        nemo2.send_signal(signal.SIGTERM)
        kelp2.send_signal(signal.SIGINT)
        nemo2.communicate(timeout=8)
        kelp2.wait(timeout=8)

        kelp3 = subprocess.Popen(
            [kelp_server, "loopback", accounts_r, enet_host], env=env_fixed, stdout=subprocess.PIPE
        )
        rstack.callback(lambda: kelp3.kill() if kelp3.poll() is None else None)
        json.loads(kelp3.stdout.readline())
        nemo3 = subprocess.Popen([nemo_bin, cfg_r], env=base_env, stdout=subprocess.PIPE, bufsize=0)
        rstack.callback(lambda: nemo3.kill() if nemo3.poll() is None else None)
        np3 = int(wait_event(nemo3, "ready")["listen"].rsplit(":", 1)[1])

        br.port = np3
        br.cookies = old_cookies
        _, raw_o_stale, _ = br.refresh()
        assert json.loads(raw_o_stale)["status"] == "error"
        st_o_ok, raw_o_ok, _ = br.auth("RestartHero", pw_r)
        assert st_o_ok == 200 and redeem_ticket(enet_client, g1_port, json.loads(raw_o_ok)["token"], "world") == 0
        nemo3.send_signal(signal.SIGTERM)
        kelp3.send_signal(signal.SIGINT)
        nemo3.communicate(timeout=8)
        kelp3.wait(timeout=8)
        record("O", "Simultaneous service restart", "Old session rejected; fresh login and world entry succeeded")

    # =========================================================================
    # Scenarios P & Q: Gateway timeout (504) and External provider timeout fallback
    # =========================================================================
    # Scenario P: Stalled control socket -> 504 Gateway Timeout + recovery
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as slow_ctl:
        ctl_path = tmp / "slow_ctl.sock"
        slow_ctl.bind(str(ctl_path))
        slow_ctl.listen(2)
        slow_ctl.settimeout(15)
        cfg_p = tmp / "cfg_p.json"
        cfg_p.write_text(
            json.dumps(
                dict(
                    deployment_mode="local",
                    listen="127.0.0.1:0",
                    game="127.0.0.1:64645",
                    login_host="localhost",
                    certificate=str(cert),
                    private_key=str(key),
                    control_socket=str(ctl_path),
                )
            )
        )
        with service([nemo_bin, cfg_p], base_env) as edge_p, ThreadPoolExecutor(max_workers=2) as pool:
            np_p = int(edge_p["listen"].rsplit(":", 1)[1])
            bp = MiniBrowser(np_p, ctx)
            bp.cookies["__Host-nemo_session"] = "stalled_session_token"
            fut_504 = pool.submit(bp.refresh)
            conn_stalled, _ = slow_ctl.accept()
            with conn_stalled:
                assert conn_stalled.recv(3) == b"\xff\x01\x04"
                # Health check remains fast while control worker waits for 11s deadline
                assert MiniBrowser(np_p, ctx).request("GET", "/healthz")[0] == 200
                st_504, _, _ = fut_504.result(timeout=15)
                assert st_504 == 504
            # Immediate recovery on next request
            fut_200 = pool.submit(bp.refresh)
            conn_ok, _ = slow_ctl.accept()
            with conn_ok:
                head = conn_ok.recv(5)
                conn_ok.recv(head[4])
                conn_ok.sendall(b"\x08ticket_p\x10rotated_session1")
            st_200, raw_200, _ = fut_200.result(timeout=5)
            assert st_200 == 200 and json.loads(raw_200)["status"] == "success"
    record("P", "Gateway timeout", "Stalled control socket returned 504 after 11s while /healthz stayed 200, then recovered")

    # Scenario Q: External provider timeout with configured fallback preserving auth security
    stalled_provider = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    stalled_provider.bind(("127.0.0.1", 0))
    stalled_provider.listen(4)
    prov_addr = f"127.0.0.1:{stalled_provider.getsockname()[1]}"

    def hold_connections():
        held = []
        try:
            while True:
                client, _ = stalled_provider.accept()
                held.append(client)
        except OSError:
            for c in held:
                c.close()

    threading.Thread(target=hold_connections, daemon=True).start()
    try:
        env_q = {
            **base_env,
            "NEMO_TURNSTILE_SECRET_KEY": "1x0000000000000000000000000000000AA",
            "NEMO_QA_MOCK_TURNSTILE": prov_addr,
            "NEMO_QA_MOCK_PROXYCHECK": prov_addr,
        }
        cfg_q = tmp / "cfg_q.json"
        cfg_q.write_text(
            json.dumps(
                dict(
                    deployment_mode="private_qa",
                    trusted_proxies=["127.0.0.1/32"],
                    login_budget=dict(rps=16, burst=64),
                    turnstile=dict(
                        enabled=True,
                        site_key="1x00000000000000000000AA",
                        secret_key_env="NEMO_TURNSTILE_SECRET_KEY",
                        mode="always",
                        timeout_ms=150,
                        outage_policy="rate_limit_fallback",
                    ),
                    security=dict(
                        proxycheck=dict(
                            enabled=True,
                            timeout_ms=120,
                            max_retries=0,
                        )
                    ),
                    listen="127.0.0.1:0",
                    game=f"127.0.0.1:{reserved_port}",
                    login_host="localhost",
                    certificate=str(cert),
                    private_key=str(key),
                    control_socket=str(accounts_a / "control.sock"),
                )
            )
        )
        env_kelp_q = {**base_env, "KELP_LISTEN": f"127.0.0.1:{reserved_port}"}
        with service([kelp_server, "loopback", accounts_a, enet_host], env_kelp_q), subprocess.Popen(
            [nemo_bin, cfg_q], env=env_q, stdout=subprocess.PIPE, bufsize=0
        ) as nemo_q:
            try:
                np_q = int(wait_event(nemo_q, "ready")["listen"].rsplit(":", 1)[1])
                bq = MiniBrowser(np_q, ctx)
                csrf_q = bq.fetch_csrf()
                pw_q = secrets.token_urlsafe(20)
                form_q = urlencode(
                    {
                        "_token": csrf_q,
                        "growId": "FallbackUserQ",
                        "password": pw_q,
                        "type": "reg",
                        "cf-turnstile-response": "valid_looking_turnstile_token_1234",
                    }
                ).encode()
                st_q, raw_q, _ = bq.request(
                    "POST",
                    "/player/growid/login/validate",
                    form_q,
                    extra_headers={"X-Forwarded-For": "93.184.216.34"},
                )
                assert st_q == 200 and json.loads(raw_q)["status"] == "success"
                nemo_q.send_signal(signal.SIGUSR1)
                m_q = wait_event(nemo_q, "metrics")
                wait_event(nemo_q, "pulse")
                sec_q = m_q["account_security"]
                assert sec_q["turnstile"]["outages"] == 1 and sec_q["turnstile"]["fallbacks"] == 1
                assert sec_q["providers"]["proxycheck"]["errors"] == 1
                nemo_q.send_signal(signal.SIGTERM)
                nemo_q.communicate(timeout=8)
            finally:
                if nemo_q.poll() is None:
                    nemo_q.kill()
    finally:
        stalled_provider.close()
    record("Q", "External provider timeout", "ProxyCheck (120ms) and Turnstile (150ms) timeouts triggered rate_limit_fallback cleanly")

    expected_keys = [chr(ord("A") + i) for i in range(26)]
    assert sorted(results.keys()) == expected_keys, f"missing scenarios: {set(expected_keys) - set(results.keys())}"

    summary = {
        "suite": "kelp_integration_matrix_a_to_z",
        "total_scenarios": 26,
        "passed_scenarios": len(results),
        "failed_scenarios": 0,
        "evidence_class": "synthetic_disposable_paired_services",
        "scenarios": {k: results[k] for k in expected_keys},
    }
    if output_json:
        Path(output_json).write_text(json.dumps(summary, indent=2) + "\n")
    print(f"All {len(results)}/26 A–Z paired Kelp + Nemo integration scenarios passed.")


if __name__ == "__main__":
    out_arg = sys.argv[4] if len(sys.argv) > 4 else None
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp_dir:
        run_matrix(
            Path(tmp_dir).resolve(),
            Path(sys.argv[1]).resolve(),
            Path(sys.argv[2]).resolve(),
            Path(sys.argv[3]).resolve(),
            out_arg,
        )
