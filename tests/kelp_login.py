"""Run HTTPS registration, login, and ENet ticket redemption against local QA."""
import argparse
import json
import os
from http.cookiejar import CookieJar
import re
import secrets
import select
import ssl
import subprocess
import time
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPSHandler, HTTPCookieProcessor, ProxyHandler, Request, build_opener


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url")
    parser.add_argument("certificate")
    parser.add_argument("client")
    parser.add_argument("udp_port")
    parser.add_argument("--observers", action="store_true")
    parser.add_argument("--saved-world", action="store_true")
    args = parser.parse_args()
    if urlsplit(args.url).scheme != "https":
        parser.error("Nemo URL must use HTTPS")
    context = ssl.create_default_context(cafile=args.certificate)
    cookies = CookieJar()
    http = build_opener(ProxyHandler({}), HTTPSHandler(context=context), HTTPCookieProcessor(cookies))
    endpoint = args.url.rstrip("/")
    with http.open(endpoint + "/growtopia/server_data.php", b"", timeout=8) as response:
        records = response.read().decode("ascii").splitlines()
        assert records[-1] == "RTENDMARKERBS1001"
        discovery = dict(line.split("|", 1) for line in records[:-1])
        assert discovery["server"] == "127.0.0.1" and discovery["port"] == args.udp_port
        assert discovery["loginurl"] == urlsplit(endpoint).netloc
    device = secrets.token_hex(16)
    hardware = secrets.token_hex(16)
    dashboard = endpoint + "/player/login/dashboard"
    with http.open(dashboard, f"device_id|{device}\nhwid|{hardware}".encode(), timeout=8) as response:
        page = response.read()
    match = re.search(rb'name="_token" value="([a-zA-Z0-9]+)"', page)
    if not match:
        raise RuntimeError("dashboard form token missing")
    token = match[1].decode()
    username = "Qa" + secrets.token_hex(6)
    password = secrets.token_urlsafe(24)

    def submit(action, secret, form_token):
        fields = dict(type=action, growId=username if action == "reg" else username.swapcase(), password=secret, _token=form_token)
        body = urlencode(fields)
        with http.open(endpoint + "/player/growid/login/validate", body.encode(), timeout=30) as response:
            if response.headers.get_content_type() != "text/html":
                raise RuntimeError("unexpected login media type")
            return json.load(response)["token"].encode()

    def denied(action, secret, form_token, status):
        try:
            submit(action, secret, form_token)
        except HTTPError as error:
            if error.code == status:
                return
            raise
        raise RuntimeError("unexpected login success")

    def redeem(ticket, deny=False):
        argv = [args.client, args.udp_port]
        if deny:
            argv.append("deny")
        elif args.saved_world:
            argv.append("world")
        subprocess.run(argv, input=ticket, env=dict(os.environ, KELP_QA_EXPECT_NAME=username), check=True, timeout=22 if args.saved_world else 7)

    # Browser isolation. A valid token alone cannot exercise a different jar.
    isolated = build_opener(ProxyHandler({}), HTTPSHandler(context=context))
    form = urlencode(dict(type="log", growId=username, password=password, _token=token)).encode()
    for browser, headers in [(isolated, {}), (http, {"Origin": "https://other.test"}),
                             (http, {"Host": "other.test"})]:
        try:
            browser.open(Request(endpoint + "/player/growid/login/validate", form, headers), timeout=8)
        except HTTPError as error:
            assert error.code == 403
        else:
            raise RuntimeError("cross-browser submission accepted")
    denied("reg", password, "invalid", 403)
    ticket = submit("reg", password, token)
    if password.encode() in ticket:
        raise RuntimeError("credential appeared in the ticket")
    redeem(ticket)
    redeem(ticket, deny=True)
    denied("log", "invalid-password", token, 401)
    if args.saved_world:
        alias = Request(endpoint + "/player/growid/checktoken", b"refreshToken=fixture&clientData=fixture", method="POST")
        try:
            http.open(alias, timeout=8)
        except HTTPError as error:
            # urllib deliberately refuses to follow 307 for POST. Assert that
            # the client is asked to preserve its method and request body.
            assert error.code == 307
            assert error.headers["Location"] == "/player/growid/validate/checktoken"
        else:
            raise RuntimeError("missing POST checktoken redirect")
        redeem(submit("log", password, token))
        before, = [c for c in cookies if c.name == "__Host-nemo_session"]
        assert before.secure and before.has_nonstandard_attr("HttpOnly")
        with http.open(endpoint + "/player/login/dashboard", timeout=8) as response:
            page = response.read()
            assert b"Use saved login" in page and b"resume.requestSubmit" in page
            assert b"Remember me" not in page
        with http.open(endpoint + "/player/growid/validate/checktoken",
                       b"refreshToken=used-game-ticket&clientData=fixture", timeout=18) as response:
            new_ticket = json.load(response)["token"].encode()
        after, = [c for c in cookies if c.name == "__Host-nemo_session"]
        assert after.value != before.value
        redeem(new_ticket)
        stale = Request(endpoint + "/player/growid/validate/checktoken",
                        b"refreshToken=fixture&clientData=fixture",
                        {"Cookie": f"{before.name}={before.value}; __Host-nemo_form={token}"})
        without_jar = build_opener(ProxyHandler({}), HTTPSHandler(context=context))
        with without_jar.open(stale, timeout=8) as response:
            assert json.load(response)["status"] == "error"
            assert "Max-Age=0" in ",".join(response.headers.get_all("Set-Cookie"))
        expired_resume = Request(endpoint + "/player/growid/login/validate",
                                 urlencode(dict(type="resume", _token=token)).encode(),
                                 {"Cookie": f"{before.name}={before.value}; __Host-nemo_form={token}"})
        with without_jar.open(expired_resume, timeout=8) as response:
            page = response.read()
            assert b'name="password"' in page and b"Use saved login" not in page
            assert "Max-Age=0" in ",".join(response.headers.get_all("Set-Cookie"))
        with http.open(endpoint + "/player/growid/login/validate",
                       urlencode(dict(type="resume", _token=token)).encode(), timeout=18) as response:
            redeem(json.load(response)["token"].encode())
    else:
        redeem(submit("log", password, token))
    if args.saved_world:
        current, = [c for c in cookies if c.name == "__Host-nemo_session"]
        logout = endpoint + "/player/logout"
        proof = urlencode(dict(_token=token)).encode()
        for headers, body in [({}, proof), ({"Origin": endpoint}, b"_token=wrong")]:
            try:
                http.open(Request(logout, body, headers), timeout=8)
            except HTTPError as error:
                assert error.code == 403
            else:
                raise RuntimeError("unprotected logout")
        with http.open(Request(logout, proof, {"Origin": endpoint}), timeout=18) as response:
            assert response.status == 204
        assert not any(c.name == current.name for c in cookies)
        replay = Request(endpoint + "/player/growid/validate/checktoken", b"",
                         {"Cookie": f"{current.name}={current.value}"})
        with without_jar.open(replay, timeout=18) as response:
            assert json.load(response)["status"] == "error"
        print("Protected v1 logout and revoked session rejection passed")
    if args.observers:
        # Separate fresh accounts. Neither ticket is sent to the other client.
        tickets = []
        for _ in range(2):
            username = "Qa" + secrets.token_hex(6)
            tickets.append(submit("reg", secrets.token_urlsafe(24), token))
        with subprocess.Popen([args.client, args.udp_port, "observer"],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE) as first:
            try:
                first.stdin.write(tickets[0])
                first.stdin.close()
                assert select.select([first.stdout], [], [], 12)[0]
                if first.stdout.readline() != b"local\n":
                    raise RuntimeError("first player did not spawn")
                subprocess.run([args.client, args.udp_port, "entrant"], input=tickets[1],
                               check=True, timeout=18)
                if first.wait(timeout=6):
                    raise RuntimeError("observer did not see movement and removal")
            finally:
                if first.poll() is None:
                    first.kill()
        print("KELP and START mutual spawn, movement and removal passed")
        # Let the short Comfort Shield burst refill before checking the longer limit.
        time.sleep(1)
        # A new form and a forged forwarding header cannot reset either device counter.
        for key, value in (("device_id", device), ("hwid", hardware)):
            fresh = build_opener(ProxyHandler({}), HTTPSHandler(context=context),
                                 HTTPCookieProcessor(CookieJar()))
            with fresh.open(dashboard, urlencode({key: value.upper()}).encode(), timeout=8) as response:
                csrf = re.search(rb'name="_token" value="([a-zA-Z0-9]+)"', response.read())[1].decode()
            fields = dict(type="reg", growId="Qa" + secrets.token_hex(6),
                          password=secrets.token_urlsafe(24), _token=csrf)
            request = Request(endpoint + "/player/growid/login/validate", urlencode(fields).encode(),
                              {"X-Forwarded-For": "192.0.2.77"})
            try:
                fresh.open(request, timeout=12)
            except HTTPError as error:
                assert error.code == 429 and b"Too many attempts" in error.read()
            else:
                raise AssertionError("device registration budget bypassed")
        print("Device ID and HWID registration limits across new forms passed")
    print("HTTPS registration, login, credential rejection, and ENet ticket replay regression passed")


if __name__ == "__main__":
    main()
