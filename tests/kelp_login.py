"""Run HTTPS registration, login, and ENet ticket redemption against local QA."""
import argparse
import json
import os
from http.client import HTTPSConnection
from http.cookiejar import CookieJar
import re
import secrets
import select
import ssl
import subprocess
import time
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import BaseHandler, HTTPSHandler, HTTPCookieProcessor, ProxyHandler, Request, build_opener


class LoginBudget(BaseHandler):
    """One loopback IP across all cookie jars, including negative tests."""
    def __init__(self, rps):
        self.interval = 1 / rps
        self.next_request = 0

    def https_request(self, request):
        if request.get_method() == "POST" and request.selector.startswith("/player/"):
            self.reserve()
        return request

    def reserve(self):
        remaining = self.next_request - time.monotonic()
        if remaining > 0:
            time.sleep(remaining)
        self.next_request = time.monotonic() + self.interval


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url")
    parser.add_argument("certificate")
    parser.add_argument("client")
    parser.add_argument("udp_port")
    parser.add_argument("--observers", action="store_true")
    parser.add_argument("--saved-world", action="store_true")
    parser.add_argument("--late-logout", action="store_true", help="wait for the real 15 minute browser expiry")
    parser.add_argument("--native-resume", action="store_true")
    parser.add_argument("--resume-menu", action="store_true")
    args = parser.parse_args()
    if args.resume_menu:
        args.native_resume = True
    if urlsplit(args.url).scheme != "https":
        parser.error("Nemo URL must use HTTPS")
    context = ssl.create_default_context(cafile=args.certificate)
    budget = LoginBudget(4)

    def client_opener(*handlers):
        # Share the schedule, not cookies or urllib handler state.
        opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context), *handlers)
        opener.add_handler(budget)
        return opener

    cookies = CookieJar()
    http = client_opener(HTTPCookieProcessor(cookies))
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
    isolated = client_opener()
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
    if args.native_resume:
        import remembered

        def enter(game_ticket):
            return remembered.enter(args.client, args.udp_port, username, game_ticket, args.resume_menu)

        def reopen(name, grant, expected):
            fresh = client_opener(HTTPCookieProcessor(CookieJar()))
            fields = b"\ntankIDName|" + name.encode() + b"\ntankIDPass|" + grant + b"\n"
            with fresh.open(endpoint + "/player/login/dashboard", fields, timeout=12) as response:
                page = response.read()
                issued_id = response.headers.get("Nemo-Logout-Id")
                assert bool(issued_id) == expected
            assert (b"Use saved login" in page) == expected
            if expected:
                csrf = re.search(rb'name="_token" value="([a-zA-Z0-9]+)"', page)[1]
                data = urlencode(dict(type="resume", _token=csrf)).encode()
                with fresh.open(endpoint + "/player/growid/login/validate", data, timeout=12) as response:
                    assert response.headers["Nemo-Logout-Id"] not in (None, issued_id)
                    return json.load(response)["token"].encode()

        grant = enter(ticket)
        assert password.encode() not in grant and grant != ticket
        reopen("OtherTester", grant, False)
        fresh_ticket = reopen(username, grant, True)
        reopen(username, grant, False)
        next_grant = enter(fresh_ticket)
        assert next_grant != grant
        redeem(fresh_ticket, deny=True)
        last = submit("log", password, token)
        reopen(username, next_grant, False)
        # Stock macOS Logout leads to a bare dashboard POST with the previous
        # session cookie. Do not silently submit that cookie again.
        final_grant = enter(last)
        old, = [c for c in cookies if c.name.startswith("__Host-nemo_session-")]
        with_cookie = {"Origin": "null", "Sec-Fetch-Site": "none",
                       "Cookie": f"{old.name}={old.value}"}
        conn = HTTPSConnection(urlsplit(endpoint).netloc, context=context, timeout=10)
        try:
            budget.reserve()
            conn.request("POST", "/player/login/dashboard", b"rid|FixtureDevice0001", with_cookie)
            response = conn.getresponse()
            page = response.read()
            assert response.status == 200 and b'name="password"' in page
            assert b"Use saved login" not in page
            assert "Max-Age=0" in response.getheader("Set-Cookie")
        finally:
            conn.close()
        reopen(username, final_grant, False)
        stale = Request(endpoint + "/player/growid/validate/checktoken",
                        b"refreshToken=fixture&clientData=fixture",
                        {"Cookie": f"{old.name}={old.value}"})
        with isolated.open(stale, timeout=8) as response:
            assert json.load(response)["status"] == "error"
        print("Stock dashboard logout cleared the cookie and revoked browser and native grants")
        print("Native field exchange, replay rejection, rotation and password-login revocation passed")
        return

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
        # Keep the complete original request, as a delayed HTTP client would.
        with http.open(dashboard, timeout=8) as response:
            original_id = response.headers["Nemo-Logout-Id"]
            assert original_id
        original = Request(endpoint + "/player/logout",
                           urlencode(dict(_token=token, _login=original_id)).encode(),
                           {"Origin": endpoint, "Cookie": "; ".join(
                               f"{c.name}={c.value}" for c in cookies)})
        redeem(submit("log", password, token))
        try:
            isolated.open(original, timeout=18)
        except HTTPError as error:
            assert error.code == 401
            cleared = error.headers.get_all("Set-Cookie")
            deleted = {c.split("=")[0] for c in cleared}
            assert len(deleted) == 2 and deleted.isdisjoint(c.name for c in cookies)
            assert deleted == {c.split("=")[0] for c in original.get_header("Cookie").split("; ")
                               if not c.startswith("__Host-nemo_form=")}
            assert all("Max-Age=0" in c for c in cleared)
        else:
            raise AssertionError("Kelp accepted logout for a superseded login")
        before, = [c for c in cookies if c.name.startswith("__Host-nemo_session-")]
        old_cookies = "; ".join(f"{c.name}={c.value}" for c in cookies)
        assert before.secure and before.has_nonstandard_attr("HttpOnly")
        with http.open(endpoint + "/player/login/dashboard", timeout=8) as response:
            old_id = response.headers["Nemo-Logout-Id"]
            assert old_id
            page = response.read()
            assert b"Use saved login" in page and b"resume.requestSubmit" in page
            assert b"Remember me" not in page
        with http.open(endpoint + "/player/growid/validate/checktoken",
                       b"refreshToken=used-game-ticket&clientData=fixture", timeout=18) as response:
            new_ticket = json.load(response)["token"].encode()
        after, = [c for c in cookies if c.name.startswith("__Host-nemo_session-")]
        assert after.value != before.value
        redeem(new_ticket)
        stale = Request(endpoint + "/player/growid/validate/checktoken",
                        b"refreshToken=fixture&clientData=fixture",
                        {"Cookie": f"{before.name}={before.value}; __Host-nemo_form={token}"})
        without_jar = client_opener()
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
            login_id = response.headers["Nemo-Logout-Id"]
            assert login_id and login_id != old_id
            last_ticket = json.load(response)["token"].encode()
            if not args.late_logout:
                redeem(last_ticket)
    else:
        redeem(submit("log", password, token))
    if args.saved_world:
        current, = [c for c in cookies if c.name.startswith("__Host-nemo_session-")]
        logout = endpoint + "/player/logout"
        if args.late_logout:
            issued = time.monotonic()
            time.sleep(121)
            # Try the still-unused ticket before any logout can revoke it.
            redeem(last_ticket, deny=True)
            print("Unused login ticket denied after two minutes")
            time.sleep(max(0, issued + 902 - time.monotonic()))
            cookies.clear_expired_cookies()
            assert not any(c.name == current.name for c in cookies)
            with http.open(dashboard, timeout=8) as response:
                assert b"Use saved login" not in response.read()
                assert response.headers["Nemo-Logout-Id"] == login_id
            with http.open(endpoint + "/player/growid/validate/checktoken", b"", timeout=8) as response:
                assert json.load(response)["status"] == "error"
        proof = urlencode(dict(_token=token, _login=login_id)).encode()
        delayed = urlencode(dict(_token=token, _login=old_id)).encode()
        # A stale HTTP request carries the original cookie set. A stale tab
        # submits its original proof with the browser's current cookies.
        jar = "; ".join(f"{c.name}={c.value}" for c in cookies)
        for raw, body in [(old_cookies, delayed),
                          (jar + "; __Host-nemo_logout=duplicate", proof),
                          (jar + "; __Host-nemo_session=one; __Host-nemo_session=two", proof)]:
            try:
                without_jar.open(Request(logout, body, {"Origin": endpoint, "Cookie": raw}), timeout=8)
            except HTTPError as error:
                assert error.code == 403 and not error.headers.get_all("Set-Cookie")
            else:
                raise AssertionError("stale or ambiguous logout accepted")
        for headers, body in [({}, proof), ({"Origin": endpoint}, b"_token=wrong"),
                              ({"Origin": endpoint}, delayed)]:
            try:
                http.open(Request(logout, body, headers), timeout=8)
            except HTTPError as error:
                assert error.code == 403
            else:
                raise RuntimeError("unprotected logout")
        with http.open(Request(logout, proof, {"Origin": endpoint}), timeout=18) as response:
            assert response.status == 204
        assert not any(c.name.startswith(("__Host-nemo_session-", "__Host-nemo_logout-")) for c in cookies)
        with http.open(Request(logout, proof, {"Origin": endpoint}), timeout=8) as response:
            assert response.status == 204 and not response.headers.get_all("Set-Cookie")
        replay = Request(endpoint + "/player/growid/validate/checktoken", b"",
                         {"Cookie": f"{current.name}={current.value}"})
        with without_jar.open(replay, timeout=18) as response:
            assert json.load(response)["status"] == "error"
        print("Protected v1 logout and revoked session rejection passed")
    if args.observers:
        # Separate fresh accounts. Neither ticket is sent to the other client.
        tickets = []
        for index in range(2):
            username = "Qa" + secrets.token_hex(6)
            tickets.append(submit("reg", secrets.token_urlsafe(24), token))
            if index == 0:
                with http.open(dashboard, timeout=8) as response:
                    first_id = response.headers["Nemo-Logout-Id"]
                    assert first_id
                first_jar = "; ".join(f"{c.name}={c.value}" for c in cookies)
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
        # A delayed tab in the shared browser must not select the second
        # account. A separate client retaining the first jar can end only it.
        logout = endpoint + "/player/logout"
        first_proof = urlencode(dict(_token=token, _login=first_id)).encode()
        try:
            http.open(Request(logout, first_proof, {"Origin": endpoint}), timeout=8)
        except HTTPError as error:
            assert error.code == 403 and not error.headers.get_all("Set-Cookie")
        else:
            raise AssertionError("old tab selected a different account")
        old_request = Request(logout, first_proof, {"Origin": endpoint, "Cookie": first_jar})
        with isolated.open(old_request, timeout=18) as response:
            assert response.status == 204
        with http.open(endpoint + "/player/growid/validate/checktoken", b"", timeout=18) as response:
            assert json.load(response)["status"] == "success"
        print("Delayed first-account logout left the second account usable")
        # A new form and a forged forwarding header cannot reset either device counter.
        for key, value in (("device_id", device), ("hwid", hardware)):
            fresh = client_opener(HTTPCookieProcessor(CookieJar()))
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
