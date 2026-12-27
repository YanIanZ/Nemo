"""Run HTTPS registration, login, and ENet ticket redemption against local QA."""
import argparse
import json
import re
import secrets
import ssl
import subprocess
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPSHandler, ProxyHandler, build_opener


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url")
    parser.add_argument("certificate")
    parser.add_argument("client")
    parser.add_argument("udp_port")
    args = parser.parse_args()
    if urlsplit(args.url).scheme != "https":
        parser.error("Nemo URL must use HTTPS")
    context = ssl.create_default_context(cafile=args.certificate)
    http = build_opener(ProxyHandler({}), HTTPSHandler(context=context))
    endpoint = args.url.rstrip("/")
    with http.open(endpoint + "/player/login/dashboard", timeout=8) as response:
        page = response.read()
    match = re.search(rb'name="_token" value="([a-zA-Z0-9]+)"', page)
    if not match:
        raise RuntimeError("dashboard form token missing")
    token = match[1].decode()
    username = "Qa" + secrets.token_hex(6)
    password = secrets.token_urlsafe(24)

    def submit(action, secret, form_token):
        body = urlencode(dict(type=action, growId=username, password=secret, _token=form_token))
        with http.open(endpoint + "/player/growid/login/validate", body.encode(), timeout=8) as response:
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
        subprocess.run(argv, input=ticket, check=True, timeout=7)

    denied("reg", password, "invalid", 403)
    ticket = submit("reg", password, token)
    if password.encode() in ticket:
        raise RuntimeError("credential appeared in the ticket")
    redeem(ticket)
    redeem(ticket, deny=True)
    denied("log", "invalid-password", token, 401)
    redeem(submit("log", password, token))
    print("HTTPS registration, login, credential rejection, and ENet ticket replay regression passed")


if __name__ == "__main__":
    main()
