# Nemo

Nemo is a Rust rewrite and upgrade of Wureta HTTPS built with
[Comfort Framework](https://github.com/YanIanZ/Comfort). It handles HTTPS
discovery and login for Kelp QA.

Nemo uses [A2NC 1.0](LICENSE), a custom source-available license that adds
restrictions on Claude usage to the Apache License 2.0 terms.

## Python reference implementation

Nemo serves HTTPS discovery for local Kelp QA. It accepts POST requests at
`/growtopia/server_data.php` and advertises the loopback UDP endpoint supplied
at launch. Nemo and Kelp run as separate processes. Nemo uses the Python 3
standard library and requires a TLS certificate and private key. With `--control-socket`, Nemo serves the QA login dashboard and forwards login
and registration to Kelp over its Unix socket.

```sh
python3 -B nemo.py --cert /path/to/discovery.crt --key /path/to/discovery.key \
  --udp-port 64645 --https-port 8443 --login-host localhost
```

Use a certificate that matches the discovery hostname. To verify locally, send a
POST with curl and pass the public certificate using `--cacert`. The response
should advertise the UDP port of your running Kelp QA instance.

## macOS client compatibility

For the existing Wureta local QA setup, the five discovery aliases
`growtopia1.com`, `growtopia2.com`, `www.growtopia1.com`,
`www.growtopia2.com`, and `beta.growtopiagame.com` resolve to loopback.
Check existing entries with `dscacheutil -q host -a name HOSTNAME` before
changing hosts. Stock-client discovery uses HTTPS port 443 and a certificate
trusted by the client.

The Wureta reference also serves a login dashboard, credential submission at
`/player/growid/login/validate`, and a checktoken route. Nemo serves
discovery and fresh-account authentication through the private Kelp control
socket. The HTTPS response delivers the short-lived Kelp ticket. Saved-token
refresh requires a fresh login. Official client interoperability remains open. The legacy response format includes an encoded reusable password
and is unsuitable for Kelp's UDP authentication.

## Rust foundation

The Rust executable uses Comfort's TLS manager and serves the discovery route.
Build with `cargo build --locked`, then launch `nemo CONFIG.json` with a QA
configuration such as:

```json
{
  "listen": "127.0.0.1:8443",
  "game": "127.0.0.1:64645",
  "login_host": "localhost",
  "certificate": "/path/to/discovery.crt",
  "private_key": "/path/to/discovery.key",
  "control_socket": "/path/to/kelp/accounts/control.sock"
}
```

Run `bash tests/https.sh /path/to/debug/nemo` for the TLS discovery regression.
The Rust login route uses the optional Kelp control socket. Run
`python3 -B tests/kelp_login.py https://localhost:8446 CERT ENET_CLIENT UDP_PORT`
against a local Kelp QA server and Rust Nemo instance to test registration, login,
credential rejection and single-use ticket redemption. Use a disposable account store.
See [release blockers](BLOCKERS.md) for the official client acceptance gate.

Nemo automatically saves an HTTPS-only browser session after login for up to
15 minutes while Kelp remains running. The game ticket can still be used only
once. On return, a WebView that retained the cookie attempts saved login
automatically. Run the integration script with `--saved-world` against
Kelp configured for native catalog and world QA to verify refresh rotation and
map delivery using the independent client.

## Kelp 0.9 integration

Use the Rust gateway for control v1. Redeem each game ticket within two
minutes. The saved session lasts 900 seconds and a separate logout handle
lasts up to 24 hours. See [browser logout, private discovery and the
paired QA commands](docs/KELP_QA.md).
