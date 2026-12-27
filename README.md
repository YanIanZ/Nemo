# Nemo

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
