# Nemo

Nemo is a Rust rewrite and upgrade of Wureta HTTPS built with
[Comfort Framework](https://github.com/YanIanZ/Comfort). It handles HTTPS
discovery and login for Kelp QA.

Nemo uses [A2NC 1.0](LICENSE), a custom source-available license that adds
restrictions on Claude usage to the Apache License 2.0 terms.

## Rust gateway

Build with `cargo build --locked` and use the [Rust configuration](#rust-foundation).
The listener is loopback-only. TLS 1.2 and 1.3 negotiate HTTP/2 or HTTP/1.1.
See [saved login diagnostics](docs/SAVED_LOGIN.md) and [recovery](docs/RECOVERY.md).

## Python QA reference

Nemo serves HTTPS discovery for local Kelp QA. It accepts POST requests at
`/growtopia/server_data.php` and advertises the loopback UDP endpoint supplied
at launch. Nemo and Kelp run as separate processes. The reference uses the Python 3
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
socket. The HTTPS response delivers the short-lived Kelp ticket. Rust rotates the HTTPS cookie on saved login. The Python reference requires fresh login. See the macOS QA evidence below. The legacy response format includes an encoded reusable password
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

## Rust operations

Add an optional lowercase SNI map to the JSON, for example
`"sni":{"nemo.test":{"certificate":"/qa/test.pem","private_key":"/qa/test.key"}}`.
Keep keys private (0600). On Unix replace PEM files at their configured
paths and send `kill -HUP PID`. Check the tls_reload JSON event for ok=true.
Failure retains the previous set. Restart to change paths or domain names.
SIGINT or SIGTERM stops admission and drains HTTP work. Shutdown emits local
Sentinel metrics, including the earliest remaining certificate lifetime sampled
at load. No HTTP metrics endpoint is exposed.

For disposable Unix integration run `python3 -B tests/kelp_qa.py ../Kelp/target`
after building Nemo and the local Kelp QA server, enet_host and enet_client.
This launches both services on ephemeral loopback ports with a synthetic
six-byte catalog, verifies discovery and runs the saved-world regression.
It exercises packet delivery only. No stock client or player database is used.

## Local cache

The optional JSON field `"cache":{"gtps-item-dat/123.dat":"/qa/public/items.dat"}`
publishes a startup snapshot at `/cache/gtps-item-dat/123.dat` and the legacy
aliases `/cache/gtps-v26-123/items.dat` and `/cache/gtps-v26-123/game/items.dat`.
List only intentionally distributable files in trusted directories. Keys use
ASCII letters, digits, hyphen, underscore, dot and slash without hidden or
empty components. Files are limited to 4 MiB each and 16 MiB combined.
Changes require restart. GET supports If-None-Match. Unlisted misses return 404 locally.

### Browser and protocol QA

On macOS run `python3 -B tests/kelp_qa.py ../Kelp/target --protocol 230 --webkit`
and repeat with 228. The Swift 6 probe uses a nonpersistent WKWebView and
pins the ephemeral localhost leaf only in that view. It passes tickets to the
independent world client over stdin. This does not change system trust.

The Rust dashboard requires cookies. Keep the secure host-only form cookie
with its matching hidden field. Use the advertised login authority for player
routes. A supplied credential POST Origin must match that HTTPS authority.

### Optional QA HTTPS origin

With no origin, every manifest miss stays local. To fetch selected misses,
configure a separate trusted loopback service with a localhost certificate.

```json
"cache_origin": {
  "address": "127.0.0.1:9443",
  "ca": "/qa/origin-ca.pem",
  "keys": ["tiles/example.bin"]
}
```

Use at most four distinct keys outside the local manifest. Hyper sends a new
GET to /cache/KEY with localhost SNI and Host. Comfort verifies the certificate
with its standard roots plus the configured CA. Use explicit Content-Length
or chunked framing and no content encoding. No redirects, query strings,
client cookies or authorization forwarding. Two simultaneous fetches maximum,
one per key. Up to 16 callers share cache lookups with a two-second lock deadline. Busy returns 503, timeout 504 after two seconds and invalid
responses 502. Each slot holds at most 4 MiB of content for 60 seconds or a
404 for five seconds. Run `python3 -B tests/origin_qa.py`.

GET /healthz reports only Nemo readiness. On Unix, `kill -USR1 PID` emits
one metrics event on stdout. handler_counts are disjoint completion counts
for ≤1, ≤10, ≤100, ≤1000 and >1000 ms, excluding response transmission.
No credentials or arbitrary route labels are included. Shutdown emits a final
sample. The HTTPS script runs a local smoke load and tests graceful drain.

### Configuration preflight and discovery

Run `nemo --check-config CONFIG.json` to validate local inputs without binding
a port, connecting to Kelp or contacting an origin. It does not test client
trust or service reachability. For a loopback TCP forwarder, set
`"login_port":443` to advertise the external port and enforce its matching Host.
Without this setting the actual listener port is advertised.

Optional discovery fields, with defaults omitted from the wire:

```json
"discovery": {
  "require_client_ua": true,
  "maintenance": "QA maintenance",
  "beta_servers": {"beta": "127.0.0.1:64646"}
}
```

The optional filter requires a single User-Agent containing UbiServices or
Growtopia. This is a compatibility filter only. Up to four named IPv4
loopback targets reuse the same login authority. The maintenance message is
a single record of at most 256 bytes.

See [macOS client QA](docs/CLIENT_QA.md) for the 5.63 check, KELP world
selection and the read-only tilesheet preflight. No client assets are included.

### Two-client QA

Use matching Kelp server, host and client binaries from Kelp 5efd553 or
a compatible build. From that repository build with cargo build --locked and
tools/build_transport.sh as documented in its docs/LISTENER.md. From Nemo run

```sh
python3 -B tests/kelp_qa.py ../Kelp/target --protocol 230 --observers
```

The first client joins KELP. The second joins START, the alias for KELP.
The test checks local and remote spawn, movement with server-assigned IDs,
and removal. The prior single-client mode remains available without the flag.

Add `--trace-auth` to the disposable QA command to record up to 100
authentication events. Each includes endpoint class, method, status, elapsed
milliseconds and cookie presence flags. Form contents and cookie values are
excluded. The HTTPS suite includes a stalled socket, worker contention,
recovery and delayed two-operation registration.

### Kelp control v1

Use Kelp 5efd553 or a compatible v1 build. Nemo prefixes requests with
`ff 01` and never retries with an older version. POST `/player/logout`
requires the configured HTTPS Origin, session and form cookies and exactly
`_token=<form token>` as a URL-encoded form. It requests account-wide
revocation. Only 204 acknowledges success. If control fails, sign in again
and treat remote revocation as uncertain. The WebView has no logout button yet.

### Local smoke measurements

Run `python3 -B tests/bench_loopback.py target/release/nemo` after a release
build. Each scenario starts a disposable gateway. Four concurrent HTTP/1.1
clients issue ten requests each. Throughput includes connection setup and
errors. Connect times include TCP and TLS. CPU covers the child lifetime.
Peak RSS is the cumulative maximum across children in platform units.
The auth workload measures rejection and backpressure without Kelp.
Do not extrapolate from these samples to production or legacy performance.

### Automatic Kelp catalog

Set `"items_dat": "/qa/public/items.dat"` in Nemo's JSON config and
`KELP_QA_ITEMS=/qa/public/items.dat` in Kelp. Set Kelp's
`KELP_QA_CDN_HOST` to Nemo's TLS hostname. Restart both for each catalog.
Nemo computes the numeric Kelp checksum at startup and publishes all three
paths described above. Avoid a duplicate explicit cache or origin key.
This dedicated snapshot accepts 6 bytes through 8 MiB and counts toward
the 16 MiB total. Use only files you have permission to distribute.

The dashboard accepts 3–20 ASCII letters or digits. Kelp keeps registered
capitalization and treats case variants as the same account.

## Internal delivery preview

Start with [the audit](docs/DELIVERY_AUDIT.md), [item authoring and compilation](ITEM_REGISTRY.md),
[CDN](CDN.md), [delta updates](DELTA.md), [Kelp synchronization](KELP_INTEGRATION.md),
[staging](DEPLOYMENT.md) and [measurements](PERFORMANCE.md).
Custom NEMO v1 clients opt in separately. Native catalogs remain opaque.
The internal Comfort branch is pinned by revision. Do not publish its contents.

Use Rust with File::try_lock support, authorized Git access and a Unix host.
Use Python with OpenSSL TLS 1.3, curl with HTTP/2, OpenSSL CLI and ripgrep.
Run from this workspace with an explicit target directory.

```sh
export CARGO_TARGET_DIR="$PWD/target"
cargo build --locked --bins --example sync
cargo test --locked --all-features
cargo clippy --locked --all-features --all-targets -- -D warnings
D=$CARGO_TARGET_DIR/debug
python3 -B tests/delivery.py "$D"
for t in range pulse stream origin_qa; do python3 -B "tests/$t.py" "$D/nemo"; done
bash tests/https.sh "$D/nemo"
```

The local admin API is the nemo-registry binary. The HTTPS server never
needs a signing key. Keep staging and production stores separate.
