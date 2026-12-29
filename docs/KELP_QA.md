# Kelp 0.9 and Nemo

The Rust gateway uses control v1 over a private Unix socket. Kelp owns
account checks, bans, generation ordering and token expiry. Redeem a game
ticket once within two minutes. Never log request bodies, cookie headers,
login IDs, grant fields or game tickets.

## Browser contract

1. Fetch `/player/login/dashboard` and retain the form cookie and hidden
   `_token`. Use the same HTTPS origin for the form and logout.
2. After password login, refresh or remembered login, retain the new
   `Nemo-Logout-Id` response header for that login. A dashboard GET can
   recover the current ID. A stale tab must never substitute another ID.
3. POST `_token=FORM&_login=ID` in that order to `/player/logout` with
   `Content-Type: application/x-www-form-urlencoded`, the matching Origin
   and the browser cookie jar. Serialize sign-ins in a shared cookie jar.

| Kelp op 5 outcome | HTTP result | Client action |
| --- | --- | --- |
| 1 | 204 | Logout confirmed. Discard that ID. |
| 0 | 401 | Final stale or consumed target. Discard that ID. |
| Missing or invalid byte, unavailable socket or busy worker | 503 | Keep the same ID and jar for retry. |
| Control deadline | 504 | Keep the same ID and jar for retry. |

Both final replies expire the matching cookie pair. A repeat with an
already cleared jar and the same well-formed submission returns 204 without
calling Kelp. A mismatched or unknown handle or invalid proof returns 403.
Never retry a stale request against a newer login.

The host-only Secure, HttpOnly, SameSite=Strict cookies use the mandatory
`__Host-` path `/`. Session and logout cookie names have the same random
generation suffix. An older response can only delete the names it received.
The form cookie is browser-session scoped. The session cookie gets 900 seconds
per issuance. Operation 4 checks Kelp's original deadline even after rotation.
After expiry the user must sign in again.

The logout cookie contains a random handle valid for up to 86,400 seconds.
Only operation 5 uses its stored token. The bounded table holds 1,024 entries
per Nemo process. A restart or eviction loses the mapping. Active gameplay
can continue, but that handle can no longer end it. Use a single gateway
process for this QA deployment. Kelp restart may return 0 on a retry.

## Discovery

Keep Nemo's HTTPS listener on loopback. Set JSON `game` to Kelp's actual
IPv4 address and nonzero port. For local dynamic ports use the bound address
from Kelp's readiness event and leave `KELP_LISTEN` unset in Nemo. When
specified, `KELP_LISTEN` must match `game` exactly.

Private play requires Linux, an RFC 1918 address, port 1024 or higher and
matching `KELP_LISTEN` and `KELP_TUNNEL` settings in both processes. Nemo
checks the WireGuard interface type. Kelp verifies address ownership and
binds ingress. Keep HTTPS behind an authenticated private ingress with the
configured login authority. Never publish the control socket or forward
plaintext game traffic outside the tunnel.

## Reproduce the isolated tests

Run from the Nemo checkout with Rust, Python 3, a C compiler, Bash, OpenSSL,
ripgrep and curl with HTTP/2 and TLS 1.3. On macOS put Homebrew curl first
if the system curl lacks TLS 1.3. The paired runner generates temporary
accounts, certificates and synthetic items. Use a clean Kelp checkout
at `38b146ba595fb10a05ec361381d9799045cfc240` and set K to its path.
All generated Kelp build files below go into the Nemo target directory.

```bash
set -e
K="$(cd ../Kelp-next && pwd)"
T="$PWD/target/paired"
test "$(git -C "$K" rev-parse HEAD)" = 38b146ba595fb10a05ec361381d9799045cfc240
mkdir -p "$T"
(cd "$K" && bash tools/fetch_enet.sh "$T/enet" &&
  bash tools/build_transport.sh "$T/enet" "$T/transport" &&
  cargo build --locked --target-dir "$T")
cargo fetch --locked
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --locked
cargo build --frozen
bash tests/https.sh
python3 -B tests/native_control.py target/debug/nemo
python3 -B "$K/tools/nemo_accept_qa.py" "$T/debug/kelp-server" "$T/transport" target/debug/nemo --late
python3 -B tests/kelp_lifecycle.py "$K" "$T" target/debug/nemo
python3 -B tests/kelp_qa.py "$T" --protocol 228 --handoff --late-logout
cargo clippy --locked --all-targets --features qa-native-refresh -- -D warnings
cargo test --locked --features qa-native-refresh
cargo build --frozen --features qa-native-refresh
cp target/debug/nemo target/qa-nemo
cargo build --frozen
python3 -B tests/native_control.py target/qa-nemo --qa-native-refresh
python3 -B tests/native_logout.py "$T" target/qa-nemo
for protocol in 228 230; do
  for mode in direct handoff; do
    qa=(python3 -B tests/kelp_qa.py "$T" --protocol "$protocol")
    if [[ $mode == handoff ]]; then qa+=(--handoff); fi
    "${qa[@]}"
    ENET_QA_DROP_AFTER_SPAWN=1 "${qa[@]}" --observers
    "${qa[@]}" --native-resume --nemo target/qa-nemo
    "${qa[@]}" --resume-menu --nemo target/qa-nemo
  done
done
# On macOS 14+ with Swift 6 and WebKit
python3 -B tests/kelp_qa.py "$T" --protocol 230 --handoff --webkit --webkit-restart
```

The ordinary browser path uses the default build. The QA feature enables
the loopback native WebView redirect and bare dashboard logout. Kelp needs
`KELP_QA_NATIVE_RESUME=1` and synthetic `KELP_QA_ITEMS` for remembered
login. The runner supplies both for the native cases. It drives the stock
ENet pipe and passes the grant to operation 6 without the `K1.` prefix.

## Why the older paired suite hit 429

With the original delivery binary and tests at c976c2e the replay after
logout exhausted the per-IP login bucket. The shutdown metrics showed one
login IP drop and zero general request drops. The scripted browser jars
shared loopback, including intentionally rejected requests. The budget
allows a burst of 12 and refills at four per second. The runner schedules
the scripted POSTs against one monotonic clock across jars and isolates
WebKit admission state. It does not retry 429. The HTTPS burst regression
checks throttling and recovery independently. The observer scenario also
requires device exhaustion to return 429 across fresh forms.
