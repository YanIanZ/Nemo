# Current security boundary

The Rust listener accepts loopback only, validates TLS key file modes on Unix,
caps concurrent connection tasks at 64, applies a three-second handshake
deadline and five-second header and body deadlines, and bounds discovery bodies to 4096
bytes. The executable emits lifecycle events without request data.

The Python QA login path and Rust discovery path are local test tools. A public
listener requires gateway authorization, rate limiting, trusted proxy policy,
private diagnostics, dependency audit and independent review. Kelp must issue
opaque one-use tickets. Reusable passwords have no place in game packets.

TCP admission uses the peer. HTTP admission ignores forwarding headers
from untrusted peers. A trusted peer may supply a single X-Forwarded-For
header. Malformed chains, repeated headers and Forwarded from that peer
return HTTP 400 before Shield and device accounting.
Three separate Shield engines bound connection attempts, all parsed requests
and credential/refresh POSTs. The latter allows 4 per second per IP with
burst 12. Local clients share these budgets. Rate denial closes the connection.
These are QA defaults without volumetric DDoS test evidence.


One authentication transaction can hold the Kelp permit at a time. Each
socket operation is bounded to 11 seconds. A timeout releases the permit
and returns 504. A client body timeout returns 408. Registration is never
retried automatically. Check account state before retrying a failed sign-up.

## Temporary device and network budgets

Comfort Shield still runs first. The gateway uses the resolved IP from the
trusted proxy policy. Its longer windows group IPv4 by address and IPv6
by /64. IPv4-mapped addresses share their IPv4 budget.

| Valid submissions | Per network | Per form or reported identifier within that network |
|---|---:|---:|
| Registration, 10 minutes | 12 | 3 |
| Login and saved-session checks, 60 seconds | 60 | 12 |

Windows start at the first attempt, including successes. A valid request
may still be rejected by the shorter Shield budget. A new form does not
reset counters for matching device claims. Logout stays available under
the existing Shield rules. No device field is required for login.

The dashboard accepts optional device_id, deviceId and hwid claims from
raw lines, URL-encoded fields or clientData lines. The first four distinct
valid claims are considered. They can be absent, fabricated, shared or
changed. Never authorize, recover an account or permanently ban someone
based on these values. A network change starts separate counters.

The guard stores HMAC-SHA256 tags under a random process key. It does not
log identifiers or write them to the account database. Form associations
expire after ten minutes. Both tables have a 4096-entry cap. Sweeping is
lazy on activity. At capacity, new associations are skipped and requests
requiring new counters return 503. Process restart clears all state.
Review shared-network limits and client disclosure before public rollout.

## Internal Comfort QA

The internal build requires access to Comfort commit 418e75e. Keep the Git source and lockfile aligned. The branch name does not establish release status.

## Signed delivery boundary

Treat author directories, key parents, deployment pins and state.json as
trusted administrative inputs. Restrict writes to the publishing user.
Do not accept arbitrary author paths over HTTP. The CLI requires private
key file permissions and valid prior history. Ed25519 signs the exact
manifest bytes and SHA-256 authenticates the catalog and assets under that
manifest. TLS alone cannot decide which release is current. Pin the release
independently, including rollback. A compromised signer, writable history
or malicious administrator requires offline recovery and fresh approval.
The CLI has no online administrative endpoint or automatic key rotation.

Bounded reads, exact path namespaces and shared byte slices limit resource
use. Use a disk quota on replica and publication stores. Verify skipped or
failed updates, monitor Pulse counters and retain the previous trusted pin.
Inventory and trade permissions remain Kelp decisions. Scripts supplied
as metadata must never be executed. Upstream filtering and capacity are
required for volumetric attacks. Release approval requires a dependency
advisory scan and independent review of deployment changes.
