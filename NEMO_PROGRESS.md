# Nemo 0.1.0-dev

## Audit and implementation order

Baseline 931c3db. Comfort main 1792ba9 matches Cargo.lock. Legacy main
5b338ca supersedes the older migration notes. No player store is an input.

1. Bound ingress. src/main.rs limits tasks but accepts every peer before TLS.
   Use Shield connection admission and independent request and login buckets.
   Test burst rejection, recovery and separation. Export Sentinel totals locally.
2. Stage the complete TLS resolver before changing active identities. Verify
   default and SNI handshakes after rotation and rollback. Bound HTTP/1 reuse
   by time and count. Exercise termination with active work.
3. Tighten src/auth.rs reply framing and isolate control socket work. Run
   tests/kelp_login.py against disposable Kelp, including replay denial.
4. Validate safe cache reads and conditional requests before considering upstream
   access. Keep the official WebView and rendered-world gates separate.

The Python reference uses op 2 and fresh login. Rust already uses ops 3/4,
a rotating cookie and dashboard auto-resume. Preserve Rust behavior.

## Local checks

Shield burst/refill and overload recovery tests passed. tests/https.sh passed
for discovery, SNI, redirect, oversized form, 16-request reuse, failed batch
rollback, successful two-identity rotation and SIGTERM. Clippy passed with
warnings denied. Rotation uses the original config paths.

## Kelp contract

tests/kelp_qa.py ../Kelp/target passed with local binaries (checkout ffcd159
with local edits, not a clean revision guarantee). Verified discovery, denial,
registration, login, ticket replay rejection, rotating refresh, stale-cookie
recovery and independent ENet world mode through map and OnSpawn. Synthetic
catalog only. No stock client, playable rendering or multiplayer claim.

## Local cache and review sequence

Final local checks passed with cargo fmt --check, cargo test --locked (4),
cargo build --locked, cargo clippy --locked --all-targets -- -D warnings,
bash tests/https.sh (including alias GET, weak ETag 304 and unlisted 404)
and python3 -B tests/kelp_qa.py ../Kelp/target.

Review each branch against its predecessor in this order. No remote PRs yet.

1. main → dev/comfort-admission
2. dev/comfort-admission → dev/tls-lifecycle
3. dev/tls-lifecycle → dev/kelp-contract
4. dev/kelp-contract → dev/local-cache

Development remains 0.1.0-dev. No release boundary declared. At this checkpoint the next planned test was
stock-client WebView behavior with a trusted QA identity and protocol confirmation.

5. dev/local-cache → dev/browser-boundary. Both 228 and 230 passed the macOS
   WKWebView registration and automatic saved login test through independent
   ENet map and spawn. Cross-browser token, wrong Origin and wrong Host denied.
   Kelp tools/listener_qa.py separately passed concurrent movement and restart.
   Installed application metadata reads 5.63. No official client was exercised.

6. dev/browser-boundary → dev/cache-origin. Local HTTPS origin QA passed positive and negative hits, query and header isolation, redirect rejection, timeout and subsequent recovery.

7. dev/cache-origin → dev/operations. Local smoke test passed 80 health responses with 8 workers, login rate recovery, SIGUSR1 counts and SIGTERM during a partially sent discovery body. No throughput guarantee.

8. dev/operations → dev/discovery-profiles. Seven Rust tests passed, including optional UA filtering, record injection rejection and advertised port selection. Preflight validates files before bind.

9. dev/discovery-profiles → dev/client-qa. Supersedes the earlier synthetic-only
   evidence. [5.63 client report](docs/CLIENT_QA.md) covers official login,
   protocol 230, saved cookie, world rendering, local texture recovery and
   a concurrent independent ENet client. No player import. The stock run used
   1f74530. The follow-up corrects cookie tracing and adds cache diagnostics.

## Verification at client QA checkpoint

Eight Rust tests and one Python cache test passed, along with fmt, Clippy
with warnings denied, locked build, HTTPS and operations, loopback origin,
and separate WebKit plus ENet runs with 230 and 228. One earlier rerun failed
during login. The failure did not recur in two subsequent paired runs or in
the independent client against the active stock-client instance. Cause unknown.
No release or upstream changes. Review outstanding gates in BLOCKERS.md.

10. dev/client-qa → dev/kelp-regression. Kelp dev/nemo-world-qa commits
    42715c1 and d98f538 provide the START alias, explicit invalid-join response
    and bounded observer notifications. On a clean staged export of Kelp,
    21 Rust tests passed, one ignored. The external listener regression passed
    concurrent movement, login, restart and shutdown. Nemo --observers passed
    on protocols 228 and 230. Tests observed remote spawn in both directions,
    one authoritative movement and departure. Stock rendering of a second
    avatar remains unverified. Existing Kelp working edits were excluded.

11. dev/kelp-regression → dev/auth-tracing. A fresh local integration run
    reproduced HTTP 408 on the old shared five-second budget. The exact cause
    of the earlier historical failure is unknown. Separated upload and Kelp
    operation timeouts and captured fixed-label timing on all auth outcomes.
    Verified 403 origin, 503 busy, 408 slow upload, 504 stalled backend,
    subsequent recovery and successful 5.4-second registration with no retry.
    Final checks passed Rust (8), Python cache (1), Clippy, fmt, HTTPS,
    operations, origin and paired WebKit/ENet runs for 230 and 228. Checks
    launched isolated services. The pre-existing supervised port 443 process
    was not restarted for these changes.
