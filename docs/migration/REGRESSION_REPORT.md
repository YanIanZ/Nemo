# Gateway qualification, 2026-12-30

Local macOS evidence for Nemo 0.9.1-beta gateway commit `3ae041c02678700b154fd892f7e1e38d341f3986`, QA commit `6d1a6c1f6bd41e0f92adc0ed55d7caf61aeaaf62`. Comfort core and security 1.7.0-dev.1 at `30e76a976ec46aeb031f3b5ce0efb44585a8f4ff`. The generation 1.6 dependency in Kelp runs in a separate process.

| Local check | Passed | Failed | Skipped |
|---|---:|---:|---:|
| Rust tests, default | 57 | 0 | 0 |
| Rust tests, qa-native-refresh | 57 | 0 | 0 |
| Python unit and contract tests | 10 | 0 | 0 |
| Preflight checks with Kelp | 12 | 0 | 0 |
| A–Z on Kelp-next 11b3ed0 | 26 | 0 | 0 |
| A–Z on public Kelp main 7b92bf4 | 26 | 0 | 0 |
| N1–N5, real elapsed time | 5 | 0 | 0 |
| N6 direct and handoff configurations | 16 | 0 | 0 |
| macOS WebKit plus restart | 1 | 0 | 0 |

The two Rust runs share cases. The A–Z runs exercise the same scenarios against different Kelp versions. Do not add the counts as unique tests. The custom registry binary, delivery and signed-release workflows stayed gated. GitHub Actions, live Cloudflare, live ProxyCheck, stock-client visual play, WireGuard deployment, and long multi-IP soak remain outside this evidence.

## Build and reproducibility

Formatting, strict Clippy in both configurations, locked builds and frozen builds passed. A new Cargo Git cache with the local Comfort checkout resolved the exact SHA. A clean archive of the QA commit built frozen and passed the default Rust and Python suites using the prefetched dependencies. No other repository was modified. The canonical remote needs the Comfort commit before fresh hosted CI can run.

## Authentication and service failures

- The final 8,192-handle build passed N1 late logout after 16 minutes of gameplay, N2 browser isolation, N3 error and retry around Kelp restart, N4 repeated logout and N5 expired refresh. The separate protocol 228 handoff run also denied the unused ticket after two minutes and passed late logout.
- N6 covers protocol 228 and 230, direct and handoff login, ordinary admission, dropped observer packets, remembered world entry and remembered menu entry. WebKit registration and restart were checked at protocol 230 with handoff.
- A–Z covers both startup orders, account creation, login, generic rejection, ban, a 121-second unused ticket, proof of replay denial, idempotent and delayed logout, generation replacement, reconnect, three restart orders, control and provider timeouts, cold and warm cache, catalog mismatch, resumed transfer, maintenance, missing backing file, throttling, simultaneous sessions and overload recovery. W simulates loss of a backing asset. Account database corruption was not induced. J simulates cookie removal. The independent late runner measures real time.
- Standalone HTTPS, native control in both feature configurations, byte ranges, streams, pulse, origin, acceleration, reliability, native logout and Kelp lifecycle scripts passed. Logout-only and unknown ACK retry, timeouts, unsupported grants, simultaneous requests, rotation and stale deletion are covered. The 5,000-record test exercises an in-memory handle map only.
- Provider tests used local fixtures. mTLS and proxy attribution were tested locally. No signed third-party payload, paid request, proprietary item file or production account was used.

## Issues found during qualification

The original paired harness had already separated WebKit and script counters. In the extended matrix prior wrong-password and ban cases accumulated in the shared subnet budget. The isolated gateway in X retains the original thresholds and requires four 401 responses followed by 429 and eventual successful authentication. Y uses four control slots with pre-created users to avoid the single-worker 503. Z still requires real overload rejection and recovery. Earlier ENet fixture failures exposed a port-format error, premature operator activation and additional Kelp menu packets. The client now checks allowed packet types and still requires the expected menu and map.

Intermediate runs encountered a TLS reload test timeout under load, test-only constructor arity errors and macOS SIGKILL after overwriting a copied executable. The final run used newly created binary paths and passed. Timed transport errors in burst measurements remain in the [benchmark report](../performance/BENCHMARKS.md).

## External follow-up

Kelp owns actual redemption and expiration counters. Add aggregate telemetry there if actual consumption measurements are required. No Kelp code change was needed for paired login or logout. Keep the [future storage work](../future/COMFORT_1_7_MIGRATION.md) separate. See [reproduction commands](../qa/KELP_INTEGRATION.md).
