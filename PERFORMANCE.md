# Nemo delivery performance

## Pulse route metrics

On Unix, send `SIGUSR1` to the specific Nemo process you operate. Read
two newline-delimited JSON events from its stdout. The existing `metrics`
event comes first. It includes Comfort Sentinel, Shield and admission
counters. The next event is `pulse` with schema 1. No metrics port is opened.
Do not log headers, request bodies or URL values to identify a route.

Pulse augments the simulation-specific tick histogram in Comfort with
HTTP route timing. Its fixed route groups are health, discovery, dashboard,
login, refresh, logout, cache and other. Checktoken and its validation
redirect each count as one refresh request. Unrecognized paths and cache
keys cannot create labels. The hot path uses a monotonic timer and fixed
atomic counters. Collection allocates JSON only on signal.

Every group reports the following fields.

| Field | Meaning |
| --- | --- |
| `responses` | Completed route handlers, including HTTP errors |
| `sum_us` | Sum of elapsed handler times, each truncated to whole microseconds |
| `bins` | Counts in exclusive buckets with inclusive upper bounds from `bounds_us`, then one overflow bucket |
| `cancelled` | Started handlers dropped before returning a response, including outer timeouts |
| `http_4xx`, `http_5xx` | Completed responses in those two status classes |

For an interval, subtract the earlier buckets from the later buckets in
the same process lifetime. Sum the differences from the fastest bucket
until reaching at least 95% of interval responses for the p95 upper
bound. Overflow means above the last bound. No samples means no estimate.
Counters restart with the process. Concurrent updates can appear across
adjacent snapshots. Each reported response count comes from its own
bucket snapshot.

Cache outcomes count full responses (200), partial responses (206),
not modified (304), missing (404), unsatisfiable (416), rate limited (429),
unavailable (503) and other statuses. Cache 503 includes both download
lease saturation and any upstream unavailable responses.
`selected_bytes` sums selected full and partial body lengths before
streaming. It cannot establish delivery, origin hit rate or client receipt.
Rejections before route dispatch, TCP and TLS
setup, final body writes and network transit are outside these timings.
Use the existing admission and transport counters alongside Pulse.

## Verification

Run in this repository with the pinned dependencies available locally.

```sh
cargo build --locked --offline
cargo test --locked --offline
cargo clippy --locked --offline --all-targets -- -D warnings
python3 -B tests/pulse.py target/debug/nemo
```

The test starts its own TLS child, sends only loopback requests, verifies
status classes, byte ranges and cache counters, and checks that three
snapshots accumulate counts without reflecting private fixture values.
The Rust tests cover upper-bound equality, overflow and cancellation.

## Measurements

[Loopback workload and results](benchmarks/LOAD.md) describes the recorded
binary and generator digests. Those measurements predate Pulse. They do
not measure instrumentation cost. To quantify overhead, compare builds
with identical settings, admission budgets, hardware, request mix and
repetition counts. Record successful completions separately from all
offered jobs and admission drops. No performance improvement or production
concurrency is inferred from these tests.

## Local measurements on 2026-12-29

Apple M2, 16 GiB, Darwin arm64, Rust 1.99.0 debug QA, loopback TLS.
See benchmarks/before.jsonl and after.jsonl from tests/bench_loopback.py.
Each path used four connections and ten sequential requests per connection.
HTTP timing excludes initial TLS. The p99 of 40 samples is the maximum.
The cache hit used 4 KiB. Latencies in milliseconds follow.

| Path | Earlier p99 | Delivery p99 |
|---|---:|---:|
| Health | 2.377 | 1.589 |
| Cache hit | 1.012 | 0.723 |
| Cache miss | 0.643 | 0.950 |
| Origin unavailable | 4021.121 | 4007.336 |
| Login rejection | 11.685 | 20.978 |

Login rejection included 12 HTTP 503 and 28 HTTP 429 responses in both
runs with no control socket. Do not use these numbers for valid logins.

For actual authentication run
`python3 -B tests/mixed_login.py KELP_TARGET NEMO_BINARY` in earlier,
delivery, delivery, earlier order. The target needs debug/kelp-server and
transport/enet_host and enet_client. Each run starts new disposable stores,
registers a synthetic account and measures four sequential HTTPS logins per
condition, including TLS. Every issued ticket is redeemed over local ENet
outside the measured interval. The 16 paused readers each requested 4 MiB.
No sustained saturation or gameplay tick timing is inferred.

| Build SHA-256 prefix | Readers | Successful logins | Median ms | Max ms |
|---|---:|---:|---:|---:|
| 98de0 | 0 | 8 | 116.888 | 122.974 |
| 98de0 | 16 | 8 | 116.971 | 119.449 |
| 2b3a2 | 0 | 8 | 117.469 | 125.031 |
| 2b3a2 | 16 | 8 | 118.104 | 121.186 |

See benchmarks/login.jsonl for raw timings. These snapshots predate the
optional NMD1 startup path and SDK activation changes. The separately
recorded load-after.jsonl had 515 successes, 148 other HTTP responses and
17,537 IP admission drops out of 18,200 attempts. See benchmarks/LOAD.md
for the bounded workload. No 5,000 simultaneous connection result exists.
Keep admission limits intact during tuning. Investigate origin deadlines,
use separate approved test sources for capacity work, and repeat with
release builds and external traffic before setting latency objectives.
