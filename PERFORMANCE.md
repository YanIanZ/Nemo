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

## 0.8.0-alpha release benchmark suite (2026-12-30)

Reproducible release suite: `python3 -B tests/bench_0_8.py RELEASE_NEMO KELP_TARGET > benchmarks/0.8.0-release.json`.
Raw report: `benchmarks/0.8.0-release.json` (binary SHA-256 `d80e7177bcf07dbf4a3e88721e6021139d9203c4cec2c46ad2477749c1622652`, 4,932,560 bytes, `[profile.release]` `lto = "thin"`, `codegen-units = 1`, `strip = "debuginfo"`).

### Methodology and timing separation

- **Application processing time**: captured directly inside Nemo via `SIGUSR1` `pulse` route histograms (`sum_us` and fixed microsecond buckets), excluding TCP/TLS handshake, kernel socket queues and client read loops.
- **Kelp IPC vs Argon2id password verification time**: isolated by comparing `POST /player/growid/login/validate` (control v1 op 3: Local IP DB check + Unix IPC + Kelp Argon2id verification) against `POST /player/growid/validate/checktoken` (control v1 op 4: Unix IPC token rotation without Argon2id) and `POST /player/logout` (op 5) against the same disposable Kelp 0.9 loopback server.
- **Origin vs in-memory cache delivery**: separated via `uncached_origin_content` (TLS upstream fetch + coalescing slot fill) vs `cached_origin_content` (`warm_keys` pre-warmed origin entry, verified 0 upstream requests) and `small_resource_delivery` (`/cache/sha256/` immutable slice).
- **Disk-backed large streaming**: 8 MiB `large_assets` bundle served in 16 KiB chunks while sampling resident set size (`ps -o rss=`) mid-stream to verify large resources are never buffered whole in RAM.
- **Admission integrity**: default Comfort `ShieldConfig` (`per_ip_rps = 60`, `per_ip_burst = 120`) and `device::Guard` (`12` auth/refresh checks per form per 60s, `60` per network) remained active and unmodified throughout all 14 workloads.

### Measured release results (loopback TLS 1.3, Darwin arm64)

| Resource metric | Measured (`0.8.0-alpha` release) |
|---|---:|
| Idle RSS (with 256 KiB `items.dat`, 4 KiB asset, warmed 16 KiB origin key, Local IP DB) | 5.81 MiB |
| RSS while streaming 8 MiB `large_assets` bundle | 7.16 MiB |
| Post-workload RSS after all 14 workloads | 8.97 MiB |
| Open file descriptors (idle -> post-workload) | 13 -> 13 |
| Total child CPU time across full 14-workload run | 1.7962 s |
| External security provider API calls | 0 |
| Timeout rate (including Kelp outage test) | 0.0% |

| Workload | Samples | Mean (ms) | p50 (ms) | p95 (ms) | p99 (ms) | p99.9 (ms) | Max (ms) | TTFB p95 (ms) | RPS / Throughput |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| TLS 1.3 handshake | 60 | 2.155 | 2.072 | 2.452 | 3.854 | — | 3.854 | — | — |
| HTTPS discovery (client loopback; server Pulse mean `3.9 µs`) | 1,000 | 0.202 | 0.182 | 0.324 | 0.640 | 1.349 | 4.326 | — | 4,930.37 RPS |
| Asset metadata (`HEAD` + `304 If-None-Match`) | 100 | 0.209 | 0.189 | 0.320 | 0.435 | — | 0.553 | — | 3,273.27 RPS |
| Small resource delivery (4 KiB `/cache/sha256/`, 100% hit) | 100 | 0.148 | 0.119 | 0.242 | 0.303 | — | 0.425 | 0.235 | 4,802.65 RPS (18.76 MiB/s) |
| `items.dat` download (256 KiB `/cache/gtps-v26-…`) | 40 | 0.522 | 0.487 | 0.804 | 1.046 | — | 1.046 | 0.406 | 1,306.97 RPS (326.74 MiB/s) |
| Large resource delivery (8 MiB disk-streamed `large_assets`) | 12 | 13.618 | 13.164 | 20.895 | 20.895 | — | 20.895 | 0.349 | 71.62 RPS (573.00 MiB/s) |
| Uncached origin content (16 KiB cold TLS upstream fetch) | 3 | 0.756 | 0.709 | 0.920 | 0.920 | — | 0.920 | — | — |
| Cached origin content (16 KiB warmed slot, 100% origin hit) | 50 | 0.306 | 0.258 | 0.608 | 0.791 | — | 0.791 | — | — |
| Login orchestration (Local IP DB + Kelp IPC + Argon2id; ~31.06 ms Argon2id delta) | 8 | 141.714 | 142.277 | 146.400 | 146.400 | — | 146.400 | — | — |
| Session refresh (Kelp IPC op 4 without Argon2id) | 8 | 111.178 | 111.216 | 112.603 | 112.603 | — | 112.603 | — | — |
| Logout (Kelp IPC op 5) | 8 | 108.934 | 108.036 | 112.908 | 112.908 | — | 112.908 | — | — |
| Concurrent login under 16 saturated 8 MiB downloads | 6 | 124.473 | 137.635 | 150.749 | 150.749 | — | 150.749 | — | — |
| Dependency unavailability (Kelp stopped -> 100% fail-safe `503`) | 10 | 0.155 | 0.137 | 0.278 | 0.278 | — | 0.278 | — | — |

### Separate engineering research targets (not claimed outside measured scope)

Per repository rules, engineering targets are tracked separately from local loopback measurements:

| Research target | Target value | Local `0.8.0-alpha` loopback observation | Remaining external qualification gate |
|---|---:|---:|---|
| Idle RSS (excluding configured asset cache) | `< 32 MiB` | `5.81 MiB` | Repeat on Linux production host profile |
| Discovery processing p95 / p99 | `< 2 ms` / `< 5 ms` | `0.324 ms` / `0.640 ms` (Pulse mean `3.9 µs`) | Repeat under multi-client network load |
| Cached metadata p95 | `< 1 ms` | `0.320 ms` | Repeat over non-loopback TLS |
| Cached asset origin TTFB p95 | `< 10 ms` | `0.235 ms`–`0.406 ms` | Repeat behind reverse proxy / Cloudflare edge |
| Repeated-content CDN edge cache hit ratio | `>= 95%` | Origin hit ratio `100%` locally | Requires external Cloudflare CDN edge verification |
| Progressive concurrent HTTPS connections | `100 -> 500 -> 1,000 -> 2,500 -> 5,000` | Verified locally at bounded QA caps | Execute progressive stages on isolated multi-IP QA infra (`docs/QUALIFICATION_0_9_1.md`) |
