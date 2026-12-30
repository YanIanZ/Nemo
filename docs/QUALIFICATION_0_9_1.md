# `0.9.1-beta` Comprehensive Qualification Checklist & Soak Plan

## Comfort 1.7 local qualification

[Build prerequisites](COMFORT_INTEGRATION.md) and [QA commands](qa/KELP_INTEGRATION.md) cover the current default feature set. Keep custom publication disabled. GitHub runs formatting, locked and frozen builds, authentication and delivery tests and a separate A–Z job. The historical signed registry suite is gated by a manual workflow input. Hosted runs require upstream availability of the exact dependency revision.

This document consolidates the `0.9.1-beta` qualification package leading to `1.0.0`, separating **locally & CI verified items** from **isolated QA soak & owner-credential external gates**.

## 1. Automated Preflight Qualification (`tools/qualify_0_9_1.py`)

Run the consolidated preflight against the built binaries (and optional local Kelp 0.9 target):

```sh
D="${CARGO_TARGET_DIR:-target}/debug"
python3 -B tools/qualify_0_9_1.py --mode preflight --bin-dir "$D" --kelp-target /path/to/kelp/target
```

## 2. Qualification Checklist Matrix

| Qualification Requirement | Verification Suite / Evidence | Current Status |
|---|---|---|
| Authorized client discovery (`POST /growtopia/server_data.php`, UA filter, beta/maintenance records) | `tests/https.sh`, `src/discovery.rs` unit tests, `qualify_0_9_1.py` | **Locally verified, expanded CI pending** |
| HTTPS certificate compatibility (TLS 1.2 & 1.3, ALPN `h2` & `http/1.1`, SNI, atomic `SIGHUP` rotation, mTLS `origin_pull_ca`) | `tests/https.sh`, `src/tls.rs` unit tests, `tests/reliability.py` | **Locally verified, expanded CI pending** |
| Login, registration, credential rejection & single-use ticket replay resistance | `tests/kelp_qa.py`, `nemo_accept_qa.py` (N1–N2), `src/auth.rs` tests | **Locally verified, expanded CI pending** |
| Session refresh (900s rotating `__Host-nemo_session-<gen>`) & remembered login (`op 6`) | `tests/kelp_qa.py --native-resume --resume-menu`, `tests/native_logout.py` | **Locally verified, expanded CI pending** |
| Late browser logout (24h `__Host-nemo_logout-<gen>` after 16m gameplay & 2m ticket expiry) | `nemo_accept_qa.py --late`, `tests/kelp_qa.py --late-logout` (`YanIanZ/Nemo#1`) | **Locally verified, expanded CI pending** |
| Safe logout retry (`503`/`504` cookie retention) & generation isolation (N2–N3) | `src/logout.rs` unit tests, `nemo_accept_qa.py`, `tests/kelp_lifecycle.py` | **Locally verified, expanded CI pending** |
| Account restrictions, progressive account backoff & `/24`/`/64` spray defense | `src/identity.rs` & `src/device.rs` unit tests, `tests/native_logout.py` | **Locally verified, expanded CI pending** |
| Kelp world entry & two-player integration (`KELP` + `START`, protocols `228` & `230`, direct & handoff) | `tests/kelp_qa.py --observers` (16-combination matrix) | **Locally verified, expanded CI pending** *(Stock two-client visual avatar check pending)* |
| Authorized `items.dat` download, legacy `gtps-v26` aliases & ETag `304` | `tests/kelp_qa.py`, `qualify_0_9_1.py`, `tests/bench_0_8.py` | **Locally verified, expanded CI pending** |
| Custom content compatibility (Format 1 Ed25519 publish/verify, PNG checks, Kelp `nemo_contract_qa.py`) | `tests/delivery.py`, `tests/registry.rs`, `kelp/tools/nemo_contract_qa.py` | **Locally verified, expanded CI pending** |
| Content updates, `.br`/`.gz` sidecars, NMD1 deltas & `SIGHUP` cache invalidation | `tests/acceleration.py`, `tests/registry.rs`, `qualify_0_9_1.py` | **Locally verified, expanded CI pending** |
| Download interruption recovery (`Range` + `If-Range` `206`, `416`, 64 MiB disk streaming, 16-reader backpressure) | `tests/range.py`, `tests/stream.py`, `tests/acceleration.py` | **Locally verified, expanded CI pending** |
| Degraded-operation reliability (Kelp down `/readyz` `503`, truncated disk bundle `503`, corrupt store preflight block) | `tests/reliability.py`, `tests/bench_0_8.py` (`dependency_unavailability`) | **Locally verified, expanded CI pending** |
| Cloudflare proxy restoration, Turnstile verification & outage fallback | Unit & mock server tests in `src/cloudflare.rs`, `tests/reliability.py` | **Locally Verified** *(Live Cloudflare zone/Turnstile secret pending)* |
| Optional security provider (offline Local IP DB + ProxyCheck.io v3 coalescing, circuit breaker, quotas) | Unit & mock server tests in `src/intelligence.rs`, `src/risk.rs` | **Locally Verified** *(Live ProxyCheck key check pending)* |
| Controlled release baseline (`0.8.0-alpha` 14-workload suite) | `tests/bench_0_8.py` -> `benchmarks/0.8.0-release.json` | **Locally Verified** |
| Progressive concurrency (`100 -> 500 -> 1000 -> 2500 -> 5000`) & extended soak (`30m`–`24h`) | `tools/qualify_0_9_1.py --mode soak` on isolated QA network | **Harness Verified / Multi-Host Execution Pending** |
| Independent security review | Final pre-`1.0.0` audit of `0.9.1-beta` candidate | **Pending Pre-`1.0.0`** |

## 3. Progressive Concurrency Qualification Protocol (`100 -> 5,000`)

Execute **only** on isolated, authorized loopback or RFC 1918 QA infrastructure (`qualify_0_9_1.py` refuses public target IPs). Distinguish **concurrent HTTPS connections**, **requests per second**, and **active UDP gameplay sessions**.

The runner resolves `--target-listen` once and connects only to that checked IPv4 address.
Use `--login-host` for certificate verification, TLS SNI and the HTTP Host header.
Each worker must complete a request. Transport errors, any HTTP status other than
200, empty workers or an increase of more than four descriptors with `--pid`
cause a nonzero exit after the JSON report. Use Bash with `pipefail` when recording
results. Stop at the first failed tier. Verify sustained concurrency, health,
RSS after warm-up and TLS rotation independently.

Latency percentiles use upper bounds of a histogram with 64 buckets per doubling
of microseconds. Memory use depends on the latency range. Mean and maximum use
the measured microsecond values.

1. Raise OS descriptor limits (`ulimit -n 32768`) and launch release `nemo` with `deployment_mode: "reverse_proxy"` (or multi-host `private_qa`), `trusted_proxies: ["127.0.0.1/32"]` (for multi-IP simulation) or separate load-generator hosts, and `limits.max_connections: 6000`, `limits.max_connections_per_ip: 256`.
2. Step sequentially through each concurrency tier—advance only when error/timeout rate is `0%`, `/healthz` stays `200`, and FD count returns to baseline after drain:
   ```sh
   set -euo pipefail
   for C in 100 500 1000 2500 5000; do
     python3 -B tools/qualify_0_9_1.py --mode soak \
       --target-listen 127.0.0.1:8443 --login-host localhost \
       --ca /path/to/qa-cert.pem --pid "$NEMO_PID" \
       --simulate-trusted-proxy --concurrency "$C" --duration-secs 120 \
       | tee "benchmarks/qualify-c${C}.json"
   done
   ```
   *(20,000 concurrent connections remain a post-`1.0.0` research target.)*

## 4. Progressive Extended Soak Protocol (`30m -> 24h`)

Run progressive soak durations (`--soak-profile 30m`, `2h`, `8h`, and `24h` where QA hardware is reserved) while rotating certificates once via `SIGHUP` mid-run and sampling `SIGUSR1` every 15 minutes:
- **Pass Criteria**: Zero unhandled panics or crashes, bounded RSS growth (`< 5%` drift after warm-up), zero file-descriptor leak (`fds_end <= fds_start + 4`), `0%` unexpected `5xx` responses, and `100%` successful `SIGHUP` TLS rotation under active traffic.
