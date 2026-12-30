# Nemo Engineering Roadmap

## Current 0.9.1-beta work

N1 inventory and N2 framework pin have local evidence. N3–N5 cover paired login, logout, security and read-only catalog checks. N6–N8 cover delivery, provider simulations and operational behavior. See the [regression report](docs/migration/REGRESSION_REPORT.md). N9 still needs live provider, client, isolated multi-IP capacity and soak evidence. N10 release readiness also requires a remotely resolvable dependency and independent review. The [storage roadmap](docs/future/COMFORT_1_7_MIGRATION.md) is separate.

Nemo versions represent verified engineering milestones toward `1.0.0`. Tags and external publications are never cut automatically and require explicit owner approval.

## Official Milestone Ledger

| Version | Milestone | Engineering Status | Verification Scope |
|---|---|---|---|
| `0.1.0-dev` | Foundation audit & Kelp 0.9 logout integration closure | Completed | Comfort `1c00bbb` pinned; generation-isolated 900s session & 24h logout cookies, op 6 remembered login, N6 429 test scheduler fix; N1–N6 verified locally and on GitHub Actions CI (`YanIanZ/Nemo#1`) |
| `0.2.0-alpha` | Core HTTPS architecture & TLS lifecycle | Completed | Authoritative Rust runtime (`nemo.py` loopback-fenced), `0600` key & expiry checks, atomic `SIGHUP` rotation, mTLS `origin_pull_ca`, 5 deployment modes, `/healthz` + `/readyz`, Unix UID check, CSP nonces |
| `0.3.0-alpha` | Account security & authentication infrastructure | Completed | Strict non-lossy zeroizing forms, HMAC case-folded per-account backoff, `/24` & `/64` password-spraying detector, subnet/country anomaly telemetry, redacted `Debug` impls |
| `0.4.0-alpha` | Traffic protection & abuse prevention | Completed | Separate `ShieldEngine` per route class, RAII `ConnectionLease` per-IP cap, `AppFirewallFallback` cooldowns, request hygiene (URI/header caps, traversal, smuggling, cache poisoning) |
| `0.5.0-alpha` | Cloudflare & third-party security integrations | Completed | Verified `CF-Connecting-IP`/`CF-IPCountry`, server-side Turnstile with replay filter & outage policy, `CDN-Cache-Control: no-store`, offline Local IP DB (CGNAT/WireGuard), ProxyCheck.io v3 with quotas & circuit breaker |
| `0.6.0-alpha` | CDN & content delivery foundation | Completed | 4-layer CDN origin, `HEAD`, `Last-Modified`/`If-Modified-Since`, separated cache policies, PNG header/dimension & extension validation (Format 1 compatible), bounded LRU origin cache + R2 host/prefix, `SIGHUP` live reload |
| `0.7.0-alpha` | Download acceleration & asset optimization | Completed | Publication-time `.br` & `.gz` sidecars with RFC 1952 `ISIZE` check, `-{br,gz}` ETags + `Vary`, raw `Range` preservation, 64 MiB disk-streamed `large_assets`, `warm_keys` origin warming |
| `0.8.0-alpha` | Performance, reliability & resource efficiency | Completed | Thin-LTO release profile, 14-workload benchmark suite (`5.81 MiB` idle RSS, `3.9 µs` Pulse discovery mean, `0.324 ms` loopback p95), 14-scenario degraded-operation & corruption recovery suite |
| `0.9.0-beta` | Foundation completion & integration freeze | Current | Full engineering audit, authoritative single runtime path, optional feature freeze, 21-document English handbook + mdBook build, CI workflow parity |
| `0.9.1-beta` | Comprehensive qualification with Kelp | Harness Ready / External Gates Pending | `tools/qualify_0_9_1.py` preflight verified locally; progressive `100 -> 5000` multi-IP concurrency, `30m–24h` soak, live Cloudflare/ProxyCheck credentials, and stock two-client visual QA pending owner environment |
| `0.9.x` | Defect resolution & stabilization | Planned | Post-qualification fixes only; no new scope |
| `1.0.0` | First stable release | Planned | Cut only after `0.9.1-beta` qualification and independent security review sign-off |

## Integration Freeze Policy (`0.9.0-beta` Onward)

1. **No Scope Drift**: Optional provider adapters beyond Cloudflare, ProxyCheck.io v3, and the offline Local IP Intelligence DB (such as AbuseIPDB, IPQualityScore, MaxMind, TOTP MFA, or Passkeys) remain documented extension interfaces until `1.0.0` qualification closes.
2. **Authoritative Runtime**: All production HTTPS, security, and CDN responsibilities execute in the Rust `nemo` and `nemo-registry` binaries.
3. **Pinned Comfort Baseline**: Keep `comfort-core` and `comfort-security` locked to `30e76a976ec46aeb031f3b5ce0efb44585a8f4ff`. Re-run the full regression matrix before adopting any future Comfort commit.
4. **Honest Qualification Tracking**: Local and hosted CI synthetic verification never substitutes for live Cloudflare edge checks, owner-credentialed ProxyCheck calls, or isolated multi-host soak testing. Track remaining external gates in [BLOCKERS.md](BLOCKERS.md) and [docs/QUALIFICATION_0_9_1.md](docs/QUALIFICATION_0_9_1.md).
