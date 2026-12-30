# Changelog

## 0.9.1-beta local gateway work

- Pin Comfort 1.7.0-dev.1 core and security. Preserve existing storage.
- Separate gateway, account, session and delivery modules. Bound simultaneous control requests and preserve the default single worker.
- Handle private Kelp op 7 refusal codes, browser-specific generic 401 forms and retryable logout. Check remembered login across Kelp menu updates.
- Default local catalog paths to metadata-only. Stage catalog, cache and TLS reloads. Restrict plaintext provider test doubles to private QA.
- Add the A–Z paired suite, real unused ticket expiry and CI inventory consistency checks.

All notable engineering milestones for Nemo are documented in this file. Versions through `0.9.0-beta` represent internal engineering milestones rather than public releases.

## [0.9.0-beta] — 2026-12-30 — Foundation Completion & Integration Freeze

### Added
- Consolidated 21-document English engineering & operations documentation suite plus `docs/book.toml` mdBook configuration consistent with Comfort.
- `tools/qualify_0_9_1.py` consolidated `0.9.1-beta` qualification preflight and progressive concurrency (`100 -> 5000`) / soak (`30m`, `2h`, `8h`, `24h`) runner, wired into `.github/workflows/rust.yml`.

### Changed
- Frozen optional feature expansion under the `0.9.0-beta` foundation audit; `tests/kelp_qa.py` now defaults `--nemo` to `$CARGO_TARGET_DIR/debug/nemo` when `CARGO_TARGET_DIR` is set.

## [0.8.0-alpha] — 2026-12-30 — Performance, Reliability & Resource Efficiency

### Added
- `[profile.release]` tuning (`lto = "thin"`, `codegen-units = 1`, `strip = "debuginfo"`).
- `tests/bench_0_8.py` 14-workload release benchmark suite and `benchmarks/0.8.0-release.json` recording idle/streaming RSS (`5.81 MiB` / `7.16 MiB`), open FDs (`13 -> 13`), discovery latency (`0.324 ms` loopback p95; `3.9 µs` server Pulse mean), Argon2id vs IPC separation (`~31.06 ms`), and concurrent login stability under 16 saturated 8 MiB downloads.
- `tests/reliability.py` 14-scenario degraded-operation suite verifying expired cert preflight rejection, interrupted publication `.stage-*`/`.next-*` lock cleanup, corrupted replica rejection, `/readyz` `503 -> 200 -> 503` transitions during Kelp socket outages, disk truncation `503` fail-close, Cloudflare missing-header fail-close, and failed `SIGHUP` TLS retention.

### Fixed
- Replaced `UnixStream::pair().peer_cred()` with POSIX `geteuid()` in `src/auth.rs` so Unix control-socket UID readiness and peer verification work identically on macOS/Darwin and Linux without opening transient socketpairs.

## [0.7.0-alpha] — 2026-12-30 — Download Acceleration & Asset Optimization

### Added
- Publication-time `.br` (Brotli) and `.gz` (Gzip, with RFC 1952 `ISIZE` trailer check) precompressed sidecar negotiation on `/cache/*` with representation-specific `ETag`s (`"sha256-br"`, `"sha256-gz"`) and `Vary: Accept-Encoding`, skipping already-compressed formats (`.png`, `.webp`, `.ogg`, `.mp3`, `.zip`) and preserving exact raw bytes for stock clients and `Range` requests.
- `large_assets` disk-backed 16 KiB chunked streaming (`DiskStreamBody`) supporting resources up to 64 MiB with `HEAD`, `ETag`, `Last-Modified`, and `Range` (`206` / `416`) without loading full files into RAM.
- `cache_origin.warm_keys` asynchronous startup origin cache warming and `tests/acceleration.py`.

## [0.6.0-alpha] — 2026-12-30 — 4-Layer CDN & Content Delivery Foundation

### Added
- `HTTP HEAD`, `Last-Modified`, `If-Modified-Since`, typed `Content-Type` mapping, and separated `Cache-Control` / `CDN-Cache-Control` policies across immutable `/cache/sha256/`, mutable `/cache/registry/manifest.json`, named assets, discovery, and `no-store` auth routes.
- Custom item compiler validation for PNG signature/IHDR dimensions (`1..=4096`) and approved asset extensions (`.png`, `.webp`, `.ogg`, `.wav`, `.json`, `.bin`, `.txt`, `.atlas`, `.dat`) preserving Format 1 binary wire compatibility with Kelp.
- Bounded LRU eviction, configurable `host`/`prefix`/`max_bytes` for Cloudflare R2 or HTTPS object storage origins, and live atomic manifest/origin reload on `SIGHUP`.

## [0.5.0-alpha] — 2026-12-30 — Cloudflare & Security Provider Integrations

### Added
- Cloudflare trusted-proxy `CF-Connecting-IP` and `CF-IPCountry` restoration (`src/cloudflare.rs`) and `CDN-Cache-Control: no-store` on `/player/*`.
- Optional server-side Cloudflare Turnstile `siteverify` validator with single-use token replay cache, hostname verification, and explicit `rate_limit_fallback` / `fail_closed` outage policies.
- Proportionate `RiskPolicy` (`src/risk.rs`), offline CIDR `LocalIpDatabase` with built-in RFC 6598 CGNAT & WireGuard handling, and optional ProxyCheck.io v3 adapter (`src/intelligence.rs`) with coalesced TTL cache, 60s circuit breaker, and daily/31-day spending quotas.

## [0.4.0-alpha] — 2026-12-30 — Traffic Protection & Route Admission

### Added
- `RouteClass` isolation in `src/admission.rs` separating `Health`, `Discovery`, `Login`, `Registration`, `Refresh`, `Logout`, `AssetMetadata`, and `LargeAssetDownload` `ShieldEngine` budgets.
- RAII `ConnectionLease` enforcing per-IP active TCP connection caps, `AppFirewallFallback` temporary strike cooldowns, configurable `GlobalPool` download concurrency, and `validate_hygiene` blocking oversized URIs/headers, path traversal, request smuggling, and cache-poisoning headers.

## [0.3.0-alpha] — 2026-12-30 — Account Security & Credential Protection

### Added
- `src/identity.rs` case-folded HMAC-SHA256 per-account progressive backoff, `/24` & `/64` subnet password-spraying detector, and rapid-subnet / country-change anomaly telemetry.
- Strict non-lossy `Zeroizing<String>` form decoding and redacted `fmt::Debug` implementations across authentication, logout, device, identity, and configuration structs.

## [0.2.0-alpha] — 2026-12-30 — Core HTTPS Architecture & TLS Lifecycle

### Added
- `src/tls.rs` certificate expiry inspection, `0600` key permission checks, staged atomic `SIGHUP` reload with `tls_generation`, and optional `origin_pull_ca` mTLS via Comfort `build_mtls_server_config`.
- `DeploymentMode` (`local`, `private_qa`, `wireguard_qa`, `reverse_proxy`, `cloudflare`), `RuntimeLimits`, `/readyz` + `HEAD` health probes, Unix control socket UID validation, per-response CSP nonces on `src/dashboard.html`, and loopback fencing on `nemo.py`.

## [0.1.0-dev] — 2026-12-30 — Foundation Audit & Kelp 0.9 Logout Closure

### Added
- Pinned Comfort `1c00bbb3b4d3ccb99c190322af37a8a7ef8ff612`.
- Generation-suffixed `__Host-nemo_session-<gen>` (900s) and `__Host-nemo_logout-<gen>` (86,400s) cookies, `Nemo-Logout-Id` header, retryable `503`/`504` logout retention, delayed-logout generation isolation, `native_resume` op 6, WireGuard `KELP_LISTEN`/`KELP_TUNNEL` checks, and `LoginBudget(4)` test pacing resolving N6 HTTP 429 without weakening production limits.
