# Nemo System Architecture

Nemo is a single-binary asynchronous Rust HTTPS edge and origin service (`src/main.rs`) paired with an offline deterministic release compiler (`src/bin/nemo-registry.rs`) and library (`src/lib.rs`).

## Ownership Boundary

| Domain | Nemo Owns | Kelp Owns | Comfort (`1c00bbb`) Supplies |
|---|---|---|---|
| Transport & TLS | Hyper HTTP/1.1 & HTTP/2 routing, ALPN, `SIGHUP` staged cert swap, connection & stream lifetimes | Authoritative UDP/ENet game listener and world simulation | `TlsCertManager`, `build_mtls_server_config`, PEM validation, expiry inspection |
| Authentication & Sessions | HTTPS login dashboard, CSRF `__Host-nemo_form`, generation-isolated browser session & 24h logout cookies, pre-IPC abuse & risk gates | Account identifiers, Argon2id password verification, account database, single-use game tickets, rotating refresh & logout revocation (`ff 01` ops 1/3/4/5/6) | Constant-time primitives and typed error mappings |
| Traffic Protection | Per-route `ShieldEngine` isolation, RAII `ConnectionLease`, request hygiene, Turnstile & ProxyCheck/Local IP DB orchestration | Authoritative UDP packet admission and world slot caps | `ShieldEngine`, `TrustedProxyPolicy`, `AppFirewallFallback`, `SentinelMetrics` |
| Content Delivery | Authorized `items.dat` & Format 1 asset distribution, `.br`/`.gz` sidecars, `Range` slicing, 64 MiB disk streaming, LRU origin cache | Gameplay item behavior, permissions, inventory semantics, `ActiveRegistry::activate` slot validation | `SlugId` identifier rules |

Nemo never maintains a duplicate password database or conflicting gameplay item database.

## Request Lifecycle & Admission Pipeline

```mermaid
sequenceDiagram
    participant C as Client / Trusted Proxy
    participant L as TCP + TLS Acceptor
    participant A as Admission & Hygiene
    participant R as Route Handler
    participant K as Kelp Unix Control Socket

    C->>L: TCP connect
    L->>A: accept(peer_ip) -> ConnectionLease + TCP Shield
    C->>L: TLS 1.2/1.3 Handshake (<= 3s default, optional mTLS CA)
    C->>A: HTTP/1.1 or HTTP/2 Request
    A->>A: validate_hygiene() (URI/headers/traversal/smuggling/poisoning)
    A->>A: resolve_peer() (Direct peer vs XFF vs CF-Connecting-IP)
    A->>A: RouteClass Shield check (Health/Discovery/Login/Refresh/Logout/Cache)
    alt /healthz or /readyz
        A->>R: Process health / UID-verified Kelp socket probe
    else /growtopia/server_data.php
        A->>R: Prebuilt discovery payload
    else /player/* (Auth / Refresh / Logout)
        A->>R: Origin/Host/CSRF check -> Identity & Subnet Spray Guard -> Risk/Turnstile
        R->>K: Serialized 11s bounded Unix IPC (ff 01 op 1/3/4/5/6)
        K-->>R: Single-use ticket + refresh token / revocation ack
    else /cache/* (CDN)
        A->>R: Global/per-conn download lease -> ETag/Range/.br/.gz/Disk Stream/Origin
    end
    R-->>C: Hardened HTTP response (security headers + Pulse histogram sample)
```

## Module Map

- `src/main.rs` — Tokio multi-thread accept loop, ALPN HTTP/1.1 & HTTP/2 serving, `SIGHUP` reload supervisor, `SIGUSR1` telemetry emitter, graceful `SIGTERM`/`SIGINT` 28-second drain, and player/discovery/cache dispatch.
- `src/tls.rs` — Unix `0600` private-key mode enforcement, X.509 expiration classification (`Valid`, `ExpiringSoon` <7d, `Expired`), staged `TlsCertManager` swap with `tls_generation`, and optional mTLS client-certificate verification (`origin_pull_ca`).
- `src/config.rs` — Bounded 16 KiB `CONFIG.json` parser with `#[serde(deny_unknown_fields)]`, `DeploymentMode` (`local`, `private_qa`, `wireguard_qa`, `reverse_proxy`, `cloudflare`), and `RuntimeLimits`.
- `src/admission.rs` — `RouteClass` classification, 8 isolated `ShieldEngine` instances plus aggregate request Shield, RAII per-IP `ConnectionLease`, `AppFirewallFallback` strike cooldowns, and `validate_hygiene`.
- `src/auth.rs` — Strict non-lossy `Zeroizing<String>` URL-encoded form parser, per-response CSPRNG CSP nonces for `src/dashboard.html`, `__Host-nemo_form` validation, POSIX `geteuid()` + `peer_cred()` Unix control socket verification, and Kelp v1 framing.
- `src/logout.rs` — Generation-suffixed cookie pairs (`__Host-nemo_session-<24char>` 900s + `__Host-nemo_logout-<24char>` 86,400s), `Nemo-Logout-Id` header binding, retryable `503`/`504` retention, and delayed-logout generation isolation.
- `src/identity.rs` & `src/device.rs` — Ephemeral HMAC-SHA256 case-folded account backoff, `/24` & `/64` subnet password-spraying throttling, subnet/country-change anomaly detection, and bounded 4,096-entry network/form/device submission windows.
- `src/cloudflare.rs`, `src/risk.rs`, `src/intelligence.rs` — `CF-Connecting-IP`/`CF-IPCountry` extraction, Turnstile `siteverify` client with single-use token replay cache and outage fallback, proportionate `RiskPolicy`, offline CIDR `LocalIpDatabase`, and ProxyCheck.io v3 client with coalescing, circuit breaker, and daily/monthly quotas.
- `src/cache.rs`, `src/origin.rs`, `src/stream.rs` — Immutable `/cache/sha256/` and Format 1 `/cache/registry/` snapshots, `items.dat` `/cache/gtps-v26-*/` aliases, `.br`/`.gz` precompressed sidecars, `HEAD`/`ETag`/`Last-Modified`/`Range`, 64 MiB 16 KiB-chunked `DiskStreamBody`, and coalesced TLS/R2 origin LRU cache.
- `src/registry.rs` & `src/delta.rs` — Deterministic Format 1 item compiler, PNG dimension & resource validator, Ed25519 manifest signer, `.lock` atomic publisher with orphaned `.stage-*`/`.next-*` cleanup, `ActiveRegistry` Kelp SDK, and optional `NMD1` 4 KiB-chunked delta patcher.
- `src/pulse.rs` — Lock-free fixed-label microsecond route histograms and cache outcome counters exported only on `SIGUSR1` and shutdown.

## Signed Content & 4-Layer CDN Pipeline

```text
Author catalog.json + approved PNG/audio/assets
        │  (nemo-registry publish: SlugId, PNG dimensions, SHA-256, Ed25519)
        ▼
Immutable Release Store  <──── operator public_key + release SHA-256 pin
        │
        ├─► Kelp Server (Source::sync / load -> ActiveRegistry::activate)
        │
        ▼
Layer 4: Authorized Storage (Local snapshot / large_assets disk files / optional R2 HTTPS origin)
        │
Layer 3: Nemo Origin Cache (16 MiB preloaded RAM + .br/.gz sidecars + bounded LRU + 16-slot stream pool)
        │
Layer 2: Optional Cloudflare CDN / Reverse Proxy (honors Cache-Control & CDN-Cache-Control)
        │
Layer 1: Authorized Client Cache (ETag If-None-Match 304, Range + If-Range 206, optional NMD1 delta)
```
