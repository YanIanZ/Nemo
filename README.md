# Nemo

[Google OpenID Connect setup](docs/auth/GOOGLE_SSO.md) · Optional portal login. Kelp gameplay credentials stay separate.

**0.9.1-beta · Comfort 1.7.0-dev.1 · private qualification**

The pinned Comfort commit currently requires a local checkout. Follow the [dependency setup](docs/COMFORT_INTEGRATION.md) before any build. Only core and security are enabled. Registry publication and custom content stay disabled. Use [catalog metadata](docs/content/CATALOG_COMPATIBILITY.md) for client-managed assets.

[Architecture](docs/architecture/NEMO_ARCHITECTURE.md) · [Kelp contract](docs/architecture/KELP_SERVICE_CONTRACT.md) · [Migration inventory](docs/migration/WURETA_HTTPS_INVENTORY.md) · [Paired QA](docs/qa/KELP_INTEGRATION.md) · [Results](docs/migration/REGRESSION_REPORT.md)

![External Qualification](https://img.shields.io/badge/live%20edge%20%26%20soak-0.9.1--beta%20pending-amber)
![License](https://img.shields.io/badge/license-A2NC--1.0-lightgrey)

Nemo is the dedicated Rust HTTPS discovery, account security, traffic protection, and content delivery service for **Kelp**, built on [Comfort Framework](https://github.com/YanIanZ/Comfort) (`30e76a976ec46aeb031f3b5ce0efb44585a8f4ff`). Nemo succeeds Wureta HTTPS with a single authoritative Rust runtime (`nemo`, custom registry disabled), preserving `nemo.py` strictly as a local loopback compatibility reference.

Nemo is licensed under [A2NC 1.0](LICENSE).

## Core Responsibilities

- **HTTPS & TLS Lifecycle (`0.2.0-alpha`)**: TLS 1.2/1.3 with ALPN (`h2`, `http/1.1`), strict `0600` private-key validation, certificate lifetime monitoring, atomic `SIGHUP` certificate/SNI rotation, optional mTLS (Cloudflare Authenticated Origin Pulls), `/healthz` vs `/readyz`, and loopback-by-default listeners.
- **Account Security & Kelp Control v1 (`0.1.0-dev`–`0.3.0-alpha`)**: Exclusive protection of Kelp-owned accounts without duplicate password storage. Generation-isolated `__Host-nemo_session-<gen>` (900s) and `__Host-nemo_logout-<gen>` (86,400s) cookies, late and retryable logout, remembered login (`op 6`), per-account HMAC progressive backoff, per-subnet (`/24`, `/64`) password-spraying defense, and zero-leak secret redaction.
- **Layered Traffic Protection (`0.4.0-alpha`)**: Isolated Comfort `ShieldEngine` budgets across `Health`, `Discovery`, `Login`, `Registration`, `Refresh`, `Logout`, `AssetMetadata`, and `LargeAssetDownload`, RAII per-IP active connection caps, `AppFirewallFallback` temporary cooldowns, and request hygiene blocking traversal, smuggling, and cache-poisoning headers.
- **Cloudflare & Optional Security Intelligence (`0.5.0-alpha`)**: Explicit trusted-proxy client IP restoration (`CF-Connecting-IP`, `X-Forwarded-For`), optional server-side Cloudflare Turnstile verification with single-use replay tracking and outage fallback, offline Local IP Intelligence CIDR DB (RFC 6598 CGNAT & WireGuard aware), and optional ProxyCheck.io v3 adapter with coalesced TTL caching, circuit breaker, and spending quotas.
- **4-Layer CDN & Download Acceleration (`0.6.0-alpha`–`0.7.0-alpha`)**: Authorized `items.dat` distribution, Ed25519-signed Format 1 custom item catalogs, `HEAD` / `ETag` / `Last-Modified` / `Range` (`206` / `416`), publication-time `.br` (Brotli) and `.gz` (Gzip) sidecars, 64 MiB disk-backed 16 KiB streaming (`large_assets`), and bounded LRU HTTPS/R2 origin caching with `warm_keys`.
- **Measured Efficiency & Reliability (`0.8.0-alpha`)**: `5.81 MiB` measured idle RSS (`7.16 MiB` while streaming 8 MiB disk bundles), `3.9 µs` mean server-side discovery handler latency (`0.324 ms` loopback TLS p95), and explicit fail-safe `503` degraded operation during Kelp or disk faults.

## Architecture Overview

```mermaid
flowchart LR
    Client["Authorized Client / Browser"] -->|"HTTPS TLS 1.2/1.3 (h2, http/1.1)"| Edge["Optional Cloudflare / Trusted Proxy"]
    Edge -->|"Direct Peer or Verified CF-Connecting-IP"| Gate["Nemo Comfort TLS + Route Shield"]
    Gate -->|"Discovery / Health"| Disc["POST /growtopia/server_data.php\nGET /healthz, /readyz"]
    Gate -->|"Auth / Refresh / Logout"| Auth["Identity & Risk Guard\n(Turnstile / Local IP DB / ProxyCheck)"]
    Auth -->|"Unix Control Socket v1 (UID-verified)"| Kelp["Kelp Authoritative Account & World Server"]
    Gate -->|"GET / HEAD / Range /cache/*"| CDN["Nemo Origin Cache\n(Immutable SHA-256, .br/.gz, 64 MiB Disk Stream)"]
    CDN -->|"Coalesced Miss"| Store["Signed Release Replica / Optional R2 or HTTPS Origin"]
```

## Quickstart (Local Loopback Default)

Build with locked dependencies against the pinned Comfort revision:

```sh
cargo build --locked --bins
```

Create a minimal loopback configuration `qa.json` (using disposable `0600` TLS keys and synthetic account directory):

```json
{
  "deployment_mode": "local",
  "listen": "127.0.0.1:8443",
  "game": "127.0.0.1:64645",
  "login_host": "localhost",
  "certificate": "/path/to/discovery.crt",
  "private_key": "/path/to/discovery.key",
  "control_socket": "/path/to/kelp/accounts/control.sock"
}
```

Validate configuration and launch:

```sh
target/debug/nemo --check-config qa.json
target/debug/nemo qa.json
```

> **macOS local QA note**: Stock client local discovery maps `growtopia1.com`, `growtopia2.com`, `www.growtopia1.com`, `www.growtopia2.com`, and `beta.growtopiagame.com` to `127.0.0.1` on port `443` (`dscacheutil -q host -a name HOSTNAME`). `nemo.py` remains available only for loopback standard-library reference comparisons and refuses non-loopback binds.

## Verification Suite

Run formatting, lints, unit tests, standalone HTTPS/CDN/security/reliability suites, and the `0.9.1-beta` qualification preflight:

```sh
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo clippy --locked --all-targets --features qa-native-refresh -- -D warnings
cargo test --locked
cargo test --locked --features qa-native-refresh
cargo build --locked --bins

D="$CARGO_TARGET_DIR/debug"
bash tests/https.sh "$D/nemo"
python3 -B tests/native_control.py "$D/nemo"
# Signed registry tests require separate authorization and custom-items.
for t in range stream pulse origin_qa acceleration; do
  python3 -B "tests/$t.py" "$D/nemo"
done
python3 -B tests/reliability.py "$D"
python3 -B tools/qualify_0_9_1.py --mode preflight --bin-dir "$D"
```

With a paired local Kelp 0.9 build (`kelp-server` + `transport/{enet_host,enet_client,enet_pipe}`):

```sh
python3 -B tests/kelp_lifecycle.py /path/to/kelp /path/to/kelp/target "$D/nemo"
python3 -B tests/kelp_qa.py /path/to/kelp/target --protocol 230 --handoff --observers --nemo "$D/nemo"
```

## Documentation Index

Build the consolidated mdBook developer handbook locally with `mdbook build docs` (configured in [docs/book.toml](docs/book.toml)).

### Core Engineering & Operations
- [Official Roadmap (`0.1.0-dev`–`1.0.0`)](ROADMAP.md)
- [System Architecture](ARCHITECTURE.md)
- [Security Boundary & Controls](SECURITY.md)
- [Contributing Guidelines](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)
- [Configuration Reference](docs/CONFIGURATION.md)
- [HTTPS Deployment Guide](DEPLOYMENT.md)
- [Troubleshooting Guide](docs/TROUBLESHOOTING.md)
- [Backup & Recovery Guide](docs/RECOVERY.md)
- [Remaining External Blockers](BLOCKERS.md)

### Integrations & Account Protection
- [Kelp Integration Guide (Auth v1 & Signed Registry)](KELP_INTEGRATION.md)
- [Kelp logout contract and paired QA](docs/KELP_QA.md)
- [Comfort Framework Integration Guide](docs/COMFORT_INTEGRATION.md)
- [Account Security Documentation](docs/ACCOUNT_SECURITY.md)
- [Cloudflare Deployment & Turnstile Guide](docs/CLOUDFLARE.md)
- [ProxyCheck & IP Intelligence Guide](docs/PROXYCHECK.md)

### Content Delivery & Qualification
- [CDN Administration Guide](CDN.md)
- [`items.dat` Publication Guide](docs/ITEMS_DAT_PUBLICATION.md)
- [Custom Item Publication Guide (`nemo-registry`)](ITEM_REGISTRY.md)
- [Optional NMD1 Delta Updates](DELTA.md)
- [Cache Invalidation Guide](docs/CACHE_INVALIDATION.md)
- [Benchmark Methodology & `0.8.0` Measurements](PERFORMANCE.md)
- [`0.9.1-beta` Qualification Checklist & Soak Plan](docs/QUALIFICATION_0_9_1.md)
