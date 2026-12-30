# Deferred, Retired & Blocked Features

This ledger records every discovered Wureta HTTPS or future roadmap item that is **not** active in Nemo's default Comfort Framework 1.7.0-dev.1 build, together with the exact rationale and re-entry condition.

## 1. `DEFERRED_CUSTOM_CONTENT` (Disabled by Default per Owner Directive)

| ID | Feature | Current State in Nemo | Re-Activation Prerequisite |
|---|---|---|---|
| `WH-39` | Custom Item Compiler & Signed Format 1 Registry (`nemo-registry`, `Config.registry`) | Source and tests preserved behind non-default Cargo feature `--features custom-items`. Default `nemo` binary rejects `registry` in `CONFIG.json` so custom content distribution cannot activate accidentally. | Owner lifting of the custom-item freeze and Kelp custom-item gameplay enablement. |
| `WH-40` | HTTP `registry_delta` (`NMD1` custom catalog patch endpoint) | `nemo::delta` library preserved; `Config.registry_delta` HTTP serving gated behind `--features custom-items`. | Owner authorization for opt-in custom client delta distribution. |

## 2. `DEFERRED_COMFORT_1_7` (Storage and format work remains deferred)

| ID | Feature | Current State in Nemo | Re-Activation Prerequisite |
|---|---|---|---|
| `WH-41` | `redb` persistence migration, PostgreSQL retirement in Kelp, Comfort Compact Format, `.nmanifest`, `.ncache`, `.npack`, `.nsnap`, `.nbak` | Only Comfort core and security are enabled. Documented in [../future/COMFORT_1_7_MIGRATION.md](../future/COMFORT_1_7_MIGRATION.md). | Completion and release of Comfort Framework 1.7 under its separate track. |

## 3. `DEFERRED_AUTHORIZATION` (Requires Explicit Owner / Infrastructure Authorization)

| ID | Feature | Current State in Nemo | Re-Activation Prerequisite |
|---|---|---|---|
| `WH-12` | Client OS hosts-file installers (`/download/wureta-*.bat`, `.command`), root CA downloads, `.mobileconfig`, `/hosts` | Excluded (`404`). Nemo never distributes third-party hostname overrides or OS trust-store modification scripts. | Owner-authored independent client launcher or authorized first-party domain onboarding. |
| `WH-27` | HAProxy PROXY Protocol v1/v2 pre-TLS TCP framing | Excluded. Nemo uses L7 Cloudflare (`CF-Connecting-IP` + mTLS `origin_pull_ca`), L7 reverse proxy (`X-Forwarded-For`), or L4 WireGuard (`wireguard_qa`). | Explicit owner selection of an L4 TCP-passthrough proxy provider (e.g. TCPShield). |

## 4. `BLOCKED` (External Platform Dependency)

| ID | Feature | Blocker |
|---|---|---|
| `WH-25` | Android app-scoped certificate trust (`W17`) | No project-owned Android APK or signing certificate exists in `Nemo`, `Kelp`, or `wureta-gtps`. |

## 5. `OBSOLETE` (Permanently Retired Insecure or Prohibited Legacy Behavior)

- `WH-03` **Plaintext HTTP port 80 listener**: Retired; Nemo is strictly HTTPS-only.
- `WH-05` **Legacy `config.txt` + per-request live `db/config.json` parsing**: Retired in favor of validated `CONFIG.json` + atomic `SIGHUP` reload.
- `WH-06` **Vendor startup call-home (`api.ipify.org` + Google Apps Script token)**: Retired to eliminate outbound telemetry leakage.
- `WH-13` **Built-in & forwarding DNS-over-HTTPS (`/dns-query`, `/dns-query/full`)**: Retired to eliminate open-resolver abuse and third-party domain interception.
- `WH-14` **Official server relay, packet scraper, CDN crawler & `upstream_insecure` TLS bypass**: Retired per owner intellectual-property and TLS verification directives.
- `WH-15` **HTTP `/capture` NDJSON download surface**: Retired so traffic captures are never reachable over HTTP.
- `WH-19` **Unauthenticated guest login (`type=guest`)**: Retired so every Kelp player session has an authenticated `AccountId`.
- `WH-35` **JA4-style ClientHello TLS fingerprint banning**: Retired because TLS terminates at Cloudflare in edge deployments (where banning the peer TLS fingerprint drops all proxied players) and mTLS `origin_pull_ca` provides cryptographic origin authentication.
