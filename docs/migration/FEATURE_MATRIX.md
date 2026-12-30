# Wureta HTTPS -> Nemo Feature Migration Matrix

Summary: `42` discovered capabilities — `28 / 28 (100.0%)` eligible features mapped to code (`4 ALREADY_PRESENT`, `15 IMPROVE`, `5 REWRITE`, `2 ADAPT`, `2 MIGRATE`) and `14` non-eligible (`8 OBSOLETE`, `2 DEFERRED_CUSTOM_CONTENT`, `2 DEFERRED_AUTHORIZATION`, `1 DEFERRED_COMFORT_1_7`, `1 BLOCKED`).

| ID | Feature | Legacy Source | Classification | Nemo Target Module | Status | Verification |
|---|---|---|---|---|---|---|
| `WH-01` | HTTPS TLS 1.2/1.3 & ALPN (`h2`, `http/1.1`) | `security/tls.rs` | `IMPROVE` | `src/gateway/tls.rs` | `IMPLEMENTED` | `INTEGRATION_VERIFIED` |
| `WH-02` | Multi-SNI Certificate Resolution | `security/tls.rs` | `ALREADY_PRESENT` | `src/gateway/tls.rs` | `IMPLEMENTED` | `INTEGRATION_VERIFIED` |
| `WH-03` | Plaintext HTTP Listener (`http_port`) | `security/tls.rs` | `OBSOLETE` | Retired (HTTPS-only) | `DEFERRED` | `NOT_TESTED` |
| `WH-04` | `--check-config` Preflight Validation | `main.rs` | `IMPROVE` | `src/configuration/mod.rs` | `IMPLEMENTED` | `INTEGRATION_VERIFIED` |
| `WH-05` | Dual `config.txt` + `db/config.json` Live Read | `core/gtconfig.rs` | `OBSOLETE` | Retired (Strict JSON) | `DEFERRED` | `NOT_TESTED` |
| `WH-06` | Vendor Startup Call-Home (`ipify` / Apps Script) | `http/vendor.rs` | `OBSOLETE` | Retired (Zero call-home) | `DEFERRED` | `NOT_TESTED` |
| `WH-07` | Deployment Profiles (`local`..`cloudflare`, `direct_https`) | `security/protect.rs` | `IMPROVE` | `src/configuration/mod.rs` | `IMPLEMENTED` | `INTEGRATION_VERIFIED` |
| `WH-08` | Discovery (`POST /growtopia/server_data.php`) | `http/app.rs` | `IMPROVE` | `src/routing/mod.rs` | `IMPLEMENTED` | `INTEGRATION_VERIFIED` |
| `WH-09` | Client User-Agent Validation | `http/app.rs` | `ADAPT` | `src/content/discovery.rs` | `IMPLEMENTED` | `AUTOMATED_VERIFIED` |
| `WH-10` | Maintenance Mode (`#maint|`, Auth Gate, UI) | `core/config.rs` | `IMPROVE` | `src/maintenance/mod.rs` | `IMPLEMENTED` | `INTEGRATION_VERIFIED` |
| `WH-11` | Public Status Page & `GET /api/status` | `http/landing.rs` | `ADAPT` | `src/observability/status.rs` | `IMPLEMENTED` | `INTEGRATION_VERIFIED` |
| `WH-12` | Root CA, `.mobileconfig` & Hosts Installers | `http/landing.rs` | `DEFERRED_AUTHORIZATION` | Excluded | `DEFERRED` | `NOT_TESTED` |
| `WH-13` | Built-in DoH & Open Forwarding (`/dns-query*`) | `http/doh.rs` | `OBSOLETE` | Retired | `DEFERRED` | `NOT_TESTED` |
| `WH-14` | Official Relay, Scraper, Crawler & Insecure Mirror | `scrape/*` | `OBSOLETE` | Retired | `DEFERRED` | `NOT_TESTED` |
| `WH-15` | Capture NDJSON HTTP Download (`/capture`) | `http/app.rs` | `OBSOLETE` | Retired | `DEFERRED` | `NOT_TESTED` |
| `WH-16` | Dark Ocean Login & Registration Dashboard | `http/aio.rs` | `IMPROVE` | `src/authentication/ui.rs` | `IMPLEMENTED` | `INTEGRATION_VERIFIED` |
| `WH-17` | Credential Validation & Opaque Single-Use Tickets | `http/aio.rs` | `REWRITE` | `src/authentication/mod.rs`, `src/tickets/mod.rs` | `IMPLEMENTED` | `INTEGRATION_VERIFIED` |
| `WH-18` | Account Registration & GrowID Validation | `http/aio.rs` | `REWRITE` | `src/accounts/mod.rs` | `IMPLEMENTED` | `INTEGRATION_VERIFIED` |
| `WH-19` | Unauthenticated Guest Login (`type=guest`) | `http/aio.rs` | `OBSOLETE` | Retired | `DEFERRED` | `NOT_TESTED` |
| `WH-20` | Checktoken `307` & Rotating Session Restoration | `http/aio.rs` | `IMPROVE` | `src/sessions/mod.rs` | `IMPLEMENTED` | `INTEGRATION_VERIFIED` |
| `WH-21` | WebView Close Helper (`/player/validate/close`) | `http/aio.rs` | `ALREADY_PRESENT` | `src/routing/mod.rs` | `IMPLEMENTED` | `NOT_TESTED` |
| `WH-22` | Generation-Isolated 24h Logout (`POST /player/logout`) | Nemo/Kelp 0.9 | `ALREADY_PRESENT` | `src/sessions/mod.rs` | `IMPLEMENTED` | `INTEGRATION_VERIFIED` |
| `WH-23` | Account Switching, Management & Recovery UI | `http/aio.rs` | `MIGRATE` | `src/accounts/mod.rs` | `IMPLEMENTED` | `INTEGRATION_VERIFIED` |
| `WH-24` | Kelp Control v1 `op 7` Explained Login Refusal | Kelp `7294c84` | `MIGRATE` | `src/integration/mod.rs` | `IMPLEMENTED` | `INTEGRATION_VERIFIED` |
| `WH-25` | Android App-Scoped Trust (`W17`) | `HTTPS-AIO.md` | `BLOCKED` | External APK blocker | `BLOCKED` | `NOT_TESTED` |
| `WH-26` | Trusted Proxy & Cloudflare IP Attribution | `security/protect.rs` | `ALREADY_PRESENT` | `src/providers/cloudflare.rs` | `IMPLEMENTED` | `INTEGRATION_VERIFIED` |
| `WH-27` | HAProxy PROXY Protocol v1/v2 Pre-TLS | `security/protect.rs` | `DEFERRED_AUTHORIZATION` | Deferred | `DEFERRED` | `NOT_TESTED` |
| `WH-28` | Per-Route Rate Limiting & Per-IP/Subnet Caps | `security/protect.rs` | `IMPROVE` | `src/security/mod.rs` | `IMPLEMENTED` | `INTEGRATION_VERIFIED` |
| `WH-29` | Hysteresis Overload Shedding & Strike Cooldowns | `security/protect.rs` | `REWRITE` | `src/security/mod.rs` | `IMPLEMENTED` | `AUTOMATED_VERIFIED` |
| `WH-30` | Request Hygiene, Encoded Traversal & Smuggling | `security/harden.rs` | `IMPROVE` | `src/security/mod.rs` | `IMPLEMENTED` | `AUTOMATED_VERIFIED` |
| `WH-31` | Account Brute-Force, Subnet Spray & Device Guard | `security/shield_core.rs` | `REWRITE` | `src/accounts/mod.rs`, `src/security/device.rs` | `IMPLEMENTED` | `INTEGRATION_VERIFIED` |
| `WH-32` | Anti-Bot Challenge (Cloudflare Turnstile) | `security/harden.rs` | `REWRITE` | `src/providers/cloudflare.rs` | `IMPLEMENTED` | `INTEGRATION_VERIFIED` |
| `WH-33` | Offline Local IP Allowlist/Denylist/CIDR DB | `security/protect.rs` | `IMPROVE` | `src/providers/mod.rs` | `IMPLEMENTED` | `AUTOMATED_VERIFIED` |
| `WH-34` | Modular External Risk Provider & ProxyCheck v3 | `security/layers.rs` | `IMPROVE` | `src/providers/mod.rs` | `IMPLEMENTED` | `INTEGRATION_VERIFIED` |
| `WH-35` | TLS ClientHello JA4-Style Fingerprinting | `security/shield.rs` | `OBSOLETE` | Retired (mTLS + Shield) | `DEFERRED` | `NOT_TESTED` |
| `WH-36` | Official Read-Only `items.dat` Compatibility | `http/aio.rs` | `IMPROVE` | `src/content/catalog.rs` | `IMPLEMENTED` | `INTEGRATION_VERIFIED` |
| `WH-37` | Static, `.br`/`.gz`, `Range` & 64 MiB Disk CDN | `http/cache.rs` | `IMPROVE` | `src/cache/mod.rs`, `src/content/stream.rs` | `IMPLEMENTED` | `INTEGRATION_VERIFIED` |
| `WH-38` | Pooled Verified-TLS HTTPS / R2 Origin Cache | `http/app.rs` | `IMPROVE` | `src/cache/origin.rs` | `IMPLEMENTED` | `INTEGRATION_VERIFIED` |
| `WH-39` | Custom Item Compiler & Signed Format 1 Registry | `src/registry.rs` | `DEFERRED_CUSTOM_CONTENT` | `src/registry.rs` (`--features custom-items`) | `DEFERRED` | `NOT_TESTED` |
| `WH-40` | Optional `NMD1` Catalog Delta Updates | `src/delta.rs` | `DEFERRED_CUSTOM_CONTENT` | `src/delta.rs` (`--features custom-items`) | `DEFERRED` | `NOT_TESTED` |
| `WH-41` | Comfort 1.7 `redb` & `.nmanifest`/`.npack` Formats | Comfort 1.7 | `DEFERRED_COMFORT_1_7` | `docs/future/COMFORT_1_7_MIGRATION.md` | `DEFERRED` | `NOT_TESTED` |
| `WH-42` | Low-Cardinality Observability & Periodic Cleanup | `core/log.rs` | `IMPROVE` | `src/observability/mod.rs` | `IMPLEMENTED` | `INTEGRATION_VERIFIED` |
