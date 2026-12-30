# Complete Wureta HTTPS AIO Feature Inventory

This inventory includes Wureta capabilities, Nemo equivalents and roadmap-only entries discovered in the legacy Wureta HTTPS AIO codebase (`YanIanZ/wureta-gtps`, commit `00c68174add0da06f18609c7af186111cd8d6aa9`, inspected at `rust/src/{core,http,security,scrape}` and `docs/HTTPS-AIO.md`) and maps each capability to its authoritative classification and Nemo `0.9.x` / Comfort Framework 1.7.0-dev.1 (`30e76a976ec46aeb031f3b5ce0efb44585a8f4ff`) target architecture.

## Classification Taxonomy

- `ALREADY_PRESENT` — Capability already exists in Nemo and meets Comfort 1.7 / Kelp contracts.
- `MIGRATE` — Eligible Wureta HTTPS capability migrated directly into Nemo with typed Rust architecture.
- `ADAPT` — Eligible capability adapted to respect Nemo/Kelp authority boundaries and zero-leak privacy rules.
- `REWRITE` — Legacy capability redesigned from scratch to eliminate security, concurrency, or reliability flaws.
- `IMPROVE` — Existing Nemo capability hardened or expanded using insights from the Wureta HTTPS audit.
- `DEFERRED_CUSTOM_CONTENT` — Preserved behind disabled-by-default Cargo feature (`custom-items`); inactive in standard deployments while Kelp uses unmodified official `items.dat`.
- `DEFERRED_COMFORT_1_7` — Separate storage and packaging phase (`redb`, `.nmanifest`, `.ncache`, `.npack`, `.nsnap`, `.nbak`, Comfort Compact Format).
- `DEFERRED_AUTHORIZATION` — Requires explicit owner deployment or legal/platform authorization before activation.
- `OBSOLETE` — Insecure, third-party-impersonating, or superseded legacy mechanism intentionally excluded.
- `BLOCKED` — Blocked on external platform artifacts outside Nemo repository authority.

## Summary Counts (Denominator = 42 Discovered Features)

| Classification | Count | Share of Total (42) | Eligible for Current Comfort 1.7 Migration? |
|---|---:|---:|---|
| `ALREADY_PRESENT` | 4 | 9.5% | Yes (implementation mapped) |
| `IMPROVE` | 15 | 35.7% | Yes (implementation mapped) |
| `REWRITE` | 5 | 11.9% | Yes (implementation mapped) |
| `ADAPT` | 2 | 4.8% | Yes (implementation mapped) |
| `MIGRATE` | 2 | 4.8% | Yes (implementation mapped) |
| `DEFERRED_CUSTOM_CONTENT` | 2 | 4.8% | No (gated behind disabled `custom-items` feature) |
| `DEFERRED_COMFORT_1_7` | 1 | 2.4% | No (storage and formats deferred) |
| `DEFERRED_AUTHORIZATION` | 2 | 4.8% | No (owner deployment authorization gate) |
| `OBSOLETE` | 8 | 19.0% | No (retired insecure / third-party behavior) |
| `BLOCKED` | 1 | 2.4% | No (no project-owned Android APK/signing key) |

The 42 entries include 28 in-scope implementation mappings. The remaining 14 cover exclusions and dependencies. This count includes existing code and requirements originating outside Wureta. The regression report describes actual test coverage.

---

## Detailed 42-Feature Inventory (`WH-01`–`WH-42`)

### 1. Transport, TLS & Configuration (`WH-01`–`WH-07`)

#### `WH-01` — HTTPS TLS 1.2/1.3 Listener & Rustls Transport
- **Legacy Source**: `rust/src/security/tls.rs`, `rust/src/main.rs`
- **Intended Behavior**: Terminate TLS 1.2/1.3 using Rustls (`ring`) and serve HTTP requests with bounded connection and handshake concurrency.
- **Dependencies**: `tokio`, `tokio-rustls`, `hyper`, `comfort-security::tls`
- **Security Requirements**: Enforce `0600` private-key permissions on Unix, reject expired leaf certificates at preflight, bound handshake time (`<= 3s` default), and support optional mTLS (`origin_pull_ca`).
- **Existing Nemo Equivalent**: `src/gateway/tls.rs` (`TlsCertManager`, HTTP/1.1 + HTTP/2 ALPN)
- **Migration Strategy**: `IMPROVE`
- **Improvements**: Added HTTP/2 multiplexing (`h2`), TLS handshake duration histogram in `src/observability/`, atomic staged `SIGHUP` certificate/SNI swap (`tls_generation`), and Comfort mTLS origin-pull support.
- **Implementation Status**: `IMPLEMENTED`
- **Test Status**: `INTEGRATION_VERIFIED`
- **Remaining Limitations**: Automated ACME issuance remains intentionally external to the gateway binary.

#### `WH-02` — Multi-SNI Certificate Resolution
- **Legacy Source**: `rust/src/security/tls.rs`, `rust/src/core/gtconfig.rs` (`<prefix>_domain`)
- **Intended Behavior**: Present domain-specific X.509 certificates based on TLS ClientHello SNI.
- **Dependencies**: `comfort-security::tls::TlsCertManager`
- **Security Requirements**: Lowercase deterministic hostname matching, up to 128 SNI entries, all-or-nothing batch validation on `SIGHUP` reload.
- **Existing Nemo Equivalent**: `Config.sni` + `src/gateway/tls.rs`
- **Migration Strategy**: `ALREADY_PRESENT`
- **Improvements**: Batch atomic swap prevents partial certificate rotation when one SNI key is mismatched.
- **Implementation Status**: `IMPLEMENTED`
- **Test Status**: `INTEGRATION_VERIFIED`
- **Remaining Limitations**: Wildcard SNI requires explicit hostname entries per configured login/discovery host.

#### `WH-03` — Plaintext HTTP Listener (`http_port`)
- **Legacy Source**: `rust/src/security/tls.rs`, `rust/src/http/aio.rs`
- **Intended Behavior**: Optional unencrypted port 80 HTTP listener rejecting `/player/*` with `403 Login requires HTTPS.`
- **Dependencies**: None
- **Security Requirements**: Never expose authentication, cookies, or discovery to plaintext downgrade or MITM injection.
- **Existing Nemo Equivalent**: None (HTTPS-only listener; plaintext bytes rejected immediately on TLS port)
- **Migration Strategy**: `OBSOLETE`
- **Improvements**: Eliminated plaintext HTTP attack surface completely; `tests/https.sh` verifies plaintext HTTP on the listener never receives an `HTTP/` response.
- **Implementation Status**: `DEFERRED` (Retired permanently as `OBSOLETE`)
- **Test Status**: `NOT_TESTED`
- **Remaining Limitations**: None.

#### `WH-04` —Configuration Preflight (`--check-config`)
- **Legacy Source**: `rust/src/main.rs`, `rust/src/core/config.rs`
- **Intended Behavior**: Validate configuration files and TLS material offline and exit without binding sockets.
- **Dependencies**: `src/configuration/`, `src/gateway/tls.rs`, `src/content/catalog.rs`
- **Security Requirements**: `#[serde(deny_unknown_fields)]`, 16 KiB config cap, certificate expiry & `0600` key check, catalog compatibility preflight.
- **Existing Nemo Equivalent**: `nemo --check-config CONFIG.json`
- **Migration Strategy**: `IMPROVE`
- **Improvements**: Outputs structured JSON (`event: "config_valid"`) including deployment mode, TLS remaining lifetime, mTLS state, Turnstile state, maintenance mode, and official `items.dat` compatibility state.
- **Implementation Status**: `IMPLEMENTED`
- **Test Status**: `INTEGRATION_VERIFIED`
- **Remaining Limitations**: Offline preflight intentionally does not probe live Kelp or external network reachability.

#### `WH-05` — Legacy Dual `config.txt` + `db/config.json` Precedence & `bind_retry_sec`
- **Legacy Source**: `rust/src/core/gtconfig.rs`, `rust/src/core/config.rs`
- **Intended Behavior**: Parse GTYD `key|value` `config.txt` alongside live-reloaded `db/config.json` and retry busy ports.
- **Dependencies**: None
- **Security Requirements**: Deterministic, auditable configuration with zero silent fallback or live unvalidated disk reads on every request.
- **Existing Nemo Equivalent**: Single strict JSON `CONFIG.json` (`src/configuration/mod.rs`) + explicit `SIGHUP` reload
- **Migration Strategy**: `OBSOLETE`
- **Improvements**: Replaced per-request disk reads and conflicting `config.txt` overrides with one validated configuration contract.
- **Implementation Status**: `DEFERRED` (Retired permanently as `OBSOLETE`)
- **Test Status**: `NOT_TESTED`
- **Remaining Limitations**: None.

#### `WH-06` — Vendor Startup Call-Home (`script.google.com` & `api.ipify.org`)
- **Legacy Source**: `rust/src/http/vendor.rs`
- **Intended Behavior**: Query `api.ipify.org` and an embedded Google Apps Script token on startup to register host IP and version.
- **Dependencies**: None
- **Security Requirements**: Zero unauthorized outbound telemetry or host IP disclosure.
- **Existing Nemo Equivalent**: None (100% offline startup)
- **Migration Strategy**: `OBSOLETE`
- **Improvements**: Completely removed third-party startup call-home and hardcoded external script tokens.
- **Implementation Status**: `DEFERRED` (Retired permanently as `OBSOLETE`)
- **Test Status**: `NOT_TESTED`
- **Remaining Limitations**: None.

#### `WH-07` — Configurable Deployment Profiles (`local`, `private_staging`, `wireguard_qa`, `reverse_proxy`, `cloudflare`, `direct_https`)
- **Legacy Source**: `rust/src/security/protect.rs`, `rust/src/core/config.rs`
- **Intended Behavior**: Configure listener and proxy trust behavior for local dev, staging, WireGuard tunnels, reverse proxies, Cloudflare, or explicit direct HTTPS.
- **Dependencies**: `src/configuration/mod.rs`, `comfort-security::proxy::TrustedProxyPolicy`
- **Security Requirements**: Default to loopback-only (`local`), forbid `0.0.0.0`/`::` unspecified binds, require explicit `trusted_proxies` in proxy modes, and require explicit `direct_https` opt-in for non-private direct listeners.
- **Existing Nemo Equivalent**: `DeploymentMode` in `src/configuration/mod.rs`
- **Migration Strategy**: `IMPROVE`
- **Improvements**: Added `private_staging` (alias compatible with `private_qa`) and explicit `direct_https` opt-in while preserving strict loopback defaults.
- **Implementation Status**: `IMPLEMENTED`
- **Test Status**: `INTEGRATION_VERIFIED`
- **Remaining Limitations**: Public deployments still require upstream L3/L4 DDoS filtering.

---

### 2. Discovery, Maintenance, Status & Prohibited Legacy Endpoints (`WH-08`–`WH-15`)

#### `WH-08` — Discovery Endpoint (`POST /growtopia/server_data.php`)
- **Legacy Source**: `rust/src/http/app.rs`, `rust/src/core/config.rs`
- **Intended Behavior**: Serve `server|...\nport|...\ntype|1\nloginurl|...\nmeta|...\nRTENDMARKERBS1001` with `Cache-Control: no-store`.
- **Dependencies**: `src/routing/`, `src/maintenance/`
- **Security Requirements**: Pre-validated record grammar preventing CR/LF record injection, `405` with `Allow: POST` on non-POST methods, `413` above `max_post_bytes`, `no-store` headers.
- **Existing Nemo Equivalent**: `src/content/discovery.rs` / `src/content/`
- **Migration Strategy**: `IMPROVE`
- **Improvements**: Zero per-request disk I/O (`3.9 µs` server Pulse mean), dynamic maintenance overlay support via `SIGHUP`, and optional beta server records (`<= 4` validated endpoints).
- **Implementation Status**: `IMPLEMENTED`
- **Test Status**: `INTEGRATION_VERIFIED`
- **Remaining Limitations**: None.

#### `WH-09` — Client User-Agent Validation (`require_client_ua` / `client_ua`)
- **Legacy Source**: `rust/src/http/app.rs` (`client_matches`, `learn_client`)
- **Intended Behavior**: Restrict `server_data.php` to expected game client `User-Agent` markers (`UbiServices` / `Growtopia` or custom marker).
- **Dependencies**: `src/content/discovery.rs`
- **Security Requirements**: Never auto-learn arbitrary unauthenticated User-Agent strings from network traffic (which allowed cache/table pollution in legacy AIO); support deterministic `require_client_ua` and optional pinned `client_ua` substring.
- **Existing Nemo Equivalent**: `discovery.require_client_ua`
- **Migration Strategy**: `ADAPT`
- **Improvements**: Added optional explicit `discovery.client_ua` substring alongside `require_client_ua` while removing unauthenticated UA auto-learning.
- **Implementation Status**: `IMPLEMENTED`
- **Test Status**: `AUTOMATED_VERIFIED`
- **Remaining Limitations**: User-Agent filtering remains a protocol compatibility check, not cryptographic client attestation.

#### `WH-10` — Maintenance Mode Subsystem (`#maint|`, Auth Gate & Dark Ocean Maintenance UI)
- **Legacy Source**: `rust/src/core/config.rs` (`maintenance`, `maintenance_message`)
- **Intended Behavior**: Advertise `#maint|<message>` in `server_data.php` and restrict new player logins cleanly during maintenance windows.
- **Dependencies**: `src/maintenance/mod.rs`, `src/authentication/ui.rs`
- **Security Requirements**: Block new logins/registrations with `503 Service Unavailable` (`Retry-After`) and a clear Dark Ocean maintenance view when `maintenance.block_auth` is active, while keeping `/healthz` (`200`) and `/player/logout` revocation functional; reloadable on `SIGHUP`.
- **Existing Nemo Equivalent**: Static `discovery.maintenance` line only
- **Migration Strategy**: `IMPROVE`
- **Improvements**: Promoted to a dedicated `src/maintenance/` module coordinating discovery `#maint|`, `/player/*` login restriction, Dark Ocean maintenance page, `/api/status` reporting, and live `SIGHUP` updates.
- **Implementation Status**: `IMPLEMENTED`
- **Test Status**: `INTEGRATION_VERIFIED`
- **Remaining Limitations**: Active ENet world kicking during maintenance remains Kelp's authoritative responsibility.

#### `WH-11` — Public Gateway Status Page & `GET /api/status`
- **Legacy Source**: `rust/src/http/landing.rs` (`GET /`, `GET /index.html`, `GET /api/status`)
- **Intended Behavior**: Provide an operator-configurable browser status page and 1-second-cached JSON status summary showing server availability, maintenance state, and connection health.
- **Dependencies**: `src/observability/status.rs`, `src/authentication/ui.rs`
- **Security Requirements**: Opt-in via `status_page.enabled` (default `false`), isolated `Status` route Shield budget, 1-second cached snapshot, CSP nonce/hash hardened Dark Ocean HTML, and **strict redaction** (never exposes offender IPs, subnets, TLS fingerprints, or internal file paths).
- **Existing Nemo Equivalent**: `/healthz` and `/readyz` plain-text probes only
- **Migration Strategy**: `ADAPT`
- **Improvements**: Rebuilt in Kelp Dark Ocean visual theme with zero attacker-IP leakage, reporting gateway health, Kelp control readiness, maintenance state, official catalog compatibility status, and aggregate request/connection counters.
- **Implementation Status**: `IMPLEMENTED`
- **Test Status**: `INTEGRATION_VERIFIED`
- **Remaining Limitations**: Disabled by default until enabled in `CONFIG.json`.

#### `WH-12` — Root CA, `.mobileconfig` & Self-Elevating Hosts Installers (`/download/wureta-*`, `/hosts`, `/android`)
- **Legacy Source**: `rust/src/http/landing.rs`
- **Intended Behavior**: Distribute custom root CAs, Apple `.mobileconfig` profiles, and `sudo`/Administrator hosts-file modification scripts mapping official third-party domain names.
- **Dependencies**: None
- **Security Requirements**: Prohibited endpoint impersonation and client OS trust-store tampering (`Section 02` & `Section 04`).
- **Existing Nemo Equivalent**: None
- **Migration Strategy**: `DEFERRED_AUTHORIZATION`
- **Improvements**: Excluded completely; Nemo uses standard TLS certificates for its own configured `login_host` authority.
- **Implementation Status**: `DEFERRED`
- **Test Status**: `NOT_TESTED`
- **Remaining Limitations**: Local QA hosts mapping remains manual operator setup (`README.md`).

#### `WH-13` — Built-In DNS-over-HTTPS & Forwarding Resolver (`/dns-query`, `/dns-query/full`)
- **Legacy Source**: `rust/src/http/doh.rs`, `rust/src/http/landing.rs`
- **Intended Behavior**: Answer RFC 8484 DNS queries for official game domains and forward arbitrary DNS queries to external resolvers.
- **Dependencies**: None
- **Security Requirements**: Prevent open-resolver amplification and unauthorized domain interception.
- **Existing Nemo Equivalent**: None
- **Migration Strategy**: `OBSOLETE`
- **Improvements**: Permanently retired from Nemo.
- **Implementation Status**: `DEFERRED` (Retired permanently as `OBSOLETE`)
- **Test Status**: `NOT_TESTED`
- **Remaining Limitations**: None.

#### `WH-14` — Official Server Relay, Packet Scraper, Crawler & Live Upstream Mirror (`scrape/*`, `server_data_file`, `mirror_dir`, `upstream_insecure`)
- **Legacy Source**: `rust/src/scrape/*`, `rust/src/http/app.rs`, `tools/official-mode.sh`
- **Intended Behavior**: Relay official discovery responses, crawl/extract third-party CDN builds, and bypass upstream TLS certificate verification.
- **Dependencies**: None
- **Security Requirements**: Strictly prohibited by Section 02 ("Do not implement unauthorized downloading, modification, redistribution, endpoint impersonation or extraction of proprietary content") and SSRF/MITM rules.
- **Existing Nemo Equivalent**: Verified-TLS-only `cache_origin` with explicit allowlisted keys
- **Migration Strategy**: `OBSOLETE`
- **Improvements**: Permanently excluded; `cache_origin` requires valid X.509 verification and explicit key allowlists.
- **Implementation Status**: `DEFERRED` (Retired permanently as `OBSOLETE`)
- **Test Status**: `NOT_TESTED`
- **Remaining Limitations**: None.

#### `WH-15` — Traffic Capture NDJSON Download Endpoint (`/capture`)
- **Legacy Source**: `rust/src/http/app.rs` (`CaptureState`)
- **Intended Behavior**: Expose recorded traffic `.ndjson` files over HTTP with a static bearer token.
- **Dependencies**: None
- **Security Requirements**: Never expose diagnostic traffic captures or raw session metadata over public HTTP listeners.
- **Existing Nemo Equivalent**: None (`SIGUSR1` emits aggregate secret-free counters to local stdout only)
- **Migration Strategy**: `OBSOLETE`
- **Improvements**: Eliminated HTTP capture download surface completely.
- **Implementation Status**: `DEFERRED` (Retired permanently as `OBSOLETE`)
- **Test Status**: `NOT_TESTED`
- **Remaining Limitations**: None.

---

### 3. Authentication, Sessions, Tickets, Logout & Dark Ocean UI (`WH-16`–`WH-25`)

#### `WH-16` — Login & Registration Dashboard (`GET/POST /player/login/dashboard`)
- **Legacy Source**: `rust/src/http/aio.rs`, `deploy/pterodactyl/dashboard.html`
- **Intended Behavior**: Render the interactive HTML login/registration view inside the game WebView or browser, supporting saved-session continuation.
- **Dependencies**: `src/authentication/ui.rs`, `src/sessions/`
- **Security Requirements**: Per-response 32-char CSPRNG CSP nonce, `__Host-nemo_form` `HttpOnly; Secure; SameSite=Strict` CSRF binding, zero base64 credential reflection, independent service branding (never impersonating Ubisoft/third-party login pages).
- **Existing Nemo Equivalent**: `src/dashboard.html` + `src/authentication/`
- **Migration Strategy**: `IMPROVE`
- **Improvements**: Redesigned in Kelp's **Dark Ocean** design system (`#0B1728` Deep Navy, `#132940`/`#1C3B54` surfaces, `#35D6A0` Emerald primary CTA, `#55D9FF` Cyan focus, `#F1F7FF` Soft White, `#FFD166` Gold accents, `#FF6577` Danger), adding accessible error/expired/unavailable/maintenance states, account-switching action, recovery & account-management links, mobile-friendly >=44px touch targets, and `prefers-reduced-motion` support while keeping `<form>` DOM order 100% compatible with `tests/webview.swift` and stock WebViews.
- **Implementation Status**: `IMPLEMENTED`
- **Test Status**: `INTEGRATION_VERIFIED`
- **Remaining Limitations**: Stock client visual rendering across Windows/Android/iOS remains a `CLIENT_VERIFIED` staging gate.

#### `WH-17` — Credential Validation & Opaque Single-Use Ticket Issuance (`POST /player/growid/login/validate`)
- **Legacy Source**: `rust/src/http/aio.rs` (`growid_validate`)
- **Intended Behavior**: Validate player login/registration submissions and return JSON `{"status":"success","message":"Account Validated.","token":"...","url":"","accountType":"growtopia","accountAge":2}` as `text/html`.
- **Dependencies**: `src/authentication/`, `src/tickets/`, `src/integration/`
- **Security Requirements**: Never embed passwords in tokens; decode forms strictly into `Zeroizing<String>`; enforce `Origin`/`Host`/`_token` CSRF; issue single-use Kelp game tickets via UID-verified Unix socket (`op 1`/`op 3`/`op 7`).
- **Existing Nemo Equivalent**: `src/authentication/mod.rs`
- **Migration Strategy**: `REWRITE`
- **Improvements**: Eliminated legacy base64 plaintext-password token format; integrated Kelp `op 7` explained refusal (`UNKNOWN_ACCOUNT` vs `WRONG_PASSWORD` vs `INDETERMINATE`) with seamless `op 3` fallback and optional `password_confirmation` match checking on registration.
- **Implementation Status**: `IMPLEMENTED`
- **Test Status**: `INTEGRATION_VERIFIED`
- **Remaining Limitations**: Single serialized Kelp Argon2id worker per Unix socket by design (`11s` timeout).

#### `WH-18` — Account Registration & GrowID Validation (`type=reg`)
- **Legacy Source**: `rust/src/http/aio.rs` (`WURETA_GROWID_INDEX`)
- **Intended Behavior**: Validate GrowID syntax, confirm uniqueness, and register a new player account.
- **Dependencies**: `src/accounts/`, `src/integration/` (Kelp `op 1` + `op 7`/`op 3`)
- **Security Requirements**: 3–20 ASCII alphanumeric characters, 12–128 byte password, optional `password_confirmation` equality check, authoritative case-insensitive uniqueness in Kelp (eliminating flat-file `WURETA_GROWID_INDEX` race conditions), enumeration-resistant refusal responses, and `device::Guard` registration rate limits (`3` per form/device, `12` per `/24` or `/64` per 10m).
- **Existing Nemo Equivalent**: `src/authentication/mod.rs` + `src/accounts/mod.rs`
- **Migration Strategy**: `REWRITE`
- **Improvements**: Zero duplicate account index files; atomic Kelp registration + ticket issuance without auto-retry hazards.
- **Implementation Status**: `IMPLEMENTED`
- **Test Status**: `INTEGRATION_VERIFIED`
- **Remaining Limitations**: If `op 1` succeeds and follow-up `op 3`/`op 7` hits a timeout, operator guidance instructs signing in rather than blindly re-registering.

#### `WH-19` — Guest Login (`type=guest`)
- **Legacy Source**: `rust/src/http/aio.rs` (`enable_guest_login`)
- **Intended Behavior**: Issue unauthenticated `&guest=1` tokens without an account or password.
- **Dependencies**: None
- **Security Requirements**: Kelp requires authenticated, persisted player identities for world permissions, moderation, and inventory safety.
- **Existing Nemo Equivalent**: None (rejected with `400 Bad Request`)
- **Migration Strategy**: `OBSOLETE`
- **Improvements**: Retired unauthenticated guest sessions so every gameplay session maps to an auditable Kelp `AccountId`.
- **Implementation Status**: `DEFERRED` (Retired permanently as `OBSOLETE`)
- **Test Status**: `NOT_TESTED`
- **Remaining Limitations**: None.

#### `WH-20` — Checktoken Redirect & Rotating Browser Session Restoration (`/player/growid/checktoken` -> `/player/growid/validate/checktoken`)
- **Legacy Source**: `rust/src/http/aio.rs` (`check_token`)
- **Intended Behavior**: `307 Temporary Redirect` preserving POST to `/player/growid/validate/checktoken` to issue a fresh game ticket from saved session state.
- **Dependencies**: `src/sessions/`, `src/integration/` (Kelp `op 4` & `op 6`)
- **Security Requirements**: Never replay encoded credentials from `refreshToken` body; authorize strictly from rotating `__Host-nemo_session-<gen>` `HttpOnly; Secure` cookie (default `900s`, configurable `session_ttl_secs` up to 90 days when paired with Kelp `KELP_QA_REMEMBER_DAYS`), rotating generation suffix on every refresh.
- **Existing Nemo Equivalent**: `src/authentication/mod.rs` + `src/sessions/mod.rs`
- **Migration Strategy**: `IMPROVE`
- **Improvements**: Configurable `session_ttl_secs` (default `900s`) and `logout_ttl_secs` (default `86,400s`), generation rotation, and explicit session-expired UI state.
- **Implementation Status**: `IMPLEMENTED`
- **Test Status**: `INTEGRATION_VERIFIED`
- **Remaining Limitations**: Cookieless native HTTP client stacks require loopback `qa-native-refresh` (`op 6`) until stock cross-platform native grant storage is finalized.

#### `WH-21` — WebView Validation Close Endpoint (`GET /player/validate/close`)
- **Legacy Source**: `rust/src/http/aio.rs`
- **Intended Behavior**: Return `<script>window.close();</script>` to close the native client login WebView.
- **Dependencies**: `src/routing/`
- **Security Requirements**: Hardened `no-store`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`.
- **Existing Nemo Equivalent**: `src/main.rs` `/player/validate/close`
- **Migration Strategy**: `ALREADY_PRESENT`
- **Improvements**: Preserved exact WebView compatibility with hardened response headers.
- **Implementation Status**: `IMPLEMENTED`
- **Test Status**: `NOT_TESTED`
- **Remaining Limitations**: None.

#### `WH-22` — Generation-Isolated Logout & Retryable 24h Logout Cookie (`POST /player/logout`)
- **Legacy Source**: Nemo/Kelp 0.9 architectural addition (absent in legacy Wureta AIO)
- **Intended Behavior**: Revoke active Kelp browser/remembered grants (`op 5`) even after the 15-minute session cookie expires, without invalidating newer sessions.
- **Dependencies**: `src/sessions/`, `src/integration/`
- **Security Requirements**: Separate 24h `__Host-nemo_logout-<gen>` cookie (never usable for session resume), `Nemo-Logout-Id` + CSRF `_token` constant-time binding, cookie retention on `503`/`504` for safe retry, idempotent `204` on already-cleared jar.
- **Existing Nemo Equivalent**: `src/sessions/mod.rs`
- **Migration Strategy**: `ALREADY_PRESENT`
- **Improvements**: Integrated directly into the Dark Ocean Account Management & Switch Account UI flows.
- **Implementation Status**: `IMPLEMENTED`
- **Test Status**: `INTEGRATION_VERIFIED`
- **Remaining Limitations**: None.

#### `WH-23` — Account Switching, Account Management & Controlled Recovery UI (`/player/account`, `/player/recover`)
- **Legacy Source**: Sections 04, 07, 17 (replacing ad-hoc legacy dashboard saved-account clear & external support links)
- **Intended Behavior**: Provide players an authenticated/cookie-aware Account Management & Switch Account view (`GET /player/account`, `POST /player/account/switch`) and a controlled, enumeration-safe Account Recovery workflow (`GET/POST /player/recover`) aligned with Kelp's zero-email/zero-third-party-credential model.
- **Dependencies**: `src/accounts/`, `src/authentication/ui.rs`, `src/sessions/`
- **Security Requirements**: CSRF + `Origin` protection on `POST /player/account/switch` (revokes current Kelp session when reachable or clears local cookies cleanly to switch GrowIDs), enumeration-resistant `POST /player/recover` (validates GrowID syntax, applies rate limits, never reveals whether a GrowID exists, never collects Ubisoft or unverified third-party credentials, and directs players through operator-configured Kelp recovery policy).
- **Existing Nemo Equivalent**: Partial (`qa-native-refresh` dashboard clear only)
- **Migration Strategy**: `MIGRATE`
- **Improvements**: Clean Dark Ocean pages for Account Management, Account Switching, Session Expiration, and Controlled Recovery with full keyboard accessibility.
- **Implementation Status**: `IMPLEMENTED`
- **Test Status**: `INTEGRATION_VERIFIED`
- **Remaining Limitations**: Self-service email/code password reset awaits future Kelp recovery-token persistence (documented in `KELP_SERVICE_CONTRACT.md`).

#### `WH-24` — Kelp Explained Login Refusal Integration (`Kelp Control v1 op 7`)
- **Legacy Source**: `Kelp-next` commit `7294c84` (`EXPLAINED = 7`) + Wureta Shield game-reported wrong-password lockout concept (`rust/src/security/shield_core.rs`)
- **Intended Behavior**: Distinguish `UNKNOWN_ACCOUNT` (`[0, 1]`), `WRONG_PASSWORD` (`[0, 2]`), and `INDETERMINATE` (`[0, 0]`, e.g. busy/banned) over the private Unix control socket so only genuine wrong-password attempts trigger per-account lockout while keeping public HTTP responses enumeration-safe.
- **Dependencies**: `src/integration/mod.rs`, `src/accounts/mod.rs`, `src/observability/mod.rs`
- **Security Requirements**: Outward HTTP response must remain identical (`401`) for unknown account and wrong password; auto-fallback to `op 3` if paired with an older Kelp binary that closes EOF on `op 7`.
- **Existing Nemo Equivalent**: `op 3` binary `[0]` refusal only
- **Migration Strategy**: `MIGRATE`
- **Improvements**: Eliminates false per-account lockout on nonexistent accounts or busy workers while maintaining `/24` & `/64` subnet spray detection and backward compatibility with `op 3` Kelp binaries.
- **Implementation Status**: `IMPLEMENTED`
- **Test Status**: `INTEGRATION_VERIFIED`
- **Remaining Limitations**: Requires Kelp `7294c84+` for explained refusal codes (gracefully degrades to `op 3` on older Kelp).

#### `WH-25` — Android App-Scoped Certificate Trust (`Blocker W17`)
- **Legacy Source**: `docs/HTTPS-AIO.md` (`Blocker W17: aplikasi Android`)
- **Intended Behavior**: App-scoped CA or official domain certificate trust on stock Android clients without third-party hosts/VPN tools.
- **Dependencies**: Project-owned Android client APK & signing key (outside Nemo)
- **Security Requirements**: Do not bundle unauthorized APKs or private signing keys.
- **Existing Nemo Equivalent**: Documented external blocker (`BLOCKERS.md`)
- **Migration Strategy**: `BLOCKED`
- **Improvements**: Explicitly separated from gateway server correctness.
- **Implementation Status**: `BLOCKED`
- **Test Status**: `NOT_TESTED`
- **Remaining Limitations**: Awaits owner decision on authorized client packaging.

---

### 4. Security, Rate Limiting, Cloudflare & Risk Providers (`WH-26`–`WH-35`)

#### `WH-26` — Trusted Proxy & Cloudflare Client IP Attribution (`CF-Connecting-IP`, `X-Forwarded-For`)
- **Legacy Source**: `rust/src/security/protect.rs`, `rust/src/security/protect.rs`
- **Intended Behavior**: Restore real client IPv4/IPv6 address and country behind trusted reverse proxies or Cloudflare edges.
- **Dependencies**: `comfort-security::proxy::TrustedProxyPolicy`, `src/providers/cloudflare.rs`
- **Security Requirements**: Ignore all forwarding headers from untrusted socket peers; fail closed (`400`) on missing, duplicate, or conflicting forwarding headers from trusted peers; canonicalize IPv4-mapped IPv6 (`::ffff:a.b.c.d`).
- **Existing Nemo Equivalent**: `src/security/mod.rs` + `src/providers/cloudflare.rs`
- **Migration Strategy**: `ALREADY_PRESENT`
- **Improvements**: Strict mode separation (`cloudflare` vs `reverse_proxy`) prevents header-family confusion.
- **Implementation Status**: `IMPLEMENTED`
- **Test Status**: `INTEGRATION_VERIFIED`
- **Remaining Limitations**: Live Cloudflare edge routing verification awaits owner staging zone.

#### `WH-27` — HAProxy PROXY Protocol v1/v2 Pre-TLS Header Parsing
- **Legacy Source**: `rust/src/security/protect.rs` (trusted HTTP proxy context only, no verified pre-TLS parser)
- **Intended Behavior**: Parse raw TCP PROXY v1/v2 headers before the TLS ClientHello when fronted by L4 TCP proxies (e.g. TCPShield / HAProxy TCP mode).
- **Dependencies**: None
- **Security Requirements**: Must never allow untrusted peers to inject pre-TLS PROXY headers.
- **Existing Nemo Equivalent**: L7 HTTPS reverse-proxy (`X-Forwarded-For` / `CF-Connecting-IP` + mTLS `origin_pull_ca`) and L4 WireGuard (`wireguard_qa`)
- **Migration Strategy**: `DEFERRED_AUTHORIZATION`
- **Improvements**: Documented in `DEFERRED_FEATURES.md`; Comfort 1.7 deployments use Cloudflare L7 HTTPS + Authenticated Origin Pulls or WireGuard QA.
- **Implementation Status**: `DEFERRED`
- **Test Status**: `NOT_TESTED`
- **Remaining Limitations**: Enable only if an L4 TCP-passthrough proxy topology is later authorized.

#### `WH-28` — Layered Per-Route Token-Bucket Rate Limiting & Per-IP/Subnet Connection Caps
- **Legacy Source**: `rust/src/security/protect.rs`, `rust/src/security/harden.rs`
- **Intended Behavior**: Enforce independent rate and connection limits per IP, per `/24` or `/64` subnet, and per route category so content or status floods never starve login or discovery.
- **Dependencies**: `comfort-security::shield::ShieldEngine`, `src/security/mod.rs`
- **Security Requirements**: Bounded fixed-capacity tables (`16,384` Shield entries), RAII connection lease release, explicit `Retry-After` header on `429`/`503`, NAT-friendly subnet multipliers so shared networks do not penalize unrelated players.
- **Existing Nemo Equivalent**: `src/security/mod.rs` (`RouteClass` + `ConnectionLease`)
- **Migration Strategy**: `IMPROVE`
- **Improvements**: Added `Status` and `Recovery` route classification, per-subnet active connection cap (`max_connections_per_subnet`), `Retry-After` headers on rate/overload responses, and false-positive/rate-limit observability counters.
- **Implementation Status**: `IMPLEMENTED`
- **Test Status**: `INTEGRATION_VERIFIED`
- **Remaining Limitations**: Link-saturating volumetric L3/L4 floods still require upstream network scrubbing.

#### `WH-29` — Hysteresis Overload Shedding & Temporary Cooldowns (Replacing Tarpit/Silent-Drop)
- **Legacy Source**: `rust/src/security/protect.rs` (`attack_mode`, `tarpit_secs`, `silent_drop`)
- **Intended Behavior**: Shed abusive floods and temporarily block repeat offenders during traffic spikes, then recover automatically when traffic subsides.
- **Dependencies**: `comfort-security::shield::ShieldEngine`, `comfort-security::firewall::AppFirewallFallback`
- **Security Requirements**: Never hold 2,000 sockets open in a 5–30s tarpit (which causes self-inflicted file-descriptor and RAM exhaustion); shed excess load immediately with `Connection: close` and bounded 1,024-entry temporary cooldowns.
- **Existing Nemo Equivalent**: `AppFirewallFallback` + Comfort Shield hysteresis (`85%` enter / `70%` exit)
- **Migration Strategy**: `REWRITE`
- **Improvements**: Zero tarpit FD retention; fast deterministic recovery verified after overload ceases.
- **Implementation Status**: `IMPLEMENTED`
- **Test Status**: `AUTOMATED_VERIFIED`
- **Remaining Limitations**: None.

#### `WH-30` — Request Hygiene, Encoded Traversal, Forward-Proxy & Smuggling Defense
- **Legacy Source**: `rust/src/security/harden.rs`, `rust/src/http/app.rs`
- **Intended Behavior**: Reject malformed targets, forward-proxy probes (`CONNECT`, absolute URIs, `Proxy-Authorization`, `Proxy-Connection`), encoded path traversal (`..`, `\`, `%2e%2e`, `%5c`, `%00`), duplicate critical headers, and `Content-Length` + `Transfer-Encoding` smuggling before reading bodies.
- **Dependencies**: `src/security/mod.rs`
- **Security Requirements**: Constant-time/zero-regex single-pass inspection before body allocation; record hygiene strikes toward temporary cooldown.
- **Existing Nemo Equivalent**: `validate_hygiene` in `src/security/mod.rs`
- **Migration Strategy**: `IMPROVE`
- **Improvements**: Expanded `validate_hygiene` with Wureta's percent-encoded `%00`, `%2e`, `%5c` traversal detection, `CONNECT`/`TRACE` & forward-proxy header (`Proxy-Authorization`, `Proxy-Connection`, absolute-form URI) blocking, and duplicate `Content-Type`/`Origin`/`User-Agent`/`Authorization` checks alongside cache-poisoning header rejection.
- **Implementation Status**: `IMPLEMENTED`
- **Test Status**: `AUTOMATED_VERIFIED`
- **Remaining Limitations**: None.

#### `WH-31` — Account Brute-Force, Subnet Spray & Device Abuse Protection (Replacing Shared File Ban Graph)
- **Legacy Source**: `rust/src/security/shield_core.rs`, `rust/src/security/shield.rs`
- **Intended Behavior**: Prevent brute-force password guessing, credential stuffing, and multi-account registration spam without collateral bans on CGNAT/shared networks.
- **Dependencies**: `src/accounts/mod.rs`, `src/security/device.rs`
- **Security Requirements**: Never store raw usernames/HWIDs in logs or unencrypted shared files; never auto-ban entire subnets or victim accounts permanently; key counters on ephemeral per-process HMAC-SHA256 tags; enforce bounded 4,096-entry tables.
- **Existing Nemo Equivalent**: `src/accounts/mod.rs` + `src/security/device.rs`
- **Migration Strategy**: `REWRITE`
- **Improvements**: Combined with Kelp `op 7` so only genuine wrong passwords trigger progressive account cooldown (`2s..60s`), while `/24` & `/64` subnet spray (`10` distinct accounts / `60s`) and `device::Guard` protect shared networks without false permanent bans.
- **Implementation Status**: `IMPLEMENTED`
- **Test Status**: `INTEGRATION_VERIFIED`
- **Remaining Limitations**: Ephemeral counters reset on Nemo process restart; persistent account bans remain authoritative in Kelp.

#### `WH-32` — Anti-Bot Browser Challenge (Cloudflare Turnstile Replacing Custom JS SHA-256 PoW)
- **Legacy Source**: `rust/src/security/harden.rs` (`Challenge`, `wp_chal` JS SHA-256 proof-of-work)
- **Intended Behavior**: Step-up browser login/registration verification during suspicious activity or high-risk network observations without breaking non-JS machine endpoints (`server_data.php`, `checktoken`).
- **Dependencies**: `src/providers/cloudflare.rs`
- **Security Requirements**: Server-side `siteverify` validation, single-use token replay filter, hostname match, strict timeout, and `rate_limit_fallback` / `fail_closed` outage policy.
- **Existing Nemo Equivalent**: `TurnstileVerifier` in `src/providers/cloudflare.rs`
- **Migration Strategy**: `REWRITE`
- **Improvements**: Replaced custom CPU-draining mobile WebView JS proof-of-work with standard optional Cloudflare Turnstile server-side verification and automatic rate-limit fallback when offline.
- **Implementation Status**: `IMPLEMENTED`
- **Test Status**: `INTEGRATION_VERIFIED`
- **Remaining Limitations**: Live Turnstile secret verification awaits owner Cloudflare widget key.

#### `WH-33` — Offline Local IP Allowlist, Denylist & Network Intelligence Database
- **Legacy Source**: `rust/src/security/protect.rs` (`allowlist_file`, `denylist_file`, `proxies.txt`)
- **Intended Behavior**: Classify trusted QA/WireGuard networks, shared CGNAT/university/mobile ranges, known proxy ranges, and explicit allowlisted/denylisted CIDRs locally with zero external API latency and atomic reload.
- **Dependencies**: `src/providers/mod.rs` (`LocalIpDatabase`)
- **Security Requirements**: Support IPv4 & IPv6 CIDRs (`<= 4,096` rules, `<= 1 MiB`), built-in RFC 6598 CGNAT (`100.64.0.0/10`) recognition, `allowlist` bypass of external risk lookups, `denylist`/`known_abuse` temporary restriction, reloadable on `SIGHUP`.
- **Existing Nemo Equivalent**: `LocalIpDatabase` in `src/providers/mod.rs`
- **Migration Strategy**: `IMPROVE`
- **Improvements**: Added `allowlist` and `denylist` CIDR kinds alongside `qa_wireguard`, `shared_nat`, `mobile`, `university`, `vpn`, `proxy`, `hosting`, and `known_abuse`, plus live `SIGHUP` reload of `local_ip_db`.
- **Implementation Status**: `IMPLEMENTED`
- **Test Status**: `AUTOMATED_VERIFIED`
- **Remaining Limitations**: Static CIDR file updates are applied on `SIGHUP` rather than background filesystem polling.

#### `WH-34` — Modular External Risk Provider & ProxyCheck.io v3 Integration
- **Legacy Source**: `rust/src/security/layers.rs`, `rust/src/http/vendor.rs`
- **Intended Behavior**: Screen public login IPs against ProxyCheck.io v3 (and future modular providers) with bounded concurrency, TTL caching, quotas, and safe outage fallback.
- **Dependencies**: `src/providers/mod.rs`, `src/providers/risk.rs`
- **Security Requirements**: Modular `SecurityIntelligence` interface, secret key via env var only (`Zeroizing`), only the necessary client IP sent to the configured reputation provider, configurable timeout + bounded 1-retry on pre-send reset, coalesced lookups, TTL cache with hit/miss/eviction metrics, 60s circuit breaker, daily & 31-day quotas, latency & failure-rate telemetry, and no permanent VPN/proxy bans.
- **Existing Nemo Equivalent**: `ProxyCheckProvider` in `src/providers/mod.rs`
- **Migration Strategy**: `IMPROVE`
- **Improvements**: Extracted modular `SecurityIntelligence` trait, added bounded retry & provider latency/failure/cache-hit metrics, and verified timeout fallback under paired Kelp integration (Scenario Q).
- **Implementation Status**: `IMPLEMENTED`
- **Test Status**: `INTEGRATION_VERIFIED`
- **Remaining Limitations**: Live ProxyCheck.io v3 API key check deferred to owner staging (`0` paid API calls in CI).

#### `WH-35` — TLS ClientHello JA4-Style Fingerprinting
- **Legacy Source**: `rust/src/security/shield.rs` (`tls_fingerprint`, `LazyConfigAcceptor`)
- **Intended Behavior**: Compute a JA4-like ClientHello digest for direct TLS connections to ban bot TLS stacks.
- **Dependencies**: None
- **Security Requirements**: As `HTTPS-AIO.md` §8a itself noted, behind Cloudflare or reverse proxies the TLS fingerprint belongs to Cloudflare (banning it drops all players!), and stock client versions share platform WebKit/Schannel/BoringSSL fingerprints with legitimate browsers.
- **Existing Nemo Equivalent**: Comfort `TlsCertManager` + `origin_pull_ca` mTLS + per-route `ShieldEngine` + Turnstile
- **Migration Strategy**: `OBSOLETE`
- **Improvements**: Replaced high-false-positive TLS fingerprint bans with cryptographic mTLS origin pulls (`origin_pull_ca`) and account/subnet/device/Turnstile defenses.
- **Implementation Status**: `DEFERRED` (Retired as `OBSOLETE` behind Cloudflare/Comfort TLS)
- **Test Status**: `NOT_TESTED`
- **Remaining Limitations**: None.

---

### 5. Official Catalog Compatibility, CDN, Caching & Observability (`WH-36`–`WH-42`)

#### `WH-36` — Read-Only Official `items.dat` Compatibility & Legacy `/cache/gtps-v26-<hash>/...` Routing
- **Legacy Source**: `rust/src/http/aio.rs` (`legacy_cache_path`), `rust/src/scrape/official.rs`
- **Intended Behavior**: Verify compatibility of an authorized read-only official `items.dat` (or track external client-managed distribution without mirroring), coordinate expected checksum/version with Kelp, and serve authorized `/cache/gtps-item-dat/<hash>.dat` & `/cache/gtps-v26-<hash>/[game/]items.dat` paths when a local read-only file is permitted.
- **Dependencies**: `src/content/catalog.rs`, `src/cache/mod.rs`
- **Security Requirements**: Read-only inspection only; never modify, merge, scrape, or overwrite catalogs; maintain explicit `AVAILABLE`, `UNAVAILABLE`, `VERSION_MISMATCH`, `INCOMPATIBLE`, `INTEGRITY_ERROR`, and `UNKNOWN` states; surface mismatch diagnostics clearly in `--check-config`, `SIGUSR1` metrics, `/readyz` (when `require_match: true`), and `/api/status`.
- **Existing Nemo Equivalent**: Basic startup `items_dat` snapshot in `src/cache/mod.rs`
- **Migration Strategy**: `IMPROVE`
- **Improvements**: Full `CatalogCompatibility` state machine (`src/content/catalog.rs`) parsing binary `items.dat` format version (`u16` LE header) & item count (`u32` LE), computing rolling 32-bit Kelp checksum & SHA-256 digest, verifying against configured `expected_version`, `expected_checksum`, `expected_sha256`, and `supported_client_version`, and supporting `distribution: "client_managed"` (metadata-only, zero local file hosting) as well as `distribution: "authorized_local"`.
- **Implementation Status**: `IMPLEMENTED`
- **Test Status**: `INTEGRATION_VERIFIED`
- **Remaining Limitations**: Proprietary `items.dat` files are never bundled in Git or releases.

#### `WH-37` — Authorized Static & Large Asset Content Delivery (`ETag`, `Last-Modified`, `Range`, `.br`/`.gz`, 64 MiB Disk Streaming)
- **Legacy Source**: `rust/src/http/cache.rs`, `rust/src/http/gtcache.rs`, `rust/src/http/mime.rs`
- **Intended Behavior**: Serve authorized static assets with strong validators, conditional `304`, byte-range resume (`206`/`416`), precompressed sidecars, and bounded memory usage.
- **Dependencies**: `src/cache/mod.rs`, `src/content/stream.rs`
- **Security Requirements**: Strict allowlist (`cache` and `large_assets` maps; never expose arbitrary directories, Kelp databases, keys, or configs), separate 16-slot download pool so saturated downloads never block `/player/*` auth, 16 KiB disk streaming for large files up to 64 MiB, fail-closed `503` on mid-flight file truncation.
- **Existing Nemo Equivalent**: `src/cache/mod.rs` + `src/content/stream.rs`
- **Migration Strategy**: `IMPROVE`
- **Improvements**: Added cache hit, miss, and eviction telemetry counters (`src/observability/`), excluded fake `X-OpenStack-Request-Id` / `Server: nginx` spoofing headers in favor of honest RFC 9110 `Cache-Control` / `CDN-Cache-Control`, and verified interrupted download resume under paired Kelp load (Scenario U).
- **Implementation Status**: `IMPLEMENTED`
- **Test Status**: `INTEGRATION_VERIFIED`
- **Remaining Limitations**: None.

#### `WH-38` — Pooled Verified-TLS Upstream / Cloudflare R2 Origin Cache (`cache_origin`)
- **Legacy Source**: `rust/src/http/app.rs` (`upstream`), `rust/src/http/vendor.rs`
- **Intended Behavior**: Fetch allowlisted cache misses from an authorized HTTPS or Cloudflare R2 origin with coalescing, bounded LRU memory, positive/negative TTLs, and connection reuse.
- **Dependencies**: `src/cache/origin.rs`, `hyper_util::client::legacy::Client`
- **Security Requirements**: Verified TLS only (no `upstream_insecure`), reject upstream responses starting with `server|` (preventing discovery injection, matching Wureta's anti-injection safeguard!), reject redirects (`502`), strip all client cookies/auth headers, cap objects at `4 MiB` and total cache at `max_bytes` (`<= 64 MiB`), track hits/misses/evictions, and run incremental background TTL cleanup.
- **Existing Nemo Equivalent**: `src/cache/origin.rs`
- **Migration Strategy**: `IMPROVE`
- **Improvements**: Added reusable pooled HTTPS keep-alive connections to the authorized origin (eliminating per-miss TCP+TLS handshake overhead per Section 10!), added `server|` payload-injection guard from Wureta §5, added hit/miss/eviction metrics, and added incremental background expiry sweeping.
- **Implementation Status**: `IMPLEMENTED`
- **Test Status**: `INTEGRATION_VERIFIED`
- **Remaining Limitations**: Up to 64 explicit origin keys per gateway configuration.

#### `WH-39` — Custom Item Compiler & Signed Format 1 Registry (`nemo-registry`)
- **Legacy Source**: Nemo `src/registry.rs`, `src/bin/nemo-registry.rs`
- **Intended Behavior**: Offline Ed25519-signed custom item compilation and `/cache/registry/*` distribution.
- **Dependencies**: Cargo feature `custom-items` (disabled by default)
- **Security Requirements**: Must remain **disabled by default** during current official-catalog phase (`Section 02` & `Section 09`) while preserving existing owner-controlled implementation and regression tests behind `--features custom-items`.
- **Existing Nemo Equivalent**: `src/registry.rs`
- **Migration Strategy**: `DEFERRED_CUSTOM_CONTENT`
- **Improvements**: Gated behind disabled-by-default Cargo feature `custom-items`; default `nemo` binary rejects active `registry` configuration cleanly while `cargo test --locked --features custom-items` preserves 100% of existing signed-registry tests.
- **Implementation Status**: `DEFERRED` (Preserved behind `--features custom-items`)
- **Test Status**: `NOT_TESTED`
- **Remaining Limitations**: Re-enable only when owner authorizes custom item distribution.

#### `WH-40` — Optional `NMD1` Catalog Delta Updates
- **Legacy Source**: Nemo `src/delta.rs`
- **Intended Behavior**: 4 KiB-chunked SHA-256-verified binary patch installer (`nemo::delta`) and optional `registry_delta` HTTP patch serving.
- **Dependencies**: `src/delta.rs` (`registry_delta` config gated behind `custom-items`)
- **Security Requirements**: Never activate custom content distribution in default builds; require out-of-band SHA-256 target digest verification and atomic sibling rename.
- **Existing Nemo Equivalent**: `src/delta.rs`
- **Migration Strategy**: `DEFERRED_CUSTOM_CONTENT`
- **Improvements**: Core `nemo::delta` library tests remain verified while HTTP `registry_delta` activation stays gated behind `custom-items`.
- **Implementation Status**: `DEFERRED` (HTTP activation gated behind `--features custom-items`)
- **Test Status**: `NOT_TESTED`
- **Remaining Limitations**: Stock clients use full `items.dat` or official client-managed updates.

#### `WH-41` — Comfort Framework 1.7 Persistence & Archive Formats (`redb`, `.nmanifest`, `.ncache`, `.npack`, `.nsnap`, `.nbak`, Comfort Compact Format)
- **Legacy Source**: Future roadmap specifications
- **Intended Behavior**: Next-generation embedded `redb` persistence and compact binary asset containers.
- **Dependencies**: Comfort Framework 1.7 (under separate development)
- **Security Requirements**: Do not introduce speculative formats, `redb` or new PostgreSQL crates into Nemo (`Section 02` & `Section 24`).
- **Existing Nemo Equivalent**: Existing verified JSON/filesystem configuration and Kelp control v1 IPC
- **Migration Strategy**: `DEFERRED_COMFORT_1_7`
- **Improvements**: Documented cleanly in `docs/future/COMFORT_1_7_MIGRATION.md` with modular `src/` boundaries ready for future adoption.
- **Implementation Status**: `DEFERRED`
- **Test Status**: `NOT_TESTED`
- **Remaining Limitations**: Awaits Comfort 1.7 stabilization.

#### `WH-42` — Structured Low-Cardinality Observability & Incremental Background Cleanup
- **Legacy Source**: `rust/src/core/log.rs`, `rust/src/security/layers.rs`, `rust/src/http/aio.rs` (`/healthz`)
- **Intended Behavior**: Measure active connections, RPS, auth outcomes, ticket lifecycle, revocations, Kelp IPC latency, TLS handshake latency, cache hit/miss/evictions, provider latency/failures, download throughput/TTFB, RSS/CPU/pending tasks, rate limits, and errors without logging raw secrets or PII, while periodically sweeping expired in-memory tables.
- **Dependencies**: `src/observability/`, `comfort-security::metrics::SentinelMetrics`
- **Security Requirements**: Low-cardinality fixed labels only; zero credentials, cookies, tokens, or raw client IPs in logs/metrics; bounded background cleanup task terminated deterministically on graceful shutdown.
- **Existing Nemo Equivalent**: `src/observability/pulse.rs` + `SIGUSR1` `metrics`
- **Migration Strategy**: `IMPROVE`
- **Improvements**: Expanded `SIGUSR1` and shutdown telemetry (`src/observability/mod.rs`) with TLS handshake histogram, Kelp IPC latency histogram, `op 7` auth refusal breakdown, ticket/session counters, cache hit/miss/eviction ratios, provider latency/failure counters, process RSS/CPU `getrusage` snapshot, and a 30-second bounded background sweeper terminated cleanly on `SIGTERM`/`SIGINT`.
- **Implementation Status**: `IMPLEMENTED`
- **Test Status**: `INTEGRATION_VERIFIED`
- **Remaining Limitations**: External time-series scraping continues to consume stdout JSON events rather than opening an unauthenticated Prometheus port.
