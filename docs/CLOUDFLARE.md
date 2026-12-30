# Cloudflare Deployment & Turnstile Guide

Nemo supports optional Cloudflare-aware operation (`deployment_mode: "cloudflare"`) while preserving 100% offline local development when Cloudflare is not configured.

> **Plan & Operational Caveat**: Verify feature availability against your actual Cloudflare plan before deployment. Basic proxied DNS, Universal SSL, Turnstile (up to current free-tier widget/request limits), Authenticated Origin Pulls, and basic Cache Rules are available on Free/Pro plans, whereas advanced WAF managed rulesets, Enterprise Bot Management, custom cache keys, and high-volume R2 operations have plan-specific quotas or usage billing. Never modify live DNS, WAF, or production Cloudflare settings without owner authorization.

## Network Identity & Trusted Proxy Security

Nemo distinguishes three address classes:
1. **Direct Peer Address**: Kernel TCP socket peer (`peer.ip()`). Always used for pre-TLS TCP connection flood defense and `trusted_proxies` verification.
2. **Trusted Forwarded Client Address**: Extracted from `CF-Connecting-IP` (`cloudflare` mode) or `X-Forwarded-For` (`reverse_proxy` mode) **only** when the direct peer matches `trusted_proxies`.
3. **Private Tunnel Address**: Authenticated WireGuard interface peer in `wireguard_qa` mode (`KELP_TUNNEL`).

In `deployment_mode: "cloudflare"`:
- Populate `trusted_proxies` with Cloudflare's published IPv4 and IPv6 egress CIDRs **and** lock host firewall ingress (`nftables` / security group) to those exact CIDRs plus `origin_pull_ca` mTLS so attackers cannot connect directly to the origin and spoof `CF-Connecting-IP`.
- Any request from a trusted Cloudflare peer missing `CF-Connecting-IP`, carrying multiple `CF-Connecting-IP` headers, or supplying `X-Forwarded-For`-only ambiguity fails closed with `400 Bad Request`.
- Valid 2-letter `CF-IPCountry` headers (excluding `XX` / `T1` sentinel codes as normal countries) feed country-change anomaly checks in `src/identity.rs`.

## Authenticated Origin Pulls (`origin_pull_ca`)

Enable Cloudflare Authenticated Origin Pulls and set:

```json
"origin_pull_ca": "/etc/nemo/cloudflare-origin-pull-ca.pem"
```

`src/tls.rs` configures Comfort's `build_mtls_server_config`, rejecting any TLS handshake that does not present a client certificate signed by the configured CA before a single HTTP byte is parsed.

## CDN & WAF Cache Policy Alignment

Nemo emits explicit `Cache-Control` and `CDN-Cache-Control` headers so Cloudflare's edge cache and Nemo's origin stay synchronized:

| Route Pattern | Nemo Headers | Required Cloudflare Cache Rule |
|---|---|---|
| `/cache/sha256/*` | `Cache-Control: public, max-age=31536000, immutable` | **Eligible for Cache** (respect origin TTL; preserve `Accept-Encoding` & `Range`) |
| `/cache/registry/manifest.json*` | `Cache-Control: public, max-age=5, must-revalidate` + `CDN-Cache-Control: public, max-age=30, must-revalidate` | **Eligible for Cache** (respect `CDN-Cache-Control` 30s edge TTL) |
| `/player/*` | `Cache-Control: no-store` + `CDN-Cache-Control: no-store` | **Bypass Cache** (never cache login, checktoken, dashboard, or logout) |
| `/growtopia/server_data.php` | `Cache-Control: no-store` | **Bypass Cache** (POST discovery; do not apply interactive browser JS challenges!) |

**WAF / Bot Fight Note**: Stock game clients call `POST /growtopia/server_data.php`, `POST /player/growid/checktoken`, and `GET /cache/*` using non-browser HTTP stacks that cannot solve interactive Cloudflare Managed Challenges or JS Detections. Scope interactive challenges strictly to `GET /player/login/dashboard` if used, never to machine-readable discovery, checktoken, or asset routes.

## Server-Side Cloudflare Turnstile

Turnstile can be enabled for compatible browser login/registration flows (`/player/growid/login/validate`), either on every browser form submission (`always_required: true`) or dynamically only when `RiskPolicy` requests step-up verification (`always_required: false`, triggered by `RiskAction::RequireVerification`):

```json
"turnstile": {
  "enabled": true,
  "secret_key_env": "NEMO_TURNSTILE_SECRET",
  "siteverify_url": "https://challenges.cloudflare.com/turnstile/v0/siteverify",
  "timeout_ms": 1500,
  "always_required": false,
  "outage_policy": "rate_limit_fallback"
}
```

- **Secret Hygiene**: The Turnstile secret is read from environment variable `secret_key_env` into `Zeroizing<String>`—never stored in `CONFIG.json`.
- **Server-Side Checks**: Validates `success == true`, matches `hostname` against `login_host` (`expected_hostname`), passes client `remoteip`, bounds response body to `8 KiB`, and records a SHA-256 digest of each used token for 10 minutes (`<= 4,096` entries) to block single-use token replay.
- **Machine-Endpoint Exemption**: `checktoken`, `server_data.php`, `/cache/*`, and `/healthz` never require Turnstile tokens.
- **Outage Handling**: When `siteverify` times out or returns `5xx`, `"rate_limit_fallback"` degrades safely to stricter `device::Guard` registration-tier rate limits (`turnstile.fallbacks` counter), whereas `"fail_closed"` returns `503 Service Unavailable`.

## Optional Cloudflare R2 Origin

Nemo's `cache_origin` speaks standard HTTPS `GET` with configurable `host` (SNI + `Host` header) and `prefix`, allowing an authorized public/custom-domain R2 bucket to serve allowlisted `cache_origin.keys` through Nemo's coalesced LRU cache without adding AWS S3 SDK bloat or requiring cloud storage locally.
