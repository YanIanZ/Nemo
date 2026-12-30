# Behavioral Changes: Wureta HTTPS AIO vs. Nemo (Comfort 1.7)

Operators and client integrations migrating from `wureta-https` to `nemo` must account for the following intentional architectural and behavioral changes:

## 1. Authentication, Tokens & Cookies

1. **No Reusable Passwords in Game Tokens**:
   - *Wureta AIO*: Returned base64-encoded query strings containing `growId` and plaintext `password` inside `token`, and decoded `refreshToken` on `checktoken`.
   - *Nemo*: Returns an opaque, single-use, 2-minute-expiring Kelp game ticket (`op 3` / `op 7` / `op 4`) and stores the rotating session credential exclusively in `__Host-nemo_session-<gen>` (`HttpOnly; Secure; SameSite=Strict`).
2. **Explained Refusals Stay Internal (`Kelp op 7`)**:
   - *Wureta AIO*: Exposed `"That GrowID is already taken"` via `WURETA_GROWID_INDEX` and locked accounts via shared NDJSON files.
   - *Nemo*: Uses Kelp control v1 `op 7` internally so per-account progressive backoff counts only genuine `WRONG_PASSWORD` (`[0, 2]`) attempts (not `UNKNOWN_ACCOUNT` `[0, 1]` or busy/restricted `[0, 0]`), while returning uniform enumeration-resistant responses externally.
3. **24-Hour Generation-Isolated Logout**:
   - *Wureta AIO*: Had no `/player/logout` route or session revocation contract.
   - *Nemo*: Issues a separate 24-hour `__Host-nemo_logout-<gen>` cookie + `Nemo-Logout-Id` header so delayed logouts revoke the intended generation (`op 5`) even after the 15-minute session cookie expires, never invalidating a newer login generation, and preserving cookies across `503`/`504` outages for safe retry.
4. **Guest Login Retired**:
   - `type=guest` is rejected (`400 Bad Request`); all players authenticate with Kelp-owned accounts.

## 2. Network, TLS & Proxy Defaults

1. **Loopback-by-Default & HTTPS-Only**:
   - *Wureta AIO*: Bound `0.0.0.0:443` and optional plaintext `0.0.0.0:80` by default.
   - *Nemo*: Defaults to `deployment_mode: "local"` (loopback only), always rejects unspecified `0.0.0.0` / `::` binds (requiring an explicit interface IP), and never serves plaintext HTTP.
2. **Fail-Closed Proxy Attribution**:
   - *Wureta AIO*: Permitted mixed fallback across `CF-Connecting-IP`, `True-Client-IP`, `X-Real-IP`, and `X-Forwarded-For` under `real_ip_header: "auto"`.
   - *Nemo*: Enforces exact header contracts per mode (`CF-Connecting-IP` in `cloudflare` mode; single `X-Forwarded-For` in `reverse_proxy` mode) and returns `400 Bad Request` if a trusted proxy omits or duplicates the required header.
3. **Zero Socket Tarpitting**:
   - *Wureta AIO*: Held abusive sockets open for `tarpit_secs` (`5..30s`), consuming file descriptors under flood.
   - *Nemo*: Rejects immediately with `Connection: close` and Comfort `AppFirewallFallback` temporary cooldowns, keeping open FDs flat.

## 3. Content Delivery & Official Catalog Compatibility

1. **Explicit Allowlists Replace Open `public/` Directory Traversal**:
   - *Wureta AIO*: Served any file placed under `public/` or `cache/` and optionally mirrored upstream misses to `mirror_dir`.
   - *Nemo*: Serves only explicitly configured `items_dat`, `cache`, `large_assets` (64 MiB disk stream), and allowlisted `cache_origin.keys` over verified TLS. Unlisted paths return `404` immediately without touching the filesystem.
2. **Custom Items Disabled by Default; Read-Only Official Catalog Compatibility Active**:
   - Custom Format 1 `registry` / `registry_delta` distribution is compiled out of default builds (`--features custom-items` required).
   - Official `items.dat` compatibility is tracked explicitly via `CatalogStatus` (`AVAILABLE`, `UNAVAILABLE`, `VERSION_MISMATCH`, `INCOMPATIBLE`, `INTEGRITY_ERROR`, `UNKNOWN`), supporting both `"client_managed"` (no local catalog hosted by Nemo) and `"authorized_local"` modes.
3. **Honest RFC 9110 Headers**:
   - *Wureta AIO*: Emitted synthetic `Server: nginx`, `ServerId: 02`, and `X-OpenStack-Request-Id` headers.
   - *Nemo*: Emits standard `Cache-Control`, `CDN-Cache-Control`, `ETag`, `Last-Modified`, `Vary: Accept-Encoding`, and security headers without server-software spoofing.

## 4. UI & Status Surfaces

1. **Kelp Dark Ocean UI**:
   - Replaces legacy templates with Nemo's independently branded Dark Ocean interface (`#0B1728` Deep Navy, `#35D6A0` Emerald, `#55D9FF` Cyan, `#F1F7FF` Soft White, `#FFD166` Gold) covering login, registration, saved-session continuation, account switching (`/player/account`), controlled recovery (`/player/recover`), session expiration, maintenance, and service unavailability.
2. **Redacted `/api/status`**:
   - Opt-in (`status_page.enabled: true`); omits `top_ips`, `top_subnets`, and attacker telemetry from public JSON responses.
