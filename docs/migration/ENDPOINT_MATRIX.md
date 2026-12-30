# Wureta HTTPS -> Nemo Endpoint Matrix

| Method(s) | Path | Legacy Wureta Behavior | Nemo Comfort 1.7 Behavior | Auth / Cache Policy | Disposition |
|---|---|---|---|---|---|
| `GET`, `HEAD` | `/healthz` | `200` liveness text (`aio.rs`) | `200 ready` (`503` when draining) | `no-store` | `ALREADY_PRESENT` |
| `GET`, `HEAD` | `/readyz` | Absent | `200 ready` when UID-verified Kelp socket (& required catalog match) ready; else `503` | `no-store` | `IMPROVE` |
| `POST` | `/growtopia/server_data.php` | Live-read `db/config.json` / `config.txt` / official relay | Prebuilt validated discovery records + live `SIGHUP` `#maint|` overlay (`405` on non-POST) | `no-store` | `IMPROVE` |
| `GET`, `POST` | `/player/login/dashboard` | Base64 token reflection template | Dark Ocean login/register UI, CSPRNG CSP nonce, `__Host-nemo_form`, saved-session resume, maintenance/error banners | `no-store` + `CDN-Cache-Control: no-store` | `IMPROVE` |
| `POST` | `/player/growid/login/validate` | Base64 password-bearing JSON as `text/html` | Strict zeroizing form validation, Turnstile/IP risk check, Kelp `op 1`/`op 7`/`op 3` single-use ticket + rotating cookies | `no-store` + `CDN-Cache-Control: no-store` | `REWRITE` |
| `GET`, `POST` | `/player/growid/checktoken` | `307` -> `/player/growid/validate/checktoken` | `307 Temporary Redirect` preserving method & body | `no-store` + `CDN-Cache-Control: no-store` | `ALREADY_PRESENT` |
| `POST` | `/player/growid/validate/checktoken` | Decodes `refreshToken` base64 credentials | Authorizes strictly from `__Host-nemo_session-<gen>` cookie via Kelp `op 4` (or loopback `op 6`) and rotates generation | `no-store` + `CDN-Cache-Control: no-store` | `IMPROVE` |
| `GET` | `/player/validate/close` | `<script>window.close();</script>` | `<script>window.close();</script>` with hardened headers | `no-store` + `CDN-Cache-Control: no-store` | `ALREADY_PRESENT` |
| `POST` | `/player/logout` | Absent | Revokes Kelp session via `op 5` using 24h `__Host-nemo_logout-<gen>` + `Nemo-Logout-Id` + CSRF `_token` (`204`/`401` clear; `503`/`504` retry) | `no-store` + `CDN-Cache-Control: no-store` | `ALREADY_PRESENT` |
| `GET` | `/player/account` | Absent | Dark Ocean Account Management & Switch Account view (shows session presence, connection status, Switch/Logout actions) | `no-store` + `CDN-Cache-Control: no-store` | `MIGRATE` |
| `POST` | `/player/account/switch` | Ad-hoc clear | Revokes active session if present, clears browser session/logout generation cookies, redirects `303` to fresh login dashboard | `no-store` + `CDN-Cache-Control: no-store` | `MIGRATE` |
| `GET`, `POST` | `/player/recover` | Absent / external link | Dark Ocean Controlled Account Recovery guidance & enumeration-safe request acknowledgement (never leaks existence or collects third-party credentials) | `no-store` + `CDN-Cache-Control: no-store` | `MIGRATE` |
| `GET`, `HEAD` | `/`, `/index.html` | Public landing page + hosts/CA links | Opt-in (`status_page.enabled`) Dark Ocean Gateway & Kelp Connection Status page (`404` when disabled) | `public, max-age=5` (no cookies) | `ADAPT` |
| `GET`, `HEAD` | `/api/status` | 1s JSON with `top_ips` / `top_subnets` | Opt-in (`status_page.enabled`) 1s-cached redacted JSON (service state, maintenance, Kelp readiness, catalog state, aggregate RPS/conns; zero IPs) | `public, max-age=1` | `ADAPT` |
| `GET`, `HEAD` | `/cache/gtps-item-dat/<hash>.dat`, `/cache/gtps-v26-<hash>/[game/]items.dat` | Local or proxied `items.dat` | Read-only authorized `items_dat` (`AVAILABLE` state verified), `ETag`, `Range`, `.br`/`.gz` sidecars (`404` in `client_managed` mode) | `private, no-cache` | `IMPROVE` |
| `GET`, `HEAD` | `/cache/sha256/<64hex>` | Absent | Content-addressed immutable authorized asset delivery | `public, max-age=31536000, immutable` | `ALREADY_PRESENT` |
| `GET`, `HEAD` | `/cache/<key>` | Arbitrary `public/` or `cache/` lookup + upstream mirror | Explicit allowlist (`cache`, `large_assets` <=64 MiB disk stream, `cache_origin` pooled verified-TLS fetch) | `private, no-cache` | `IMPROVE` |
| `GET`, `HEAD` | `/cache/registry/*` | Absent | Disabled in default builds; available only when compiled with `--features custom-items` | `DEFERRED_CUSTOM_CONTENT` | `DEFERRED_CUSTOM_CONTENT` |
| `GET` | `/download/wureta-*`, `/android`, `/ios`, `/windows`, `/mac`, `/linux`, `/hosts`, `/growtopia/raw/hosts` | Root CA, `.mobileconfig`, hosts scripts | Not served (`404`) — third-party domain override helpers excluded | — | `DEFERRED_AUTHORIZATION` |
| `GET`, `POST` | `/dns-query`, `/dns-query/full` | Built-in & open-forwarding DoH | Not served (`404`/`405`) — DoH resolver retired | — | `OBSOLETE` |
| `GET` | `/capture`, `/capture/*.ndjson` | Bearer-token packet capture download | Not served (`404`) — public capture export retired | — | `OBSOLETE` |
