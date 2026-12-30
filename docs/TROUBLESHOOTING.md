# Nemo Troubleshooting Guide

Use Nemo's preflight command (`nemo --check-config CONFIG.json`) and `SIGUSR1` stdout telemetry (`metrics` + `pulse`) to diagnose issues without exposing debug endpoints or logging user credentials.

## HTTP Status Diagnostic Matrix

| HTTP Status | Route(s) | Common Cause | Resolution |
|---:|---|---|---|
| `400 Bad Request` | Any | Trusted proxy missing/duplicating `CF-Connecting-IP` or `X-Forwarded-For`; untrusted header family (`X-Original-URL`, `Forwarded`); path traversal (`..`, `\`); URI `> 1024` B; malformed form percent-encoding or password `< 12` / `> 128` B | Check `deployment_mode` and `trusted_proxies` against ingress headers; verify proxy overwrites single-hop client IP |
| `401 Unauthorized` | `/player/*` | Wrong password, unknown account, expired 900s session cookie, or already-revoked logout token | Expected auth rejection; check `trace_auth` (`--trace-auth` in local QA) if session cookies are not reaching `checktoken` |
| `403 Forbidden` | `/player/*` | `Host` or `Origin` mismatch with `login_host`/`login_port`; missing/mismatched `__Host-nemo_form` CSRF `_token`; mismatched cookie generation suffix; invalid/replayed Turnstile token | Ensure `login_host` and `login_port` match the external HTTPS URL seen by the browser/WebView |
| `405 Method Not Allowed` | `/growtopia/server_data.php` | `GET` sent to discovery route (`POST` required) | Send `POST /growtopia/server_data.php` |
| `408 Request Timeout` | `POST` routes | Client took longer than `limits.request_timeout_ms` (default `5000` ms) to upload request body | Check client upload link or slow-POST behavior |
| `413 Payload Too Large` | `POST` routes | Request body exceeds `limits.max_post_bytes` (default `4096` B) | Discovery and login forms are `< 1 KiB`; reject abusive payloads |
| `414` / `431` | Any | URI exceeds `max_uri_bytes` or header count/size exceeds `max_headers` / `max_header_bytes` | Trim oversized proxy headers or cookies |
| `416 Range Not Satisfiable` | `GET /cache/*` | Byte range starts past EOF, uses multipart ranges, or is syntactically invalid | Resume from valid offset or perform full `GET` |
| `429 Too Many Requests` | Any | Comfort `ShieldEngine` token bucket exhausted, `AppFirewallFallback` 10s strike cooldown active, `device::Guard` window reached, per-account backoff, or `/24`/`/64` spray throttle active | Send `kill -USR1 <PID>` and inspect `cooldown_drops`, `account_security.attempts`, and `http_rejected` to identify which limiter fired |
| `502 Bad Gateway` | `GET /cache/<origin_key>` | `cache_origin` returned redirect (`3xx`), `5xx`, invalid framing, or body `> 4 MiB` | Inspect upstream HTTPS/R2 origin response headers and size |
| `503 Service Unavailable` | `/readyz`, `/player/*`, `/cache/*` | Kelp `control_socket` missing/wrong UID; Kelp auth worker busy; `GlobalPool` 16 download slots full (`Retry-After: 1`); disk-streamed `large_assets` file truncated on disk; Turnstile `fail_closed` outage; listener draining after `SIGTERM` | Verify Kelp is running under the same Unix UID (`ls -ln control.sock`); reload `SIGHUP` if a `large_assets` file was replaced |
| `504 Gateway Timeout` | `/player/*`, `/cache/<origin_key>` | Kelp control operation exceeded `11s` or `cache_origin` fetch exceeded `2s` | Check Kelp process responsiveness (`step_us` / `commit_us`) or upstream origin latency |

## Operational Failure Scenarios

### `tls_reload` Reports `"ok": false`
- **Symptom**: After `kill -HUP <PID>`, stdout prints `{"event":"tls_reload","ok":false,"tls_generation":N}`.
- **Cause**: New `certificate` and `private_key` do not match, leaf certificate is expired, `private_key` permissions are broader than `0600` (e.g., `0644`), or an `sni` / `origin_pull_ca` file is unreadable.
- **Impact & Fix**: Active TLS connections and new handshakes continue using generation `N` safely. Run `nemo --check-config CONFIG.json` to verify fixed PEM files and permissions (`chmod 600`), then resend `SIGHUP`.

### `/healthz` Returns `200` While `/readyz` Returns `503`
- **Cause**: Nemo's HTTPS listener is healthy, so discovery (`/growtopia/server_data.php`) and `/cache/*` CDN routes remain 100% operational, **but** `control_socket` does not exist, is not a Unix socket, or is owned by a different Unix UID than `nemo`.
- **Fix**: Start or restart Kelp under the matching Unix user so `control.sock` is recreated with matching UID; `/readyz` transitions to `200` automatically without restarting Nemo.

### Inspecting Live Counters Without Restarting
```sh
kill -USR1 <NEMO_PID>
```
Reads two JSON lines from Nemo's stdout:
1. `metrics`: `connections_accepted`, `connections_rejected`, `http_requests`, `http_rejected`, `cooldown_drops`, `per_ip_conn_drops`, `hygiene_drops`, `tls_expiry_remaining_secs`, `handler_counts`, and `account_security` (`attempts`, `turnstile`, `providers`).
2. `pulse`: per-route (`health`, `discovery`, `dashboard`, `login`, `refresh`, `logout`, `cache`, `other`) `responses`, `sum_us`, `bins`, `cancelled`, `http_4xx`, `http_5xx`, and `cache` outcome totals.
