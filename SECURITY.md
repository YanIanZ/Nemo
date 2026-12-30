# Nemo Security Policy & Boundary

Nemo protects HTTPS discovery, Kelp authentication orchestration, and authorized content delivery. It enforces fail-closed validation on local and proxied inputs while keeping local loopback (`127.0.0.1` / `::1`) as the default deployment profile.

## Explicit Security Ownership

- **Kelp Exclusive Credential Authority**: Nemo protects Kelp-owned accounts exclusively. It never collects third-party credentials, never writes an independent password database, and never embeds reusable passwords in tickets or cookies.
- **UID-Verified Private Control Channel**: Every Unix control connection (`ff 01` ops `1`, `3`, `4`, `5`, `6`) checks both filesystem socket ownership (`symlink_metadata().uid()`) and connected kernel peer credentials (`peer_cred().uid()`) against Nemo's effective POSIX UID (`geteuid()`), bounded by a serialized worker permit and an 11-second per-operation deadline.

## Secret Redaction & Zero-Leak Guarantees

Sensitive values—passwords, raw account names, session cookies, refresh tokens, logout handles, login tickets, Turnstile secrets, and ProxyCheck API keys—are protected across all surfaces:

1. **Memory Hygiene**: Credentials and tickets decode through strict, non-lossy percent-decoding directly into `Zeroizing<String>` buffers.
2. **Redacted `Debug` Implementations**: Custom `fmt::Debug` implementations on `Config`, `Credentials`, `LoginResult`, `Username`, `TurnstileConfig`, and `SecurityProvidersConfig` emit `[REDACTED]` or boolean presence flags.
3. **Zero Payload Logging**: Runtime stdout emits only structured lifecycle JSON (`ready`, `tls_reload`, `metrics`, `pulse`, `shutdown`) and optional fixed-label `auth_trace` timings without form values, headers, cookies, IPs, or arbitrary URL paths.
4. **External Provider Privacy**: Passwords, account names, cookies, device claims, and tickets are never transmitted to Turnstile or ProxyCheck.io. Private, loopback, link-local, and RFC 6598 CGNAT addresses (`100.64.0.0/10`) are resolved in-process and never sent to external IP reputation APIs.

## Session, Cookie & Browser Hardening

- **Host-Locked Cookies**: `__Host-nemo_form`, `__Host-nemo_session-<gen>` (`Max-Age=900`), and `__Host-nemo_logout-<gen>` (`Max-Age=86400`) all enforce `Secure; HttpOnly; SameSite=Strict; Path=/` with no `Domain` attribute.
- **Generation Isolation**: Each login and refresh issues a fresh 24-character alphanumeric generation suffix. A delayed logout from an older browser tab revokes only its submitted generation and cannot invalidate a newer login generation.
- **CSRF & Origin Enforcement**: State-changing `/player/*` POSTs require single-valued `Host` matching the configured login authority, `Origin` matching `https://<authority>`, `application/x-www-form-urlencoded`, and constant-time (`subtle::ConstantTimeEq`) `_token` verification against `__Host-nemo_form`.
- **Per-Response CSP Nonce**: `GET /player/login/dashboard` generates a 32-character CSPRNG nonce (`script-src 'nonce-...'`, `default-src 'none'`, `frame-ancestors 'none'`, `form-action 'self'`), accompanied by `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Cache-Control` / `CDN-Cache-Control: no-store`.

## Layered Abuse & Traffic Controls

| Control Layer | Default Bound | Failure / Rejection Mode |
|---|---|---|
| TCP & Per-IP Connection Lease | `64` global (`max_connections`), `32` per IP (`max_connections_per_ip`), 3s TLS deadline | Immediate socket close; RAII release on drop |
| Request Hygiene (`validate_hygiene`) | URI <= `1024` B, `64` headers, `8192` B header block, `4096` B POST body | `400` / `413` / `414` / `431` + `Connection: close` + abuse strike |
| Poisoning & Traversal Filter | Rejects `..`, `\`, NUL/control bytes, duplicate `Host`/`Content-Length`, `Transfer-Encoding` + `Content-Length`, `X-Original-URL`, `X-Rewrite-URL`, `X-Host`, `X-Forwarded-Host` | `400 Bad Request` before route dispatch |
| Route-Isolated Comfort Shield | Independent token buckets for `Health`, `Discovery`, `Login`, `Registration`, `Refresh`, `Logout`, `AssetMetadata`, `LargeAssetDownload` | `429 Too Many Requests` (`Connection: close`) without starving sibling classes |
| Temporary Cooldown (`AppFirewallFallback`) | `64` hygiene/rate strikes (`abuse_strike_threshold`) -> `10s` IP block (`cooldown_ms`) | Fast pre-dispatch `429` drop |
| Account & Subnet Spray Guard | Case-folded HMAC account backoff after 4 failures (2s..60s); `10` distinct failed accounts per `/24` or `/64` per 60s -> 30s subnet throttle | `429` before touching Kelp Argon2id worker |
| Network & Form/Device Guard | `12` registrations / 10m per network (`3` per form/device); `60` logins / 60s per network (`12` per form/device); 4,096-entry table cap | `429` (or fail-safe `503` if table saturated) |
| Download Concurrency (`GlobalPool`) | `16` concurrent downloads globally, `2` per connection, 16 KiB stream chunks | `503 Service Unavailable` + `Retry-After: 1`; zero queue bloat |

## Trusted Proxy & Upstream DDoS Boundary

Nemo never trusts `X-Forwarded-For`, `CF-Connecting-IP`, `True-Client-IP`, `X-Real-IP`, or `Forwarded` from untrusted peers.
- In `local`, `private_qa`, and `wireguard_qa` modes with empty `trusted_proxies`, forwarding headers are ignored and direct socket peers govern admission.
- In `reverse_proxy` mode, trusted proxy peers must supply a single valid `X-Forwarded-For` chain and must not send `Forwarded` or `CF-Connecting-IP` (`400` on ambiguity).
- In `cloudflare` mode, trusted Cloudflare peers must supply a single valid `CF-Connecting-IP` (and optional 2-letter `CF-IPCountry`); missing or multi-valued headers fail closed with `400`.

**Volumetric DDoS Caveat**: Application-layer admission cannot protect a saturated network link or kernel SYN backlog against volumetric L3/L4 floods. Public internet deployments require upstream network filtering, Cloudflare or equivalent edge DDoS scrubbing, firewall origin locking (restricting ingress exclusively to trusted proxy CIDRs and optional `origin_pull_ca` mTLS), and disk quotas on release stores.

## Reporting Security Issues

Do not open public issues containing exploit payloads, credentials, or live infrastructure details. Report suspected vulnerabilities privately to the repository owner with synthetic reproduction steps against a disposable local configuration.
