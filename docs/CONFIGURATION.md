# Nemo Configuration Reference (`CONFIG.json`)

## Current compatible additions

```json
{
  "limits": {"max_control_requests": 1},
  "sessions": {"session_ttl_secs": 900, "logout_ttl_secs": 86400},
  "catalog": {"distribution": "client_managed", "require_compatible_for_ready": false}
}
```

Merge this fragment with a valid listener and TLS configuration. `limits.max_control_requests` accepts 1–16. Excess concurrent operations receive 503. Four workers were used for isolated multi-user QA. Preserve the deployment default unless the Kelp control service has matching capacity. A change to the limit requires restart.

Nemo loads a single UTF-8 JSON configuration file bounded to `16 KiB` with `#[serde(deny_unknown_fields)]`—unknown keys fail preflight (`nemo --check-config CONFIG.json`) immediately rather than being silently ignored.

## Top-Level Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `deployment_mode` | `"local"` \| `"private_qa"` \| `"wireguard_qa"` \| `"reverse_proxy"` \| `"cloudflare"` | `"local"` | Enforces bind address, game target, and proxy header rules |
| `listen` | `"IP:PORT"` | *(required)* | HTTPS bind socket (unspecified `0.0.0.0` / `::` is always rejected; bind explicit interface IP) |
| `game` | `"IPV4:PORT"` | *(required)* | Advertised Kelp UDP game endpoint (`port != 0`) |
| `login_host` | `string` | *(required)* | DNS hostname (`<= 253` ASCII chars) advertised for `/player/*` login authority and `Host`/`Origin` enforcement |
| `login_port` | `u16` (`1..=65535`) | listener port | Optional external HTTPS port when running behind a port-translating forwarder or proxy (`443` omits `:443` from authority) |
| `certificate` | `path` | *(required)* | Default X.509 PEM certificate chain |
| `private_key` | `path` | *(required)* | Default PEM private key (must be regular file with Unix mode `0600`) |
| `sni` | `map<domain, {certificate, private_key}>` | `{}` | Up to `128` lowercase SNI overrides; swapped atomically with default identity on `SIGHUP` |
| `allow_tls12` | `bool` | `true` | Permit TLS 1.2 alongside TLS 1.3 (`false` enforces TLS 1.3 only) |
| `origin_pull_ca` | `path` | `null` | Optional PEM CA bundle enabling mandatory mTLS client-certificate verification (e.g., Cloudflare Authenticated Origin Pulls) |
| `trusted_proxies` | `array<CIDR>` | `[]` | Up to `64` IPv4/IPv6 CIDRs (`<= 8` loopback CIDRs in `local` mode; `/0` wildcards rejected in proxy modes) |
| `control_socket` | `path` | `null` | Optional Unix domain socket to Kelp control v1 (`ff 01`); UID-verified on `/readyz` and every auth op |
| `discovery` | `object` | `{}` | Optional `require_client_ua` (`bool`), `maintenance` (`<= 256` B single-line message), `beta_servers` (`<= 4` loopback IPv4 entries) |
| `login_budget` | `{rps, burst}` | `{"rps":4,"burst":12}` | Per-IP login/logout Shield token bucket (`rps: 1..=64`, `burst: 1..=256`; `local` mode caps at `4`/`12`) |
| `limits` | `RuntimeLimits` | see below | Connection, download, timeout, header/body, and cooldown bounds |
| `turnstile` | `TurnstileConfig` | disabled | Optional server-side Cloudflare Turnstile settings (`docs/CLOUDFLARE.md`) |
| `security` | `SecurityProvidersConfig` | default | `policy` (`RiskPolicy`), `local_ip_db` path, and optional `proxycheck` (`docs/PROXYCHECK.md`) |
| `items_dat` | path | null | Optional metadata-only local file. [Explicit distribution rules](content/CATALOG_COMPATIBILITY.md) apply. |
| `cache` | `map<key, path>` | `{}` | Preloaded memory assets (`<= 4 MiB` each; shares `16 MiB` aggregate RAM budget with `items_dat` and `registry`); auto-loads `.br`/`.gz` sidecars |
| `large_assets` | `map<key, path>` | `{}` | Up to `64` disk-streamed assets (`1 B..=64 MiB` each, 16 KiB chunks, SHA-256 ETag verified without RAM preload) |
| `registry` | `{root, public_key, release}` | `null` | Verified Ed25519-signed Format 1 custom item replica (`ITEM_REGISTRY.md`) |
| `registry_delta` | `{base_release, max_bytes}` | `null` | Optional `NMD1` catalog delta patch generation (`DELTA.md`) |
| `cache_origin` | `Origin` | `null` | Optional upstream HTTPS / Cloudflare R2 origin cache (`CDN.md`) |
| `trace_auth` | `bool` | `false` | Emits up to `100` secret-free `auth_trace` timing events on stdout for local QA |

## `limits` (`RuntimeLimits`) Reference

| Field | Default | Allowed Range | Purpose |
|---|---:|---:|---|
| `max_connections` | `64` | `1..=10000` | Global concurrent TCP/TLS task limit |
| `max_connections_per_ip` | `32` | `1..=max_connections` | Per-IP active connection cap (`ConnectionLease`) |
| `max_concurrent_downloads` | `16` | `1..=1024` | Global `/cache/*` transfer slots |
| `max_downloads_per_connection` | `2` | `1..=32` | Per-connection `/cache/*` transfer slots |
| `handshake_timeout_ms` | `3000` | `250..=30000` | TLS handshake deadline |
| `request_timeout_ms` | `5000` | `500..=60000` | Header, body, and non-auth handler deadline |
| `connection_idle_secs` | `15` | `1..=300` | HTTP/1.1 drain & HTTP/2 `GOAWAY` lifetime ceiling |
| `http1_max_requests` | `16` | `1..=1024` | Maximum HTTP/1.1 requests per reused connection |
| `http2_max_streams` | `8` | `1..=256` | Maximum concurrent HTTP/2 streams per connection |
| `max_headers` | `64` | `8..=256` | Maximum HTTP header count |
| `max_header_bytes` | `8192` | `1024..=65536` | Aggregate header block byte limit |
| `max_uri_bytes` | `1024` | `128..=4096` | Request URI byte limit |
| `max_post_bytes` | `4096` | `512..=65536` | Maximum POST body size for discovery & auth |
| `abuse_strike_threshold` | `64` | `8..=10000` | Hygiene/rate strikes before temporary cooldown |
| `cooldown_ms` | `10000` | `1000..=600000` | `AppFirewallFallback` temporary IP block duration |

## Verified Environment Examples

### 1. Local Development (`local`, default)

```json
{
  "deployment_mode": "local",
  "listen": "127.0.0.1:8443",
  "game": "127.0.0.1:64645",
  "login_host": "localhost",
  "certificate": "/var/lib/nemo/qa/cert.pem",
  "private_key": "/var/lib/nemo/qa/key.pem",
  "control_socket": "/var/lib/kelp/accounts/control.sock",
  "items_dat": "/var/lib/nemo/public/items.dat"
}
```

### 2. WireGuard QA (`wireguard_qa`)

Launch with `KELP_TUNNEL=utun4 KELP_LISTEN=10.77.0.2:17091`:

```json
{
  "deployment_mode": "wireguard_qa",
  "listen": "10.77.0.2:443",
  "game": "10.77.0.2:17091",
  "login_host": "qa.kelp.internal",
  "certificate": "/etc/nemo/wg-cert.pem",
  "private_key": "/etc/nemo/wg-key.pem",
  "control_socket": "/run/kelp/control.sock",
  "security": {
    "local_ip_db": "/etc/nemo/wireguard-ipdb.json"
  }
}
```

### 3. Reverse Proxy (`reverse_proxy`)

```json
{
  "deployment_mode": "reverse_proxy",
  "trusted_proxies": ["10.10.0.10/32"],
  "listen": "10.10.0.20:8443",
  "game": "203.0.113.50:17091",
  "login_host": "login.example.net",
  "login_port": 443,
  "certificate": "/etc/nemo/origin.pem",
  "private_key": "/etc/nemo/origin.key",
  "control_socket": "/run/kelp/control.sock"
}
```

### 4. Cloudflare-Protected Origin (`cloudflare`)

See [CLOUDFLARE.md](CLOUDFLARE.md) for full Turnstile and Authenticated Origin Pulls setup:

```json
{
  "deployment_mode": "cloudflare",
  "trusted_proxies": ["173.245.48.0/20", "103.21.244.0/22", "2400:cb00::/32"],
  "origin_pull_ca": "/etc/nemo/cloudflare-origin-pull-ca.pem",
  "listen": "10.20.0.15:8443",
  "game": "198.51.100.40:17091",
  "login_host": "auth.example.net",
  "login_port": 443,
  "certificate": "/etc/nemo/cf-origin.pem",
  "private_key": "/etc/nemo/cf-origin.key",
  "control_socket": "/run/kelp/control.sock",
  "limits": {
    "max_connections": 1024,
    "max_connections_per_ip": 128,
    "max_concurrent_downloads": 64
  }
}
```
