# Nemo HTTPS Deployment Guide

## Local 0.9.1-beta constraints

Follow [Comfort setup](docs/COMFORT_INTEGRATION.md) before building. Keep default features, use a private UID-owned Unix socket, and match `game` to Kelp's exact destination. Never advertise wildcard binds. Select the documented WireGuard profile for an authenticated private tunnel. Do not expose public services. Default to client-managed content. Explicitly authorized local distribution requires [catalog policy](docs/content/CATALOG_COMPATIBILITY.md). Remove all QA mock variables before deployment. Use [paired acceptance](docs/qa/KELP_INTEGRATION.md) on disposable infrastructure.

Nemo defaults to local loopback networking (`deployment_mode: "local"`). Every deployment must pass `nemo --check-config CONFIG.json` before binding sockets. Do not enable `--features qa-native-refresh` outside isolated loopback QA.

## Supported Deployment Profiles

| `deployment_mode` | Allowed `listen` Bind | Allowed `game` Target | Proxy Metadata Policy | Typical Topology |
|---|---|---|---|---|
| `local` (default) | Loopback only (`127.0.0.0/8`, `::1`) | Loopback (or `KELP_TUNNEL` WireGuard interface) | `trusted_proxies` up to 8 loopback CIDRs; empty ignores forwarding headers | Local developer & CI QA |
| `private_qa` | Loopback or RFC 1918 / RFC 4193 private IP | Loopback or RFC 1918 private IPv4 | Optional private `trusted_proxies` (no `/0` wildcards) | Isolated LAN / multi-machine QA |
| `wireguard_qa` | Loopback or private WireGuard interface IP | Authenticated WireGuard tunnel IPv4 (`>= 1024`, requires `KELP_LISTEN` + `KELP_TUNNEL`) | Direct tunnel peers or explicit private proxy CIDRs | Encrypted WireGuard QA mesh |
| `reverse_proxy` | Loopback or private origin IP | Non-unspecified unicast IPv4 | Non-empty `trusted_proxies` required; enforces single valid `X-Forwarded-For` | Nginx / HAProxy / Caddy ingress |
| `cloudflare` | Loopback or private/firewalled origin IP | Public or private unicast IPv4 | Non-empty Cloudflare CIDRs in `trusted_proxies`; requires `CF-Connecting-IP` (recommended with `origin_pull_ca` mTLS) | Cloudflare proxied HTTPS & CDN |

See [docs/CONFIGURATION.md](docs/CONFIGURATION.md) for verified JSON templates for all five modes and [docs/CLOUDFLARE.md](docs/CLOUDFLARE.md) for Cloudflare-specific firewall and Turnstile settings.

## Secure Startup Procedure

1. **Build Release Binary**:
   ```sh
   cargo build --locked --release --bins
   ```
2. **Prepare Credentials & Permissions**:
   - Run Nemo under a dedicated unprivileged Unix account shared only with the paired Kelp control socket if authentication is enabled.
   - Set TLS private keys (`private_key` and `sni.*.private_key`) to mode `0600` (`chmod 600`). Nemo rejects group- or world-readable private keys at startup and reload.
   - Verify leaf certificates are currently valid and not within 7 days of expiry (`tls_status: "valid"` in `--check-config`).
3. **Preflight Validation**:
   ```sh
   nemo --check-config /etc/nemo/config.json
   ```
   Confirms configuration schema, deployment-mode network invariants, TLS certificate/key pairs, optional mTLS CA, Local IP DB syntax, and Ed25519 signature + SHA-256 digests of any configured `registry` replica without opening network listeners.
4. **Start & Verify Liveness vs Readiness**:
   - Wait for `{"event":"ready",...}` on stdout.
   - `GET /healthz` (`200 ready`) confirms the Nemo HTTPS listener is up and not draining.
   - `GET /readyz` (`200 ready`, or `503` when `control_socket` is absent/unowned) confirms downstream Kelp control socket readiness for load-balancer routing.

## Zero-Downtime Certificate & Asset Reload (`SIGHUP`)

- **TLS Rotation**: Replace PEM files atomically (`mv` staged files into configured `certificate` / `private_key` / `sni` paths) and send `kill -HUP <PID>`.
  - Nemo stages a full replacement Comfort `TlsCertManager` on a background blocking worker.
  - Check stdout for `{"event":"tls_reload","ok":true,"tls_generation":N,"zy_cache_reloaded":true}`.
  - If any certificate or key fails validation (`"ok":false`), Nemo retains the previous working TLS generation without dropping active connections.
- **Manifest & Cache Reload**: `SIGHUP` also atomically reloads preloaded `cache`, `items_dat`, `large_assets`, and verified `registry` snapshots, and selectively invalidates changed `cache_origin` entries. Changing listener ports, `deployment_mode`, or `registry.release` pins requires editing `CONFIG.json` and performing a rolling restart (or re-reading a symlinked release replica if identical pin).

## Telemetry (`SIGUSR1`) & Graceful Shutdown (`SIGTERM` / `SIGINT`)

- **No Metrics Port**: Send `kill -USR1 <PID>` to emit two newline-delimited JSON objects on stdout: `metrics` (Comfort Sentinel, Shield drops, TLS remaining seconds, account/spray/Turnstile/risk counters) followed by `pulse` (fixed-route microsecond histograms and cache outcome totals).
- **Graceful Drain**: `SIGTERM` or `SIGINT` immediately flips `/healthz` and `/readyz` to `503`, stops accepting new TCP connections, sends HTTP/2 `GOAWAY` / closes idle HTTP/1.1 keep-alive loops, and drains in-flight requests up to the 28-second outer authentication ceiling before printing `{"event":"shutdown",...}` and exiting `0`. Configure service supervisors (`systemd` `TimeoutStopSec=35s`) above 28 seconds.
