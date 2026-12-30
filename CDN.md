# Nemo CDN Administration Guide

Nemo implements a 4-layer content delivery architecture engineered for authorized Kelp assets without requiring external cloud storage during local development.

## 4-Layer Delivery Architecture

1. **Layer 1 — Client Cache**: Revalidates mutable keys via `If-None-Match` (`304 Not Modified`) and `If-Modified-Since`, resumes interrupted transfers via `Range` + `If-Range` (`206 Partial Content`), and optionally applies verified `NMD1` catalog deltas (`DELTA.md`).
2. **Layer 2 — External CDN / Cloudflare Edge (Optional)**: Caches immutable `/cache/sha256/<hex>` objects long-term (`public, max-age=31536000, immutable`) and short-caches signed release manifests (`CDN-Cache-Control: public, max-age=30, must-revalidate`) while bypassing `/player/*` (`no-store`).
3. **Layer 3 — Nemo Origin Cache**: Preloaded 16 MiB memory snapshot (`items.dat`, startup `cache` map, signed `registry` release, `.br`/`.gz` precompressed sidecars), 64 MiB-per-file disk-streamed `large_assets`, and a bounded coalescing LRU cache for remote origin objects.
4. **Layer 4 — Authorized Storage**: Local read-only filesystem directory, signed `nemo-registry` replica directory, and optional HTTPS / Cloudflare R2 object storage (`cache_origin`).

## Route Namespaces & Cache Policies

| URL Namespace | Source | `Cache-Control` | `CDN-Cache-Control` | Notes |
|---|---|---|---|---|
| `/cache/sha256/<64hex>` | Internal digest of preloaded files & signed release entries | `public, max-age=31536000, immutable` | `public, max-age=31536000, immutable` | Safe for 1-year edge caching; supports `.br`/`.gz` & `Range` |
| `/cache/registry/manifest.json` & `.sig` | Verified `nemo-registry` release | `public, max-age=5, must-revalidate` | `public, max-age=30, must-revalidate` | Mutable release pointer; switches atomically on `SIGHUP` |
| `/cache/registry/<key>` | Verified custom item assets & Format 1 `items.dat` | `private, no-cache` | — | Revalidated via strong SHA-256 `ETag` |
| `/cache/gtps-item-dat/<hash>.dat` & `/cache/gtps-v26-<hash>/[game/]items.dat` | Configured native `items_dat` (`6 B..=8 MiB`) | `private, no-cache` | — | Numeric Kelp checksum selects compatibility alias |
| `/cache/<key>` (`cache` or `large_assets`) | Operator allowlist (`<= 4 MiB` RAM or `<= 64 MiB` disk stream) | `private, no-cache` | — | Unlisted keys return `404` locally without filesystem probing |
| `/cache/<origin_key>` | `cache_origin.keys` (`<= 64` explicit keys) | `private, no-cache` | — | Coalesced TLS fetch, 60s positive TTL, 5s negative `404` TTL |
| `/player/*` | Authentication, refresh, logout, dashboard | `no-store` | `no-store` | Never enters shared or public caches |

`sha256/` and `registry/` are reserved internal namespaces; explicit `cache`, `large_assets`, and `cache_origin` keys cannot override them.

## HTTP Semantics, Precompressed Sidecars & Disk Streaming

- **Conditional Requests & `HEAD`**: `GET` and `HEAD` return exact `Content-Length`, typed `Content-Type`, quoted strong SHA-256 `ETag`, `Accept-Ranges: bytes`, and `Last-Modified` (for file/disk-backed entries). `If-None-Match` takes RFC 9110 precedence over `If-Modified-Since`.
- **Publication-Time `.br` and `.gz` Sidecars**: At snapshot load (and `SIGHUP` reload), Nemo detects sibling `<path>.br` and `<path>.gz` files for compressible assets (`.dat`, `.json`, `.txt`, `.atlas`, `.bin`, `.wav`) when strictly smaller than the raw file and matching RFC 1952 `ISIZE`. Already-compressed formats (`.png`, `.webp`, `.ogg`, `.mp3`, `.zip`) never load sidecars. Compressed responses carry `Vary: Accept-Encoding`, `Content-Encoding: br` (or `gzip`), and distinct strong ETags (`"<sha256>-br"`, `"<sha256>-gz"`) to prevent cache poisoning.
- **Resumable `Range` Requests**: Single byte ranges (`bytes=START-END`, `bytes=START-`, `bytes=-SUFFIX`) with optional strong `If-Range` return `206 Partial Content` over exact decoded raw bytes (never compressed representations). Unsatisfiable or multipart ranges return `416 Range Not Satisfiable` with `Content-Range: bytes */SIZE`.
- **64 MiB Disk-Backed Large Assets (`large_assets`)**: Files up to `64 MiB` each (`<= 64` entries) are validated at startup (recording size, mtime, and SHA-256 ETag) and streamed on demand in `16 KiB` chunks via `DiskStreamBody` without loading the complete file into memory. If the underlying file is truncated or modified mid-flight without reload, Nemo fails closed (`503`) rather than serving corrupt bytes.

## Optional HTTPS / Cloudflare R2 Origin (`cache_origin`)

```json
{
  "cache_origin": {
    "address": "127.0.0.1:9443",
    "ca": "/etc/nemo/origin-ca.pem",
    "host": "assets.internal.example",
    "prefix": "/v1/public",
    "max_bytes": 16777216,
    "keys": ["packs/music_01.ogg", "packs/weather_rain.bin"],
    "warm_keys": ["packs/weather_rain.bin"]
  }
}
```

- Up to `64` allowlisted keys (`keys`), up to `2` concurrent upstream TLS fetches, per-key request coalescing (`<= 16` waiters, 2s deadline), bounded total memory (`max_bytes`, `1..=64 MiB`, default `16 MiB`) with deterministic LRU eviction, and optional startup `warm_keys`.
- Upstream requests strip all client cookies, `Authorization`, query strings, and forwarding headers, reject redirects (`502`), and enforce a 2-second origin timeout (`504`).

## Download Backpressure & Verification

`limits.max_concurrent_downloads` (default `16`) and `limits.max_downloads_per_connection` (default `2`) bound active transfer leases across memory and disk streams. Overload sheds immediately with `503 Service Unavailable` and `Retry-After: 1`, protecting `/growtopia/server_data.php`, `/player/*`, and `/healthz`.

Verify with:

```sh
python3 -B tests/range.py "$CARGO_TARGET_DIR/debug/nemo"
python3 -B tests/stream.py "$CARGO_TARGET_DIR/debug/nemo"
python3 -B tests/origin_qa.py "$CARGO_TARGET_DIR/debug/nemo"
python3 -B tests/acceleration.py "$CARGO_TARGET_DIR/debug/nemo"
```
