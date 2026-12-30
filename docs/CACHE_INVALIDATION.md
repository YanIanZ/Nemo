# Cache Invalidation & Rollback Guide

Nemo separates content into **immutable digest-addressed objects** and **mutable manifest/alias pointers** so routine updates require minimal or zero CDN cache purges.

## Cache Policy Summary

| Asset Class | Example Path | Browser TTL | External CDN TTL | Invalidation Mechanism |
|---|---|---|---|---|
| Immutable digest | `/cache/sha256/<64hex>` | `1 year, immutable` | `1 year, immutable` | **Never mutate bytes for a digest**; new content produces a new SHA-256 URL |
| Signed release manifest | `/cache/registry/manifest.json` (`.sig`) | `5s, must-revalidate` | `30s, must-revalidate` | Atomic `SIGHUP` snapshot swap; expires naturally in `<= 30s` or single-URL Cloudflare purge |
| Named startup / large assets | `/cache/<key>`, `/cache/gtps-v26-*/items.dat` | `private, no-cache` | Not shared (`private`) | `ETag` revalidation (`304` vs `200`); updated on `SIGHUP` |
| Upstream HTTPS / R2 origin | `/cache/<origin_key>` | `private, no-cache` | Not shared (`private`) | 60s positive TTL (5s `404` TTL), bounded LRU eviction, or immediate selective eviction on `SIGHUP` |
| Auth & Discovery | `/player/*`, `/growtopia/server_data.php` | `no-store` | `no-store` | Never cached anywhere |

## Live Origin Reload (`SIGHUP`)

When you update files referenced by `items_dat`, `cache`, `large_assets` (including `.br`/`.gz` sidecars), or sync an updated `registry` replica on disk:

1. Run `nemo --check-config /etc/nemo/config.json` to ensure every file, sidecar `ISIZE`, and Ed25519 signature validates before touching the running daemon.
2. Send `kill -HUP <NEMO_PID>`.
3. Nemo builds the complete replacement `Cache` snapshot off-thread:
   - If validation succeeds, Nemo atomically swaps the `RwLock<Arc<Cache>>`, selectively invalidates stale `cache_origin` slots, and logs `{"event":"tls_reload","ok":true,"tls_generation":N,"zy_cache_reloaded":true}`.
   - If any file is missing, oversized, or fails signature/hash verification, Nemo keeps the previous `Arc<Cache>` active with zero partial state.
   - In-flight HTTP/1.1 and HTTP/2 downloads retain their existing `Arc<Bytes>` or open file descriptor until their stream finishes.

## External CDN (Cloudflare) Purge Order

Never purge `/cache/sha256/*` during normal releases—old clients or Kelp replicas finishing a sync may still be fetching prior digests.

1. **Standard Release**: Publish new immutable `/cache/sha256/<hex>` objects -> reload Nemo (`SIGHUP`) -> wait `30` seconds for `CDN-Cache-Control: max-age=30` on `/cache/registry/manifest.json` (and `.sig`) to expire, or purge **only** those two manifest URLs at Cloudflare.
2. **Representation Safety**: Precompressed `.br` and `.gz` responses include `Vary: Accept-Encoding` and distinct `ETag` suffixes (`"-br"`, `"-gz"`). Ensure any upstream CDN respects `Vary: Accept-Encoding` (Cloudflare handles Brotli/Gzip cache variants automatically).
3. **Emergency Asset Withdrawal**: If an unauthorized or defective file must be pulled immediately:
   - Roll back the release (`nemo-registry rollback` or remove the key from `CONFIG.json`), run `--check-config`, and reload/restart Nemo so the origin immediately returns `404` for the withdrawn `/cache/sha256/<hex>` digest.
   - Issue an exact-URL purge on Cloudflare for `/cache/sha256/<withdrawn_hex>` and `/cache/registry/manifest.json`.
   - Verify direct origin (`curl --resolve`) and edge responses both return `404` for the withdrawn digest and `200` for the rolled-back manifest.
