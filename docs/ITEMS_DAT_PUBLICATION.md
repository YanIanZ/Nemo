# `items.dat` Publication Guide

Nemo distributes the authorized native `items.dat` catalog to game clients with deterministic checksum routing, strong SHA-256 `ETag` revalidation, optional precompressed sidecars, and atomic `SIGHUP` rotation.

> **Authorization Rule**: Distribute only `items.dat` artifacts owned by the project or explicitly authorized for redistribution. For opt-in custom item Format 1 catalogs (`NEMO` header), see [../ITEM_REGISTRY.md](../ITEM_REGISTRY.md).

## 1. Artifact Validation & Size Bounds

Before publishing an `items.dat` file:
1. Confirm the file is a regular file (not a symlink) between **`6` bytes and `8 MiB` (`8,388,608` bytes)** inclusive, and that total preloaded RAM assets (`items_dat` + `cache` + `registry`) fit within Nemo's **`16 MiB`** snapshot ceiling.
2. Verify exact byte and checksum compatibility with the paired Kelp instance (`KELP_QA_ITEMS` / Kelp catalog loader). Nemo computes the 32-bit rolling protocol checksum at load time:
   ```python
   checksum = 0x55555555
   for b in open("items.dat", "rb").read():
       checksum = (((checksum << 5) | (checksum >> 27)) + b) & 0xFFFFFFFF
   ```
3. *(Optional)* Precompress sidecars at publication time for bandwidth-constrained HTTP clients (`gzip -k -9 items.dat` and/or `brotli -k -q 11 items.dat`). Nemo automatically serves `.br` / `.gz` to clients advertising `Accept-Encoding` while preserving exact raw uncompressed bytes for stock clients and `Range` requests.

## 2. Published URL Paths

Configuring `"items_dat": "/srv/nemo/catalogs/current/items.dat"` automatically publishes four synchronized endpoints sharing a single immutable memory buffer:

- `/cache/gtps-item-dat/<CHECKSUM>.dat` (`private, no-cache`, strong SHA-256 `ETag`)
- `/cache/gtps-v26-<CHECKSUM>/items.dat` (`private, no-cache`, compatibility alias)
- `/cache/gtps-v26-<CHECKSUM>/game/items.dat` (`private, no-cache`, compatibility alias)
- `/cache/sha256/<SHA256_HEX>` (`public, max-age=31536000, immutable`)

Do not duplicate these paths inside `cache` or `cache_origin.keys` (Nemo rejects conflicting keys atomically).

## 3. Atomic Publication, Retention & Rollback

Never overwrite `items.dat` in place with a non-atomic partial write.

1. **Retain Versioned Directories**: Store immutable dated/hash directories, e.g. `/srv/nemo/catalogs/v27-20261230/items.dat`, keeping at least the previous known-working version on disk for instant rollback.
2. **Coordinate with Kelp**: Stage the matching `items.dat` on Kelp first so Kelp advertises `<CHECKSUM>` only after Nemo has the artifact ready (or retain both the previous and new `items.dat` keys via `cache` during rolling transitions so in-flight clients downloading the previous `<CHECKSUM>` never hit `404`!).
   ```json
   {
     "items_dat": "/srv/nemo/catalogs/v28/items.dat",
     "cache": {
       "gtps-item-dat/OLD_CHECKSUM.dat": "/srv/nemo/catalogs/v27/items.dat"
     }
   }
   ```
3. **Atomic Switch**:
   - Repoint `/srv/nemo/catalogs/current` atomically (`ln -sfn v28 current_tmp && mv -Tf current_tmp current` on the parent directory, keeping `items.dat` itself a regular file), validate with `nemo --check-config /etc/nemo/config.json`, and send `kill -HUP <NEMO_PID>`.
   - Verify `{"event":"tls_reload","ok":true,...,"zy_cache_reloaded":true}` and test `HEAD /cache/gtps-v26-<NEW_CHECKSUM>/game/items.dat`.
4. **Emergency Rollback**: Repoint the directory to `v27`, send `kill -HUP <NEMO_PID>`, and revert Kelp's advertised catalog checksum.
