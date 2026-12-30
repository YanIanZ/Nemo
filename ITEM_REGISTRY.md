# Custom Item Publication Guide (`nemo-registry`)

Nemo provides an offline, deterministic custom item publication pipeline (`nemo-registry`) that compiles human-authored JSON item definitions and authorized artwork into an immutable, Ed25519-signed Format 1 release store.

> **Native vs Custom Catalogs**: Format 1 (`NEMO` header + JSON payload) is strictly for opt-in custom clients and Kelp's `ActiveRegistry` SDK. Never serve Format 1 `items.dat` to stock clients expecting legacy binary `items.dat`; see [docs/ITEMS_DAT_PUBLICATION.md](docs/ITEMS_DAT_PUBLICATION.md) for native `items.dat` distribution.

## Ownership & Safety Rules

- **Authorized Assets Only**: Publish only original or explicitly licensed textures, audio, UI, clothing, block, background, and weather resources.
- **Offline Signing Key**: `nemo-registry keygen` creates an Ed25519 signing key exclusively with mode `0600`. Keep the signing key outside the release directory, outside web roots, and off the live `nemo` HTTPS server (`nemo` requires only the 64-hex `public_key` and `release` SHA-256 pin).
- **Kelp Gameplay Authority**: Nemo validates asset integrity, dimensions, and stable numeric IDs; Kelp owns item gameplay behaviors, inventory slots, trade permissions, and world activation (`KELP_INTEGRATION.md`).

## Quick Publication Workflow

```sh
umask 077
D="${CARGO_TARGET_DIR:-target}/debug"
T="$(mktemp -d)"

# 1. Generate an offline Ed25519 keypair (prints 64-char hex public key)
PK="$("$D/nemo-registry" keygen "$T/signing.key")"

# 2. Compile, validate, and atomically publish a release (prints 64-char release SHA-256)
REL="$("$D/nemo-registry" publish "$T/store" "$T/signing.key" examples/catalog.json)"

# 3. Independently verify the release signature, manifest, catalog, and all referenced assets
"$D/nemo-registry" verify "$T/store" "$PK" "$REL"
```

## Validation Guarantees (`Format 1`)

During `nemo-registry publish`, the compiler enforces:

1. **Input & Capacity Bounds**: Catalog spec <= `4 MiB`, up to `32,768` items, `256` reserved ID ranges, `1,024` referenced asset files, `4 MiB` per asset, `16 MiB` aggregate release payload, and stack limits `1..=9,999`.
2. **Stable Identifiers & Monotonic Versions**:
   - Item keys must be lowercase ASCII (`a-z`, `0-9`, `_`, `-`, `.`), cannot start with `.`, and must pass Comfort `SlugId` validation.
   - Duplicate keys or duplicate numeric IDs fail compilation.
   - Automatic allocation assigns the lowest unreserved positive `u16` in sorted key order.
   - Once published in `state.json`, an item key retains its exact `u16` ID forever, cannot be omitted, cannot shrink reserved ranges, and must increment `version` whenever any definition field changes.
   - Deprecation (`"deprecated": true`) optionally names a valid non-cyclic `successor`; Kelp approves any inventory migration separately.
3. **Asset Integrity & PNG Dimension Checks**:
   - Every referenced texture/resource must reside directly under the adjacent `assets/` directory with a flat lowercase filename and an approved extension (`.png`, `.webp`, `.ogg`, `.wav`, `.json`, `.bin`, `.txt`, `.atlas`, `.dat`).
   - `.png` assets must carry a valid 8-byte PNG signature and `IHDR` header with positive width and height `1..=4,096` pixels and valid bit depth/color type.
   - Missing files, zero-byte files, symlinks, unreferenced/missing dependencies, or oversized dimensions abort publication before touching `state.json`.

## Atomic Publication, Crash Cleanup & Rollback

- **Single-Writer Lock & Crash Cleanup**: `publish` acquires `<store>/.lock` (`File::try_lock`), automatically removes any orphaned `.stage-*` or `.next-*` files left by a prior interrupted run, writes content-addressed SHA-256 blobs via `fsync`, and atomically renames `.next-*` over `state.json`. Incomplete artifacts are never visible.
- **Historical Rollback**:
  ```sh
  "$D/nemo-registry" rollback "$T/store" "$PK" "$PREVIOUS_REL"
  ```
  `rollback` verifies the target historical release exists in `state.json` and passes full Ed25519 + SHA-256 verification before recording it as active while preserving monotonic ID lineage.
- **Coordinated Activation**: Updating the store on disk does not mutate a running gateway unannounced. Update `registry.release` in `CONFIG.json` (or sync the replica store), coordinate `ActiveRegistry::activate` in Kelp, and send `SIGHUP` (or roll instances) per [docs/CACHE_INVALIDATION.md](docs/CACHE_INVALIDATION.md).
