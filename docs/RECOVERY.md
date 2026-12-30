# Backup & Recovery Guide

Nemo holds no player account database (owned by Kelp), making gateway recovery fast and deterministic provided TLS identities, Ed25519 signing keys, and release stores are backed up properly.

## 1. Critical State Inventory

| Artifact | Location | Sensitivity | Backup Policy |
|---|---|---|---|
| Ed25519 Registry Signing Key | Offline admin host (`0600`) | **Critical Secret** | Offline encrypted backup; **never** store on `nemo` HTTPS nodes or in Git |
| Registry Publication Store (`state.json` + SHA-256 blobs) | Admin build host | Integrity-critical (monotonic item ID lineage) | Atomic snapshot while idle (no `.lock` writer active); retain off-host replica |
| Verified Release Replica (`registry.root`) | `nemo` & `kelp` nodes | Public authorized content | Reconstructible from publication store or `Source::sync` using pinned `public_key` + `release` |
| TLS Certificates & Private Keys (`0600`) | `/etc/nemo/*.pem` | **Secret** (`private_key`) | Retain previous working PEM generation alongside active generation for instant `SIGHUP` rollback |
| `CONFIG.json` & Local IP DB | `/etc/nemo/` | Operational config (secrets kept in env vars) | Version-controlled in private deployment configuration |

## 2. Recovery Procedures

### A. Interrupted Custom Item Publication
- **If `nemo-registry publish` crashes mid-build**:
  - Subsequent `nemo-registry publish` runs acquire `.lock` and automatically purge orphaned `.stage-*` and `.next-*` files before validating `state.json`.
  - Run `nemo-registry verify <STORE> <PUBLIC_KEY> <LAST_RELEASE_ID>` to confirm the last committed release is intact.
  - If the **initial** publication ever crashed before creating `state.json`, delete that quarantined directory and publish into a fresh empty directory. If an existing `state.json` disk is corrupted, restore the entire store directory from backup—**never** delete `state.json` to reuse old item `u16` IDs.

### B. Emergency Custom Catalog or `items.dat` Rollback
1. Verify the previous known-good release offline:
   ```sh
   nemo-registry rollback /srv/nemo/pub-store "$PUBLIC_KEY" "$PREVIOUS_RELEASE_ID"
   nemo-registry verify /srv/nemo/replica "$PUBLIC_KEY" "$PREVIOUS_RELEASE_ID"
   ```
2. Coordinate Kelp rollback (`ActiveRegistry::activate` to `$PREVIOUS_RELEASE_ID` or previous `items_dat` checksum per [../KELP_INTEGRATION.md](../KELP_INTEGRATION.md)).
3. Update `CONFIG.json` to `$PREVIOUS_RELEASE_ID` (or previous `items_dat`), validate with `nemo --check-config CONFIG.json`, reload/roll Nemo, and purge withdrawn manifest/digest URLs per [CACHE_INVALIDATION.md](CACHE_INVALIDATION.md).

### C. Failed TLS Rotation or Compromised Certificate
- **Failed `SIGHUP` Rotation**: Nemo automatically keeps the prior in-memory TLS generation active when `"tls_reload","ok":false` occurs. Restore the saved PEM backup to disk before sending `SIGHUP` again or restarting.
- **Compromised Private Key**: Issue a replacement certificate with a fresh `0600` private key, revoke the old certificate at the CA, swap PEM files, send `SIGHUP`, verify `"tls_reload","ok":true`, and confirm new handshakes present the replacement serial (`openssl s_client -connect HOST:PORT -servername LOGIN_HOST`).

### D. Binary or Configuration Rollback
1. Send `kill -TERM <NEMO_PID>` and allow up to `28` seconds (+ supervisor margin) for in-flight auth transactions to drain (`{"event":"shutdown",...}`).
2. Restore the previous known-good `nemo` binary and `CONFIG.json`.
3. Run `nemo --check-config CONFIG.json`, start `nemo CONFIG.json`, and verify both `GET /healthz` and `GET /readyz` return `200 ready`.

### E. Kelp Control Socket or External Provider Outage
- **Kelp Control Outage**: Nemo automatically switches `/readyz` to `503` and fails `/player/*` auth safely (`503`/`504`) while keeping discovery, `/healthz`, and `/cache/*` running. Do not restore old single-use tickets; once Kelp recovers, `/readyz` returns `200` automatically and late-logout cookies preserved across `503`/`504` can complete revocation cleanly.
- **Turnstile / ProxyCheck Outage**: Handled automatically in-process by `outage_policy: "rate_limit_fallback"` and the 60s ProxyCheck circuit breaker (`TROUBLESHOOTING.md`). To force 100% offline mode during an extended provider incident, set `"enabled": false` on `turnstile` / `proxycheck` and perform a rolling restart.
