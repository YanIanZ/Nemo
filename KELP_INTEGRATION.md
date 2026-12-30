# Kelp Integration Guide

Nemo integrates with Kelp (`v0.9+`) across two strictly typed contracts:
1. **Unix Control Socket v1 (`ff 01`)** for account registration, login ticket issuance, rotating session refresh, generation-isolated logout, and optional native remembered login.
2. **Signed Release Contract v1 (`nemo::registry`)** for synchronized custom item catalog verification and atomic runtime activation.

## 1. Authentication & Session Contract (Control v1)

Nemo connects to Kelp's private Unix domain socket (`control_socket`) only after verifying that both the socket inode and the connected peer (`peer_cred`) match Nemo's effective UID. Requests carry header `[0xff, 0x01, op, name_len, secret_len]` followed by `name` and `secret` bytes (11-second deadline, single serialized worker permit).

| Op | Purpose | Request Fields | Definitive Replies | Nemo HTTP Behavior |
|---:|---|---|---|---|
| `1` | Account registration | `growId` (`3..=20` ASCII alnum), `password` (`12..=128` B) | `0x01` = created; `0x00` = conflict/denied | Followed immediately by `op 3` within 28s outer budget; never auto-retried |
| `3` | Password login | `growId`, `password` (Kelp verifies Argon2id) | Single-use game ticket + rotating refresh token; `0x00` = `401` | Issues `__Host-nemo_session-<gen>` (900s), `__Host-nemo_logout-<gen>` (86,400s), and `Nemo-Logout-Id` |
| `4` | Browser saved-session refresh | Empty name, current session token | New single-use ticket + rotated refresh token; `0x00` = `401` | Rotates cookie generation suffix and forgets consumed refresh token |
| `5` | Account-wide logout | Empty name, target session/logout token | `0x01` = revoked (`204`); `0x00` = unknown/expired (`401`) | Clears matching cookie generation on `204`/`401`; preserves cookies on `503`/`504` for safe retry |
| `6` | Optional native remembered login (`qa-native-refresh`) | Empty name, opaque Kelp native resume grant | Ticket (+ optional refresh) | Confined to loopback `qa-native-refresh` builds |

### Mandatory N1–N6 Acceptance Invariants

- **N1–N2**: Normal 900-second (`15m`) browser session auto-resumes while valid and requires fresh password entry once expired; single-use game tickets expire after 2 minutes if unused and reject replay.
- **N3–N4**: Separate 24-hour (`86,400s`) logout-only cookie allows late browser logout after the 900s session cookie expires (including after 16+ minutes of continuous gameplay) and retains logout capability across transient `503`/`504` control outages for safe retry.
- **N5**: Generation-suffixed cookies (`-<24char>`) isolate concurrent or sequential logins so a delayed logout from generation A never revokes generation B.
- **N6**: Direct and ENet-handoff world entry across protocols `228` and `230`, two-player observer spawn/movement/departure (`KELP` and `START` alias), and native remembered login pass without weakening `LoginBudget(4)` or `device::Guard` protections.

Run the paired acceptance suites:

```sh
python3 -B /path/to/kelp/tools/nemo_accept_qa.py /path/to/kelp/target/debug/kelp-server /path/to/kelp/target/transport "$CARGO_TARGET_DIR/debug/nemo"
python3 -B tests/kelp_lifecycle.py /path/to/kelp /path/to/kelp/target "$CARGO_TARGET_DIR/debug/nemo"
python3 -B tests/kelp_qa.py /path/to/kelp/target --protocol 230 --handoff --observers
```

## 2. Signed Custom Item Registry Synchronization

Operators supply an out-of-band Ed25519 `public_key` and 64-hex `release` manifest SHA-256 to both Nemo and Kelp (never trust an unpinned CDN manifest).

1. **Replica Sync (`Source::sync` / `Source::sync_with_delta`)**: Downloads `manifest.json` and `manifest.json.sig` into a dedicated replica directory, verifies Ed25519 + SHA-256 before fetching only missing `/cache/sha256/<hex>` objects (see `examples/sync.rs`). Run outside game simulation ticks. During CDN outages, `Source::load` re-verifies local replica bytes offline.
2. **Candidate Validation**: Kelp validates item IDs, gameplay behaviors, and stack bounds against authoritative world rules.
3. **Atomic Slot-Checked Activation (`ActiveRegistry::activate`)**:
   - Pause inventory mutations and collect active/offline inventory, trade, and vending slots.
   - Pass expected current release, candidate snapshot, slots, and Kelp's approval closure to `ActiveRegistry::activate`.
   - Incompatible or deprecated occupied slots abort activation cleanly without automatic item conversion.
   - Watch subscribers receive the new `Arc<VerifiedRelease>` atomically. Rollback uses the exact same `activate` check against the prior signed release ID.

Verify offline wire compatibility (`#[serde(deny_unknown_fields)]` Format 1):

```sh
python3 -B /path/to/kelp/tools/nemo_contract_qa.py "$CARGO_TARGET_DIR/debug" /path/to/kelp/target/transport
```
