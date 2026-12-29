# Kelp registry contract

The operator provides an authenticated release ID and Ed25519 public key.
Never obtain both from an untrusted CDN. Use a separate local replica per
lineage. Source::sync downloads the manifest and signature then requests
only missing immutable SHA-256 objects. The caller supplies a verified TLS
transport, a deadline and a byte limit per fetch. See examples/sync.rs for
a loopback example. Run blocking disk and download work outside game ticks.
Source::load rechecks local bytes during outages. Retain the current Arc on
any error. Quarantine a corrupt replica and resync into a clean directory.

1. Stage a candidate under the exact approved pin. Validate all Kelp item
   IDs, behavior bindings and policy changes against the authoritative state.
2. Pause mutations and collect every affected slot, including offline
   inventories, trades and vending. Call ActiveRegistry::activate with the
   expected current release, candidate, slots and a Kelp approval function.
   Reject incompatible or deprecated slots. Never automatically convert them.
3. A successful swap notifies watch subscribers. Clone the Arc and drop
   watch borrows immediately. Recheck the release before committing writes.
   Rollback requires the same checks with the previous signed snapshot.
4. Use a deployment barrier across nodes. The SDK coordinates a single
   writer in one process. It does not provide an inventory database
   transaction, external push notifications or distributed consensus.

Run `bash tests/kelp_catalog.sh ../Kelp-internal-qa "$D"` with a matching
internal Kelp checkout and absolute debug binary directory. The isolated
Rust harness registers real REEF and one approved item in Comfort, rejects
duplicates and checks stack overflow. It does not modify the live listener.
No player records are imported. The production Kelp barrier and persistent
inventory integration are outstanding.
