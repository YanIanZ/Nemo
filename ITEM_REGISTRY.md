# Publishing a custom catalog

Use the admin binary locally on a Unix host. Store the Ed25519 private key
outside the release directory and outside every public cache. The key file
is created exclusively with mode 0600. Protect the entire parent tree.
Use an empty dedicated directory for a new lineage.

```sh
umask 077
cargo build --locked --bins --example sync
D=${CARGO_TARGET_DIR:-target}/debug
T=$(mktemp -d)
PK=$("$D/nemo-registry" keygen "$T/signing")
ID=$("$D/nemo-registry" publish "$T/store" "$T/signing" examples/catalog.json)
"$D/nemo-registry" verify "$T/store" "$PK" "$ID"
```

Copy the example and adjacent assets into your private authoring directory.
Replace the synthetic text fixture with authorized artwork for your client.
A texture is one lowercase filename under assets, without subdirectories.
Use the sprite pair as client-defined coordinates. Properties are bounded
strings. Behavior names require a separate Kelp allowlist. They never run
as code. Validate artwork format and sprite bounds with your own renderer.

Format 1 accepts up to 32,768 entries, a 4 MiB JSON input, up to 256
inclusive reserved ranges and up to 1,024 referenced files. Stack limits
are 1–9,999. Keys use lowercase ASCII letters, digits, underscores, hyphens
or dots, cannot begin with a dot and must pass Comfort SlugId validation.
Declare all existing built-in IDs explicitly. Reserve IDs that must never
be assigned. The example allocates seaweed ID 100. Automatic allocation
uses the lowest available positive u16 in sorted key order. An explicitly
assigned ID must be positive. A published key retains its original ID.
Do not omit old keys or shrink reservations. Increase version for every
definition change. Set deprecated to true and optionally supply successor.
Cycles and missing keys are rejected. Kelp approves each replacement
and performs any inventory change separately.

## Format and recovery

Nemo v1 items.dat contains ASCII NEMO, little-endian u16 format 1,
little-endian u32 payload length and canonical compact JSON sorted by ID.
The manifest binds the SHA-256 of the complete file and every named asset.
Its exact JSON bytes are signed with Ed25519 and their SHA-256 is the
release ID. This is an opt-in client format. Never send it to a native
client expecting the legacy binary. Use the separate items_dat field
for an authorized native file. No proprietary encoder or assets are included.

A single writer locks .lock. Builds revalidate the full catalog and reuse
existing identical objects on disk. A complete build syncs new objects
before atomically replacing state.json. History follows the last published
version even after rollback. Back up the entire store together while idle,
including state.json, and keep the signing key separately. Monitor disk
space. There is no automatic history eviction. Stop publishing before the
1 MiB state limit and plan a reviewed lineage export.

Inspect history in state.json. Run
`nemo-registry rollback ROOT PUBLIC_HEX PREVIOUS_ID` to select a verified
historical version. Change the deployment pin separately after Kelp checks.
Neither command replaces a running snapshot. If the first publication
crashes before creating state.json, quarantine that directory and retry in a
new empty one only after confirming no version was deployed. For a previously
used store restore a known-good backup. Never reset history to reuse IDs.
