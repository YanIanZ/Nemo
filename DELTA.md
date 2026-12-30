# Optional client catalog updates

NMD1 is a private format for an opt-in Rust client. Existing clients keep their
full catalog path. This module adds no HTTP endpoint and changes no game packet.
A publisher can call `nemo::delta::build_delta(base, target)` with authorized
catalog bytes. Publish a patch only if it is smaller than the complete target.
Keep the complete target available.

## Client contract

Obtain the expected target SHA-256 and release version from an independently
authenticated source. Reject obsolete releases in that source before installation.
The protocol checksum, the patch's base hash and an ETag received alongside the
bytes are insufficient to authenticate the release.

```rust
use nemo::delta::{self, Installed};
use std::{io::{self, Read}, path::Path};

fn update<R: Read>(
    destination: &Path,
    trusted_sha256: [u8; 32],
    patch: Option<&mut dyn Read>,
    fetch_full: impl FnOnce() -> io::Result<R>,
) -> io::Result<Installed> {
    delta::install(destination, trusted_sha256, patch, fetch_full)
}
```

Use a trusted, single-writer directory and a caller-selected file path. Never
accept the destination from a patch. Set transport deadlines and cap concurrent
updates. The API is blocking. Run it away from async request workers.
Pass `None` if negotiation or fetching the patch failed. When the base is absent
or a patch fails to read, decode or verify, the installer opens the full reader
once. Both paths require the same final hash. `apply_delta` is the in-memory
variant without fallback or filesystem access.

The installer rejects symlinks and nonregular destinations. It writes verified
bytes to an exclusive sibling file, syncs the file and renames it into place.
On Unix the new file uses mode 0600 or stricter. Consumers must reopen the path.
Write and rename failures return an error with best-effort temporary file cleanup.
Atomic visibility assumes a local filesystem supporting atomic replacement.
Directory durability following a power loss and cleanup after process death
are outside this API.

## NMD1 encoding

| Offset | Contents |
| --- | --- |
| 0–3 | ASCII NMD1 |
| 4–35 | Raw SHA-256 of the exact base file |
| 36–39 | Unsigned little-endian target length in bytes |
| 40 onward | One record per 4096-byte target chunk, in order |

Tag 0 copies the corresponding byte range from the base. Tag 1 is followed by
the exact bytes of that chunk. The final chunk uses the remaining target length.
There are no offsets supplied by the sender. Unknown tags, copies beyond the
base, short reads and trailing bytes fail validation.

Base and target must each contain 6 through 8,388,608 bytes. The maximum
encoded size is 8,390,696 bytes for 2048 literal records. Reader limits probe
one additional byte to detect oversized input. Budget for base, patch and
output in memory together, plus allocator and transport overhead.

Run `cargo test --locked --lib delta` for synthetic regression tests.

## Serving an opt-in patch

With registry configured, add a sibling field
`"registry_delta":{"base_release":"PREVIOUS_MANIFEST_SHA256","max_bytes":1048576}`.
Keep both signed releases locally. Startup generates at most one smaller
patch under /cache/registry/delta/BASE_DAT_HASH/TARGET_DAT_HASH.nmd1.
The cap and registry budget apply. Leave headroom for other local files.
Source::sync_with_delta accepts a verified base snapshot and client byte cap.
It checks reconstructed bytes against the new signed target. Unavailable,
oversized or corrupt patches trigger the normal full download. Ordinary
Source::sync never requests a patch. See tests/registry.rs.
