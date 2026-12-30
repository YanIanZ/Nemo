# External catalog policy

Omit `items_dat` for independent client distribution. Nemo reports UNKNOWN without local evidence. A local path with the default auto mode enables metadata-only checks. A regular file of 6 bytes through 8 MiB is read without modification. Metadata includes header version and count, Kelp checksum, SHA-256, size, verification time and an operator-provided supported client label.

AVAILABLE means configured checks passed. Without a pinned identity this cannot prove official origin. UNAVAILABLE indicates missing input, VERSION_MISMATCH a version mismatch, INCOMPATIBLE a recognized custom header, and INTEGRITY_ERROR a size, read or identity failure. Set `catalog.require_compatible_for_ready` to require AVAILABLE. Use the Kelp operator's expected version and digest. No runtime negotiation with Kelp occurs.

Only use `catalog.distribution = "authorized_local"` with explicit redistribution rights. A mismatch omits catalog routes and the cached bytes must match the evaluated digest. No catalog sidecars are published. Never list private files as general assets or origin keys.
