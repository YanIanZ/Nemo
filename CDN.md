# Nemo asset delivery

Nemo snapshots local files at startup. Requests only select configured keys.
Publish only files approved for public distribution.

## Paths and budgets

- `GET /cache/KEY` reads a startup cache key, verified release key or explicitly allowed origin object.
- `GET /cache/gtps-v26-N/items.dat` and `GET /cache/gtps-v26-N/game/items.dat` select `gtps-item-dat/N.dat`. The decimal catalog checksum selects the compatibility path. It does not authenticate the catalog.
- `GET /cache/sha256/HEX` selects the exact startup bytes by lowercase SHA-256 digest. Hash URLs are public and immutable for one year. Named URLs use `private, no-cache` and support conditional revalidation. An old digest can disappear from the server when a release is replaced.
- The `sha256/` namespace is generated internally. Only verified release input may populate `registry/`. Neither namespace accepts a version prefix. Local paths and origin keys cannot override these names.
- Configured files have a 4 MiB limit each. A configured items.dat must contain 6 bytes through 8 MiB. Configured files, items.dat and release entries together have a 16 MiB budget. Alias keys consume no additional payload budget. Identical inputs count toward the logical budget but share storage. A conflicting key or over-budget release rejects the entire addition.
- Origin responses keep their existing separate cache limits. They support validators and ranges but do not populate immutable aliases. A range miss fetches the full allowed object before slicing it.

## Resumable downloads

Every representation has a quoted SHA-256 ETag. A matching `If-None-Match` takes precedence and returns 304. To resume a failed download, send a single `Range: bytes=4096-` with the original strong ETag in `If-Range`. A stale, weak or date validator returns the complete 200 response. Replace any partial local file in that case.

A valid single interval returns 206 with inclusive `Content-Range` and exact length. Open-ended and suffix forms are supported. Oversized ends are clipped. Malformed, repeated, multipart or unsatisfiable byte ranges return 416 with `Content-Range: bytes */SIZE`. Unsupported range units return the complete response. Byte slices share the underlying immutable buffer.

## Verification

Run `cargo test --locked`, `cargo build --locked` and `python3 -B tests/range.py target/debug/nemo`. The integration test creates disposable TLS credentials, a synthetic catalog and an independent asset on loopback. It checks full transfers, range boundaries, preconditions, legacy and immutable paths, and missing digests.

## Backpressure

Nemo admits up to 16 concurrent cache transfers per process and two per
connection. A slot covers the lookup, any origin wait and all outstanding
body slices retained by the HTTP transport. On overload an admitted request
gets 503 with `Retry-After: 1`. Proxy validation and request rate limits
still apply. There is no download wait queue. Each poll yields at most
16 KiB of shared data. Cancellation releases the slots when the final
slice is dropped. Bytes already copied into TLS or OS buffers can still be
in transit. This does not measure delivery or acknowledgements.

Discovery, login and health requests need no download slots. They share
connection, rate and transport limits. This limits competition from slow
readers but cannot reserve network bandwidth or prevent link saturation.
Use `python3 -B tests/stream.py target/debug/nemo` to exercise 16 paused
readers, overload, control availability and recovery on loopback.
