# Nemo architecture

Nemo owns HTTPS, AIO, and edge services. Kelp owns accounts, tickets and the
game runtime. Wureta is a read-only behavioral reference.

Nemo 0.1.0-dev uses the Comfort security crate at revision
`418e75ed4737acd5c3f8c304ab103724640cbf5a`. Its TLS manager validates PEM
material and supplies the Rustls certificate resolver. Tokio owns socket
scheduling and shutdown. Hyper parses HTTP/1.1 and HTTP/2 selected by TLS ALPN. Nemo owns routing, configuration
and admission budgets. ComfortEngine remains in Kelp. Comfort's game transport
and simulation lifecycle are independent of the HTTPS service.

The Rust listener accepts loopback traffic only. On SIGINT it stops accepting
and waits for in-flight connections to finish within their existing deadlines.

Comfort Shield checks TCP peers before TLS, then budgets each HTTP request
and expensive auth POST separately. Sentinel records bounded counters.
A single blocking worker stages a full Comfort TLS manager on SIGHUP.
The accept loop installs a successful generation for future connections.
HTTP/1.1 reuses a connection for up to 16 requests or 15 seconds before drain.
HTTP/2 permits eight concurrent streams, 8 KiB header lists and a 15-second connection lifetime before GOAWAY.
HTTP/1 headers, body reads and ordinary handlers have five-second deadlines.
Credential and refresh handlers allow 11 seconds per Kelp operation. A
registration can require two operations, so the outer budget and graceful
drain ceiling are 28 seconds. SIGTERM also initiates shutdown on Unix.

Nemo associates optional device claims with a short-lived form cookie tag.
After form validation and before Kelp control calls, it charges separate
network and client budgets. Saved-session checks use the form cookie when
available. Kelp receives no new fields and remains the session authority.

## Signed delivery path

```text
author JSON + approved files -> compiler -> signed immutable store
                                                 |
operator pin + public key -----------------------+
                                                 v
Comfort TLS + admission -> Hyper -> startup cache / SHA-256 / optional NMD1
                         |                       |
                         +-> private Kelp IPC    +-> verified replica
                                                        |
                                             Kelp policy + slot checks
                                                        |
                                               snapshot subscribers
```

Each node preloads a bounded snapshot and streams shared byte slices as
Hyper requests them. Admission reserves capacity before reading an origin
object. Startup parsing, signature checks and synchronous file reads stay off
the request path. A separate Tokio runtime, Redis and remote storage are
unnecessary for this single-node configuration. The immutable disk store
is durable release history, not an evicting disk cache. Origin objects
retain their existing memory cache and per-key deduplication.

Comfort provides TLS, request defense, identity parsing and Kelp's item
constraints. A reusable transport-level permit retained through response
frames and a generic HTTP timing observer would let Comfort host more
of the integration. Nemo currently implements these on Hyper. External
routing and independent node health decisions remain deployment work.
