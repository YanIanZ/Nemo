# Nemo architecture

Nemo owns HTTPS, AIO, and edge services. Kelp owns accounts, tickets and the
game runtime. Wureta is a read-only behavioral reference.

Nemo 0.1.0-dev uses the Comfort security crate at revision
`1792ba9da7a2272ca5f1b455194c168d6529ed8c`. Its TLS manager validates PEM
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
