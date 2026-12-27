# Nemo architecture

Nemo owns HTTPS, AIO, and edge services. Kelp owns accounts, tickets and the
game runtime. Wureta is a read-only behavioral reference.

Nemo 0.1.0-dev uses the Comfort security crate at revision
`1792ba9da7a2272ca5f1b455194c168d6529ed8c`. Its TLS manager validates PEM
material and supplies the Rustls certificate resolver. Tokio owns socket
scheduling and shutdown. Hyper parses HTTP/1.1. Nemo owns routing, configuration
and admission budgets. ComfortEngine remains in Kelp. Comfort's game transport
and simulation lifecycle are independent of the HTTPS service.

The Rust listener accepts loopback traffic only. On SIGINT it stops accepting
and waits for in-flight connections to finish within their existing deadlines.
