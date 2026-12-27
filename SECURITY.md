# Current security boundary

The Rust listener accepts loopback only, validates TLS key file modes on Unix,
caps concurrent connection tasks at 64, applies a three-second handshake
deadline and a five-second HTTP deadline, and bounds discovery bodies to 4096
bytes. The executable emits lifecycle events without request data.

The Python QA login path and Rust discovery path are local test tools. A public
listener requires gateway authorization, rate limiting, trusted proxy policy,
private diagnostics, dependency audit and independent review. Kelp must issue
opaque one-use tickets. Reusable passwords have no place in game packets.
