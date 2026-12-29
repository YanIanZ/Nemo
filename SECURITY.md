# Current security boundary

The Rust listener accepts loopback only, validates TLS key file modes on Unix,
caps concurrent connection tasks at 64, applies a three-second handshake
deadline and a five-second request body deadline, and bounds discovery bodies to
4096 bytes. Each Kelp control operation has an independent 11-second deadline.
Optional authentication tracing emits bounded event labels, flags, timings and
status codes. Keep tracing disabled outside isolated QA.

Keep Nemo's control socket private. See [Kelp QA](docs/KELP_QA.md) for
generation-specific logout, retry behavior and the WireGuard requirements
for advertising a private game destination. The HTTPS listener remains local.

The Python QA login path and Rust discovery path are local test tools. A public
listener requires gateway authorization, rate limiting, trusted proxy policy,
private diagnostics, dependency audit and independent review. Kelp must issue
opaque one-use tickets. Reusable passwords have no place in game packets.
