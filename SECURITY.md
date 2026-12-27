# Current security boundary

The Rust listener accepts loopback only, validates TLS key file modes on Unix,
caps concurrent connection tasks at 64, applies a three-second handshake
deadline and five-second header and body deadlines, and bounds discovery bodies to 4096
bytes. The executable emits lifecycle events without request data.

The Python QA login path and Rust discovery path are local test tools. A public
listener requires gateway authorization, rate limiting, trusted proxy policy,
private diagnostics, dependency audit and independent review. Kelp must issue
opaque one-use tickets. Reusable passwords have no place in game packets.

Shield uses the direct TCP address, including when forwarded headers exist.
Three separate Shield engines bound connection attempts, all parsed requests
and credential/refresh POSTs. The latter allows 4 per second per IP with
burst 12. Local clients share these budgets. Rate denial closes the connection.
These are QA defaults without volumetric DDoS test evidence.


One authentication transaction can hold the Kelp permit at a time. Each
socket operation is bounded to 11 seconds. A timeout releases the permit
and returns 504. A client body timeout returns 408. Registration is never
retried automatically. Check account state before retrying a failed sign-up.
