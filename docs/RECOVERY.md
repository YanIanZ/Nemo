# Loopback deployment and recovery

1. Build with `cargo build --locked --release`. Use an unprivileged QA user,
   private Kelp socket directory and mode 0600 keys. Keep manifests separate
   from keys and account data. Use only disposable accounts.
2. Run `target/release/nemo --check-config CONFIG.json` then
   `target/release/nemo CONFIG.json`. Verify the ready event and GET /healthz
   using the configured CA and hostname. This confirms listener readiness only.
   Verify discovery and a synthetic Kelp login separately.
3. Optional `"login_budget":{"rps":4,"burst":12}` sets per-IP auth limits.
   Positive smaller values are allowed. Default `"trusted_proxies":[]` ignores
   forwarded addresses. In an isolated QA namespace only, up to eight exact
   loopback IPs may be listed. Every process able to bind a trusted address
   gains proxy trust. Require exclusive access and overwrite X-Forwarded-For
   at ingress. Repeated or malformed XFF and Forwarded from trusted peers return 400.
   TCP admission always uses the peer. Keep public forwarding disabled.
4. Save the previous PEM set privately. Stage replacements, validate the
   config and signal HUP. Verify tls_reload and each SNI using a fresh
   connection. On failure restore all previous paths before retrying.
   For config or binary rollback send TERM, allow 28 seconds for HTTP drain
   plus supervisor margin, restore the known-good pair and repeat step 2.
5. For origin failures inspect local status counts, remove the origin config
   and restart with a verified manifest. For control timeouts check Kelp
   availability before retrying login. Registration may have succeeded.
   After session loss require fresh login. Never restore used tokens.

Shield cannot protect a saturated link. Public evaluation requires upstream
network filtering, traffic scrubbing, edge capacity and origin isolation,
plus independent review of proxy trust, TLS, recovery and abuse controls.
