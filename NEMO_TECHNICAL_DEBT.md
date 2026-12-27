# Engineering debt

* P0. Loopback only. A process-wide dashboard token does not bind a browser.
  Verify origin and client cookie behavior before choosing per-session CSRF.
  Trust only the socket peer. No proxy headers, external listener or remote admin.
* P0. ShieldEngine::check_connection_admission consumes rate tokens and global
  utilization. It has no release handle for max_connections_per_ip. Propose
  an additive try_acquire_connection returning a bounded RAII lease in
  comfort-security, including mapped IPv6, cap, cancellation and churn tests.
* P1. TlsCertManager swaps individual PEM pairs. Propose replace_certificate_set
  for default plus overrides with validate-before-commit, removed-name and
  concurrent-reader tests. Until then stage a fresh manager in Nemo.
* Submit each proposal separately using Comfort CONTRIBUTING.md, with bounded
  allocation evidence, fmt, clippy and workspace tests. No upstream change filed.
* Comfort core ModuleManager and comfort-net transport do not own a Hyper
  listener. Keep Tokio scheduling, signals and JoinSet in Nemo. No game engine
  dependency. Keep Comfort errors internal and use ErrorKind HTTP mappings.
* HTTP/2 deferred. Hyper has only http1 enabled. Require stream admission, flow
  control, header limits, reset budgets, GOAWAY and WebView ALPN tests first.
* Sentinel shutdown counters cover the edge. Still need latency distributions,
  live private diagnostics, load measurements, fuzzing and restart drills.
* Kelp listener.rs serializes control transactions and allows ten seconds.
  Nemo bounds handler work at five seconds. A registration may persist if the
  follow-up login times out. No automatic retries. Agree on typed busy outcomes
  and a cancellation contract before increasing concurrency.
