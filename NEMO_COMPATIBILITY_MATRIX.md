# Compatibility matrix

Reference [Wureta HTTPS AIO](https://github.com/YanIanZ/wureta-gtps/blob/5b338ca/docs/HTTPS-AIO.md)
and rust/src/http/{aio,app,stages}.rs. Scope is behavior only.

| Capability | Nemo evidence and remaining gate |
|---|---|
| POST discovery | tests/https.sh verifies exact records, port and terminator. Optional UA filter, maintenance and beta endpoint records unit tested. |
| Dashboard and close | WKWebView auto-resume passed. 5.63 WebView opened and submitted the dashboard. Other clients pending. |
| Validate and register | HTML JSON and private socket. Kelp issues opaque tickets. No password-bearing legacy tokens or account import. |
| Checktoken | 307 preserves POST. Cookie rotation replaces legacy credential replay. Saved cookie observed on return. Persistence across process restart unverified. |
| Multi-domain TLS | Comfort default and SNI, all-or-nothing PEM rotation, bounded HTTP/1.1 reuse and HTTP/2 streams. No plaintext listener or automated issuance. |
| Protect | Shield before TLS and HTTP body, IP, subnet, global and login budgets. Exact loopback proxy opt-in. No signature rules or ban feeds. |
| Identity Shield | No shared sanctions, challenge, escalation or CLI. Needs explicit Kelp ownership and false-positive tests. |
| Request hygiene | 8 KiB HTTP buffer, 4 KiB POST, time limits. Legacy method policy differs. |
| CDN | Manifest GET, numeric v26 aliases, item hash mapping and ETag revalidation implemented. Loopback HTTPS misses and negative TTL tested. No external origin, ranges or live sync. |
| Landing | Index, status, downloads, platform hosts aliases and raw hosts pending. |
| DNS | Narrow and full DoH disabled. Resolver policy required before forwarding. |
| Operations | JSON config and signals. No legacy env/config.txt precedence, proxy chain, firewall or capture download. |
| Observability | SIGUSR1 and shutdown Sentinel reports, handler latency buckets, healthz, bounded auth trace. No request payload capture. |
| Game | Disposable ENet QA passed through map and OnSpawn. QA 228 and 230 passed. Stock macOS 5.63 accepted protocol 230 and rendered KELP. Paired ENet clients verified START alias, mutual spawn, movement and removal. Two stock clients remain a gate. |
