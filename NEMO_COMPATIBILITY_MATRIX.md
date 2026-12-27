# Compatibility matrix

Reference [Wureta HTTPS AIO](https://github.com/YanIanZ/wureta-gtps/blob/5b338ca/docs/HTTPS-AIO.md)
and rust/src/http/{aio,app,stages}.rs. Scope is behavior only.

| Capability | Nemo evidence and remaining gate |
|---|---|
| POST discovery | tests/https.sh verifies exact records, port and terminator. UA filtering and second address pending. |
| Dashboard and close | dashboard.html auto-resumes. Client context and official WebView pending. |
| Validate and register | HTML JSON and private socket. Kelp issues opaque tickets. No password-bearing legacy tokens or account import. |
| Checktoken | 307 preserves POST. Cookie rotation replaces legacy credential replay. Native cookie retention unknown. |
| Multi-domain TLS | Comfort default and SNI, HTTP/1.1. No plaintext listener or automated issuance. |
| Protect | Shield before TLS and HTTP body, IP, subnet, global and login budgets. No signature rules, proxy trust or ban feeds. |
| Identity Shield | No shared sanctions, challenge, escalation or CLI. Needs explicit Kelp ownership and false-positive tests. |
| Request hygiene | 8 KiB HTTP buffer, 4 KiB POST, time limits. Legacy method policy differs. |
| CDN | Version aliases, item hash mapping, ETag, local assets, negative cache, upstream and live sync require separate trust and storage policies. |
| Landing | Index, status, downloads, platform hosts aliases and raw hosts pending. |
| DNS | Narrow and full DoH disabled. Resolver policy required before forwarding. |
| Operations | JSON config and signals. No legacy env/config.txt precedence, proxy chain, firewall or capture download. |
| Observability | Sentinel aggregate report, bounded auth trace. No request payload capture. |
| Game | Disposable ENet QA passed through map and OnSpawn. Native protocol 228 vs 230, rendering, reconnect and two players remain gates. |
