# Compatibility inventory

| Surface | Reference behavior | Rust evidence |
|---|---|---|
| Discovery POST | Line records, alternate host, UA policy, optional second game address and terminator | Loopback payload and method fixture. UA and second address pending. |
| Dashboard GET/POST | HTML WebView and client context | Rust form verified over TLS. Official WebView pending. |
| Validate POST | HTML carrying JSON login result | Rust HTTPS-to-Kelp ticket handoff tested with the independent ENet client. Official WebView pending. |
| Checktoken GET/POST | 307 then refresh response | Rust rotates an opt-in browser session when its cookie is available. Native cookie persistence pending. |
| Validate close GET | WebView close response | Rust close route available. Official WebView pending. |
| TLS | Multi-SNI, reload, TLS 1.2/1.3 | Comfort resolver with static SNI overrides, HTTP/1.1. Live reload pending. |
| Configuration | config.txt, JSON, env, CLI | Bounded Rust QA JSON |
| Landing, status, hosts and downloads | Public routes and static files | Pending |
| CDN | Legacy cache alias, conditional GET, negative caching and upstream miss | Pending |
| DoH | GET/POST narrow host policy and optional upstream | Pending |
| Capture and diagnostics | Restricted authorized access | Pending |
| Protect and Shield | Connection, IP, subnet, route budgets and sanctions | Global connection and deadline bounds only |
