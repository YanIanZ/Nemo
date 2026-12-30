# Gateway security

[Endpoint validation and limits](../CONFIGURATION.md) · [Account controls](../ACCOUNT_SECURITY.md) · [Cloudflare](../CLOUDFLARE.md) · [Provider settings](../PROXYCHECK.md)

Start on loopback. Trust forwarding headers only from configured peers. Keep TLS keys and control sockets private. Budget control requests independently from large downloads. Keep authentication traces disabled. Review cumulative status counters separately from Kelp consumption metrics. Local provider mocks require private QA, loopback destinations, an unset ProxyCheck API key configuration and test-only Turnstile credentials. Never set QA transport variables on staging or live hosts.
