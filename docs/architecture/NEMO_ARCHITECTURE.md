# Nemo 0.9.1-beta gateway

`configuration` checks the deployment profile before `gateway` loads TLS and cache snapshots. `routing` handles HTTP/1.1 and HTTP/2, request deadlines, status, discovery and authentication routes. `security` bounds connection and request admission. `authentication` validates forms, `accounts` tracks abuse and `providers` evaluates risk. `integration` communicates with Kelp. `sessions` and `tickets` retain bounded, volatile state. Only Kelp persists player records and owns game sessions.

`cache` and `content` serve configured assets. Separate stream permits protect authentication. `observability` reports aggregates, including ticket issuance age estimates. `maintenance` controls temporary admission and discovery notices. Send SIGUSR1 for local metrics, SIGHUP to stage TLS, cache, catalog and maintenance updates, SIGTERM for draining. Change runtime budgets, network policy, credentials and readiness policy through a controlled restart. A failed local IP database reload can retain its previous rules.

[Dependency pin](../COMFORT_INTEGRATION.md) · [Ownership and protocol](KELP_SERVICE_CONTRACT.md) · [Limits](../CONFIGURATION.md)
