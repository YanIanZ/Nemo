# Nemo

**HTTPS gateway for [Kelp](https://github.com/YanIanZ/Kelp)**
0.9.1-beta · Rust · Comfort 1.7.0-dev.1 · [License](LICENSE)

Nemo handles HTTPS discovery, browser sign-in, session renewal, logout and delivery of authorized resources. Kelp owns player accounts, credential checks, game tickets and gameplay state. The two services communicate over a private Unix socket.

> [!IMPORTANT]
> **Build prerequisite** — This branch pins an unpublished Comfort revision. A fresh public checkout cannot resolve it yet. Developers with an authorized local copy can follow the [Comfort setup guide](docs/COMFORT_INTEGRATION.md). Hosted CI requires the same revision upstream.

[Run locally](docs/GETTING_STARTED.md) · [Configure Google SSO](docs/auth/GOOGLE_SSO.md) · [Review test evidence](docs/ENGINEERING_HANDOFF.md) · [Deploy](DEPLOYMENT.md)

## Sign-in experience

<img src="docs/images/nemo-login.png" width="540" alt="Nemo sign-in at 320 and 390 CSS pixels, showing Kelp login, account creation and optional Google portal sign-in">

The browser page supports account creation, saved login, recovery guidance and account switching. The optional Google button appears when OpenID Connect is configured. Google verifies the user's identity for the Nemo portal. Entering the game still requires a Kelp account.

## Service boundaries

```mermaid
flowchart LR
    Browser -->|HTTPS| Nemo
    Nemo -->|Private control v1| Kelp
    Client[Game client] -->|Game ticket over ENet| Kelp
    Nemo -->|Optional OpenID Connect| Google
    Nemo -->|Approved resources| Origin[HTTPS origin]
```

| Operation | Default behavior | Authority |
| --- | --- | --- |
| Browser login | 15-minute session with rotation on refresh | Kelp validates credentials |
| Game admission | Single-use ticket, valid for two minutes before redemption | Kelp |
| Late logout | Separate 24-hour handle, scoped to one session generation | Nemo coordinates revocation with Kelp |
| Google portal login | Disabled by default, up to 15 minutes when enabled | Google verifies identity, Nemo manages the portal session |
| Catalog checks | Client-managed by default, local paths enable metadata checks | Deployment operator supplies authorized metadata |

Logout handles are kept in memory. A gateway restart or capacity eviction can shorten their lifetime. An uncertain logout response preserves the applicable handle for retry. See [logout coordination](docs/auth/LOGOUT_COORDINATION.md).

## Engineering status

Local qualification covers HTTPS, WebKit, paired Kelp sessions and offline Google token validation. The [engineering handoff](docs/ENGINEERING_HANDOFF.md) identifies the tested revisions. Live Google consent, edge-provider checks and sustained multi-IP capacity tests remain open. Burst request counts do not establish player capacity.

## Documentation

| Task | Guide |
| --- | --- |
| Build and start a private instance | [Getting started](docs/GETTING_STARTED.md) · [Dependency setup](docs/COMFORT_INTEGRATION.md) |
| Operate the gateway | [Configuration](docs/CONFIGURATION.md) · [Deployment](DEPLOYMENT.md) · [Troubleshooting](docs/TROUBLESHOOTING.md) |
| Integrate Kelp | [Architecture](docs/architecture/NEMO_ARCHITECTURE.md) · [Control protocol](docs/architecture/KELP_SERVICE_CONTRACT.md) · [Paired tests](docs/qa/KELP_INTEGRATION.md) |
| Manage identity | [Authentication](docs/auth/AUTHENTICATION_LIFECYCLE.md) · [Google SSO](docs/auth/GOOGLE_SSO.md) · [Tickets](docs/auth/TICKET_LIFECYCLE.md) |
| Protect traffic | [Gateway security](docs/security/GATEWAY_SECURITY.md) · [Cloudflare](docs/CLOUDFLARE.md) · [ProxyCheck](docs/PROXYCHECK.md) |
| Serve authorized resources | [Catalog compatibility](docs/content/CATALOG_COMPATIBILITY.md) · [Delivery](docs/content/CONTENT_DELIVERY.md) |
| Review readiness | [Migration inventory](docs/migration/WURETA_HTTPS_INVENTORY.md) · [Regression report](docs/migration/REGRESSION_REPORT.md) · [Benchmarks](docs/performance/BENCHMARKS.md) |
| Contribute | [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md) · [Roadmap](ROADMAP.md) · [Changelog](CHANGELOG.md) |
