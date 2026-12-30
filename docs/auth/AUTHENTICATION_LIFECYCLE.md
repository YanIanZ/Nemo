# Authentication lifecycle

Gameplay uses Kelp-owned accounts only. [Optional Google SSO](GOOGLE_SSO.md) establishes an independent portal identity. The dashboard sets a secure form cookie. Requests require matching origin and CSRF proof for browser form operations. Browser authentication refusals accepting text/html get a fresh form and generic message with HTTP 401. Scripted failures preserve the JSON error. Refusal reasons stay inside the service boundary. Recovery directs users to the operator and issues no credentials. The management page supports switching accounts.

Default session duration is 900 seconds. A successful login or refresh rotates generation-specific cookies. Native remembered login requires explicit Kelp support and an account-bound single-use grant. The optional `qa-native-refresh` build is for isolated client tests. Keep it disabled in normal deployments.

[Control protocol](../architecture/KELP_SERVICE_CONTRACT.md) · [Account controls](../ACCOUNT_SECURITY.md)
