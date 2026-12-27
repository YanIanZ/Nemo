# Release blockers

1. Install a matching, trusted TLS identity in the authorized client test
   environment and expose the local QA service on port 443.
2. Verify what the official WebView forwards to ENet. Rust Nemo has passed
   the separate HTTPS-to-Kelp ticket regression. The legacy token includes reusable credential material.
3. Confirm the target client build and protocol. The Wureta reference labels
   5.63 as protocol 230, while Kelp QA currently admits protocol 228.
4. Kelp needs client-compatible map and spawn packets, observer synchronization,
   two-client disconnect and reconnect evidence, and actual world rendering.
5. Nemo has no configured Git remote. Review the local milestone branch.
