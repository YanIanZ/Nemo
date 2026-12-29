# 0.1.0-dev

Introduced a Comfort-backed Rust HTTPS discovery listener, bounded configuration,
connection limits and timeouts, shutdown draining, and an HTTPS regression script.

Added Rust login and registration over the private Kelp control socket. Added an
HTTPS-to-ENet regression for credential denial and single-use ticket replay.

Restyled the Kelp WebView login form for narrow and short windows, with readable
labels, visible keyboard focus, and distinct login and registration actions.

Updated the WebView palette to blue and gold while retaining the responsive login panel.

Added opt-in remembered login with rotating, HTTPS-only browser sessions and
independent single-use Kelp admission tickets.

Made browser-session saving automatic and removed the remember-me checkbox.
An expired saved session returns to the sign-in form.

## Development changes

Added Comfort Shield admission before TLS and request bodies, independent login limits and local Sentinel shutdown reporting.

Added transactional PEM rotation, bounded HTTP/1.1 reuse and SIGTERM draining.

Bound Kelp control work to one transaction, reject invalid acknowledgements and token reuse, and add disposable saved-world QA.

Added opt-in bounded local cache with version aliases and SHA-256 ETags.

Bound Rust forms to browser cookies and validated login authority and Origin. Added macOS WebKit-to-ENet QA.

Added opt-in loopback HTTPS cache misses with separate Comfort client TLS, allowlisted keys and bounded positive and negative slots.

Added /healthz, operator-triggered Sentinel reports, handler latency buckets and in-flight drain regression.

Added configuration preflight, advertised login port override, opt-in client filtering and bounded beta discovery records.

Verified macOS 5.63 world rendering on protocol 230. Added a read-only client cache preflight and corrected cookie issuance tracing.

Added optional paired ENet regression for the KELP and START join paths.

Separated the five-second HTTP body deadline from Kelp control deadlines.
Added bounded status and latency tracing for early exits and timeouts.

Added temporary network, form and optional device registration and login
limits. Extended loopback tests with independent device_id and hwid checks
using new cookie jars and an untrusted forwarding header.

## Internal Comfort QA

Pinned Comfort security/1.4-internal at c63b015. Package metadata still reports 1.2.0-rc.1.

Internal QA upgraded Comfort security/1.4-internal from c63b015 to 418e75e. Cargo metadata remains 1.2.0-rc.1. No public release.

## Internal delivery preview (unreleased)

- Added the local item compiler, signed snapshots, immutable release history,
  guarded rollback, verified replication and Kelp activation API.
- Added content-addressed paths, conditional ranges, bounded streaming and
  opt-in NMD1 patches with integrity checks and full download recovery.
- Added Pulse route timing, isolated REEF and HTTPS regression tests and
  local benchmarks. The custom catalog requires an opted-in client.
