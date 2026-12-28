# Roadmap

See [progress](NEMO_PROGRESS.md), [technical debt](NEMO_TECHNICAL_DEBT.md) and
[compatibility](NEMO_COMPATIBILITY_MATRIX.md).

- Current QA covers TLS reload, bounded HTTP/1, local cache and Kelp ticket handoff.
- Stock macOS 5.63 rendered KELP on protocol 230. Retest the START alias and two-player roster with stock clients.
- Local origin and signal diagnostics are tested. Evaluate external origin policy separately.
- Require multiplayer rendering, reconnect, load, fuzz and recovery evidence before stable release.

Verify optional device field availability with a disposable stock client
using presence-only diagnostics. Review shared-network false positives
and counter capacity under load before enabling public access.

## Internal Comfort QA

Before public CI or release, verify availability of the pinned Comfort revision from an approved source. Repeat regression tests if the revision changes.
