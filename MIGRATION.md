# Migration

See [current inventory](NEMO_COMPATIBILITY_MATRIX.md). Rust already implements the private Kelp bridge. Preserve wire behavior using synthetic fixtures only. Never import legacy accounts, player data or credentials.

The working branch extends main 931c3db with Shield, Sentinel, staged SNI
rotation, HTTP/2, bounded manifest and origin delivery and rotating Kelp
sessions. Preserve POST redirects and HTML login responses. See the
[GTYD comparison](docs/SAVED_LOGIN.md) for the native refresh compatibility gap.

Comfort's HTTP adapter provides a separate listener and admin plane. Its
proxy parser is reusable directly through comfort-security. Keep Hyper
ALPN dispatch and Tokio draining here until the adapter exposes matching
stream and reload controls. comfort-net handles game transport. Kelp owns
credential verification and revocation. Comfort API proposals remain local
in NEMO_TECHNICAL_DEBT.md pending coordination.
