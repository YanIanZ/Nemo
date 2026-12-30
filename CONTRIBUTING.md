# Contributing to Nemo

Nemo is an internal infrastructure repository governed by strict reliability, security, and anti-overengineering rules.

## Repository Authority & Scope

1. **Exclusive Repository Scope**: Modify files only within Nemo. Sibling repositories (`Kelp`, `Comfort`, `Retro`) and parallel local worktrees are read-only integration references unless separately authorized.
2. **Pinned Comfort Dependency**: Keep `comfort-core` and `comfort-security` pinned to `1c00bbb3b4d3ccb99c190322af37a8a7ef8ff612` in `Cargo.toml` and `Cargo.lock`. Do not introduce unpublished Comfort crates or unpinned Git branches.
3. **Synthetic Fixtures Only**: Never commit credentials, TLS private keys, Ed25519 signing keys, customer catalogs, packet captures, player databases, or proprietary game assets. Generate ephemeral keys and synthetic payloads inside temporary directories during tests.
4. **Loopback Default**: Keep `DeploymentMode::Local` (`127.0.0.1` / `::1`) as the default behavior. Never auto-expose development or test services on `0.0.0.0` or `::`.

## Anti-Overengineering Policy

Prefer small, cohesive Rust modules built on Tokio, Hyper, Rustls, and Comfort primitives:
- **Do not add**: microservices, Redis, Kafka, distributed databases, Kubernetes requirements, competing HTTP frameworks, custom cryptography, generic plugin/scripting engines, or mandatory paid third-party APIs.
- Keep third-party providers (Cloudflare Turnstile, ProxyCheck.io, R2/HTTPS origin) strictly optional so local development and CI run 100% offline.

## Build & Isolated Target Directories

When live local QA daemons are running out of `target/`, point Cargo at an isolated target directory:

```sh
export CARGO_TARGET_DIR="/tmp/nemo-dev-target"
```

On macOS, ensure OpenSSL-backed Python 3 and HTTP/2-capable `curl` precede system LibreSSL tools in `PATH`:

```sh
export PATH="/opt/homebrew/opt/curl/bin:/opt/homebrew/bin:$PATH"
```

## Mandatory Pre-Commit Verification Gates

Every change must pass all of the following with zero warnings before commit:

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo clippy --locked --all-targets --features qa-native-refresh -- -D warnings
cargo test --locked
cargo test --locked --features qa-native-refresh
cargo build --locked --bins --example sync
cargo build --locked --release --bins
```

Run the affected integration suites against `"$CARGO_TARGET_DIR/debug"`:
- TLS, ALPN, SNI rotation, deadlines: `bash tests/https.sh "$CARGO_TARGET_DIR/debug/nemo"`
- Native WebView control & feature gates: `python3 -B tests/native_control.py "$CARGO_TARGET_DIR/debug/nemo"`
- Signed registry & sync: `python3 -B tests/delivery.py "$CARGO_TARGET_DIR/debug"`
- CDN ranges, backpressure, Pulse, origin, sidecars: `tests/range.py`, `tests/stream.py`, `tests/pulse.py`, `tests/origin_qa.py`, `tests/acceleration.py`
- Degraded-operation & corruption recovery: `python3 -B tests/reliability.py "$CARGO_TARGET_DIR/debug"`
- Qualification preflight: `python3 -B tools/qualify_0_9_1.py --mode preflight --bin-dir "$CARGO_TARGET_DIR/debug"`

## Performance & Documentation Standards

- Record actual benchmark measurements separately from engineering research targets (`PERFORMANCE.md`). Never extrapolate loopback timings to production multi-host capacity.
- Keep documentation concise, accurate, and non-redundant; verify `mdbook build docs` succeeds cleanly when editing handbook chapters.
- Do not push tags, merge pull requests, or publish releases without explicit owner authorization.
