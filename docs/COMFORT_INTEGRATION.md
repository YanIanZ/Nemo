# Comfort Framework Integration Guide

## Local 1.7.0-dev.1 prerequisite

Only `comfort-core` and `comfort-security` are requested. The storage branch is an unpublished local checkout. Clean GitHub Actions cannot resolve this revision until the Comfort owner makes it reachable from the canonical URL. Do not publish a dependency copy or substitute another SHA. In a shell with the authorized local checkout next to Nemo, run

```sh
set -e
COMFORT=$(cd ../comfort-17 && pwd -P)
git -C "$COMFORT" cat-file -e "30e76a976ec46aeb031f3b5ce0efb44585a8f4ff^{commit}"
CARGO_NET_GIT_FETCH_WITH_CLI=true GIT_CONFIG_COUNT=1 \
  GIT_CONFIG_KEY_0="url.file://$COMFORT.insteadOf" \
  GIT_CONFIG_VALUE_0=https://github.com/YanIanZ/Comfort.git cargo fetch --locked
cargo tree --frozen -p nemo
cargo build --locked --bins
cargo build --frozen --bins
cargo fmt --check
cargo clippy --frozen --all-targets -- -D warnings
cargo test --frozen
cargo clippy --frozen --all-targets --features qa-native-refresh -- -D warnings
cargo test --frozen --features qa-native-refresh
```

The Git override applies to the fetch command only. Kelp has its own lockfile and remains a separate process. Its 1.6 revision is `1c00bbb3b4d3ccb99c190322af37a8a7ef8ff612`. See [paired tests](qa/KELP_INTEGRATION.md).

Nemo pins `comfort-core` and `comfort-security` to the authorized internal Comfort revision:

```toml
comfort-core = { git = "https://github.com/YanIanZ/Comfort.git", rev = "30e76a976ec46aeb031f3b5ce0efb44585a8f4ff" }
comfort-security = { git = "https://github.com/YanIanZ/Comfort.git", rev = "30e76a976ec46aeb031f3b5ce0efb44585a8f4ff" }
```

Nemo deliberately avoids pulling in `comfort-engine` or Comfort's UDP simulation loop; game simulation remains exclusively in Kelp.

## Integrated Comfort Capabilities

| Comfort Component | Crate | Nemo Module | Responsibility |
|---|---|---|---|
| `TlsCertManager` | `comfort-security::tls` | `src/gateway/tls.rs` | Validates default and SNI PEM chains, samples earliest leaf expiry seconds, and supplies the Rustls `ResolvesServerCert` resolver |
| `build_mtls_server_config` | `comfort-security::tls` | `src/gateway/tls.rs` | Enforces mandatory client-certificate verification when `origin_pull_ca` is configured |
| `TrustedProxyPolicy`, `IpCidr`, `canonicalize_ip` | `comfort-security::proxy` | `src/security/mod.rs`, `src/providers/cloudflare.rs`, `src/providers/mod.rs` | Canonicalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d` -> IPv4), parses IPv4/IPv6 CIDRs, and validates `X-Forwarded-For` proxy hops |
| `ShieldEngine`, `ShieldConfig` | `comfort-security::shield`, `comfort-core` | `src/security/mod.rs` | Enforces pre-TLS connection admission and 8 route-isolated token-bucket rate limiters |
| `AppFirewallFallback` | `comfort-security::firewall` | `src/security/mod.rs` | Bounded 1,024-entry temporary IP cooldown table triggered after repeated hygiene or rate-limit strikes |
| `SentinelMetrics` | `comfort-security::metrics` | `src/security/mod.rs`, `src/main.rs` | Tracks connection/HTTP rejection counters, error kinds, readiness bit, and `tls_expiry_remaining_secs` exported via `SIGUSR1` and shutdown |
| `SlugId` | `comfort-core` | `src/registry.rs` | Enforces canonical custom item identifier grammar aligned with Kelp's registry loader |

## Lifecycle & Upgrade Discipline

1. **Minimal dependencies**: Keep crate selections strictly limited to `comfort-core` and `comfort-security`.
2. **Staged Atomic Reload**: Because `TlsCertManager` validates individual pairs, `src/gateway/tls.rs` builds a fresh `TlsCertManager` on a background worker during `SIGHUP` and swaps the active `Arc<ServerConfig>` only if the default certificate, every SNI override, and any `origin_pull_ca` bundle all validate cleanly.
3. **Downstream Compatibility Gate**: Before changing the pinned `rev` in `Cargo.toml`:
   - Require the target commit on the authorized upstream before publication. Local 1.7 qualification currently uses the exception documented above.
   - Run `cargo test --locked`, `cargo clippy --locked --all-targets -- -D warnings`, `bash tests/https.sh`, `tests/reliability.py`, and paired Kelp `nemo_contract_qa.py` + `kelp_qa.py`.
   - Confirm `Cargo.lock` records the exact commit SHA with zero floating references.
