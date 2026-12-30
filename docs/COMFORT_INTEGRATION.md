# Comfort Framework Integration Guide

Nemo pins `comfort-core` and `comfort-security` to the authorized internal Comfort revision:

```toml
comfort-core = { git = "https://github.com/YanIanZ/Comfort.git", rev = "1c00bbb3b4d3ccb99c190322af37a8a7ef8ff612" }
comfort-security = { git = "https://github.com/YanIanZ/Comfort.git", rev = "1c00bbb3b4d3ccb99c190322af37a8a7ef8ff612" }
```

Nemo deliberately avoids pulling in `comfort-engine` or Comfort's UDP simulation loop; game simulation remains exclusively in Kelp.

## Integrated Comfort Capabilities

| Comfort Component | Crate | Nemo Module | Responsibility |
|---|---|---|---|
| `TlsCertManager` | `comfort-security::tls` | `src/tls.rs` | Validates default and SNI PEM chains, samples earliest leaf expiry seconds, and supplies the Rustls `ResolvesServerCert` resolver |
| `build_mtls_server_config` | `comfort-security::tls` | `src/tls.rs` | Enforces mandatory client-certificate verification when `origin_pull_ca` is configured |
| `TrustedProxyPolicy`, `IpCidr`, `canonicalize_ip` | `comfort-security::proxy` | `src/admission.rs`, `src/cloudflare.rs`, `src/intelligence.rs` | Canonicalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d` -> IPv4), parses IPv4/IPv6 CIDRs, and validates `X-Forwarded-For` proxy hops |
| `ShieldEngine`, `ShieldConfig` | `comfort-security::shield`, `comfort-core` | `src/admission.rs` | Enforces pre-TLS connection admission and 8 route-isolated token-bucket rate limiters |
| `AppFirewallFallback` | `comfort-security::firewall` | `src/admission.rs` | Bounded 1,024-entry temporary IP cooldown table triggered after repeated hygiene or rate-limit strikes |
| `SentinelMetrics` | `comfort-security::metrics` | `src/admission.rs`, `src/main.rs` | Tracks connection/HTTP rejection counters, error kinds, readiness bit, and `tls_expiry_remaining_secs` exported via `SIGUSR1` and shutdown |
| `SlugId` | `comfort-core` | `src/registry.rs` | Enforces canonical custom item identifier grammar aligned with Kelp's registry loader |

## Lifecycle & Upgrade Discipline

1. **No Unpublished Crates**: Keep crate selections strictly limited to `comfort-core` and `comfort-security`.
2. **Staged Atomic Reload**: Because `TlsCertManager` validates individual pairs, `src/tls.rs` builds a fresh `TlsCertManager` on a background worker during `SIGHUP` and swaps the active `Arc<ServerConfig>` only if the default certificate, every SNI override, and any `origin_pull_ca` bundle all validate cleanly.
3. **Downstream Compatibility Gate**: Before changing the pinned `rev` in `Cargo.toml`:
   - Verify the target commit exists on the authorized `YanIanZ/Comfort` repository.
   - Run `cargo test --locked`, `cargo clippy --locked --all-targets -- -D warnings`, `bash tests/https.sh`, `tests/reliability.py`, and paired Kelp `nemo_contract_qa.py` + `kelp_qa.py`.
   - Confirm `Cargo.lock` records the exact commit SHA with zero floating references.
