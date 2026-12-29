# Delivery audit and acceptance order

Local base dev/auth-tracing 434f8aa plus the internal WebKit logout changes.
Remote main 931c3db, no open or historical PRs returned by gh on inspection.
No prior project AGENTS.md. Reviewed repository documentation, CI, TLS,
auth, admission, cache, origin, Kelp listener and Comfort integration.
Internal Comfort 418e75e supplies certificate handling, checked proxy IPs,
Shield and Sentinel. Tokio and Hyper own bounded loopback HTTP/1 and HTTP/2.
Keep these boundaries. The existing HTTP adapter does not expose all of
Nemo's reload and stream controls. A reusable bounded asset body with
completion accounting is a candidate upstream extension.

1. Require stable IDs, deterministic validated definitions and reproducible
   compiler output before activating a registry. Keep native catalogs opaque.
2. Publish immutable versions and verify rollback, failed writes, CDN paths,
   conditional GET, ranges, concurrent reads and full-download fallback.
3. Verify Kelp pins content before inventory changes. Require explicit
   compatibility gates for custom clients, delta and migration.
4. Measure mixed load and failure behavior before enabling additional caches,
   priority controls or remote edges. Current 64 connection ceiling and
   serial Kelp control socket preclude a production capacity claim.
5. Gate deployment on independent security review, dependency audit, signed
   promotion, recovery and qualification against actual authorized clients.

The existing manifest is startup-only, 16 MiB aggregate, 4 MiB per ordinary
file and 8 MiB per catalog. Two simultaneous upstream fetches, per-key
coalescing, short negative caching and a loopback TLS allowlist already exist.
There was no item authoring, compiler, delta installer or Kelp registry SDK.
No player migration. See benchmarks/before.jsonl for all five baseline cases.
