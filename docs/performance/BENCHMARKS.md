# Local HTTPS measurements

2026-12-30 · Apple M2 · 16 GiB · macOS 27.0.1 · rustc 1.99.0 · debug build · loopback TLS · shared workstation. Disposable Kelp `11b3ed0` ran approximately 38 seconds during the workload suite. No paid calls or external traffic. Binary SHA-256 `e4fec8a3bb38340f6ab2074a0267455c12051b46f0f138142fdff1c6bad94b83`.

After [paired build setup](../qa/KELP_INTEGRATION.md), use

```sh
python3 -B tests/bench_0_8.py target/debug/nemo target/game/target
python3 -B tests/mixed_login.py target/game/target target/debug/nemo
python3 -B tests/load_delivery.py target/debug/nemo --levels 100 500 --cap 32
python3 -B tests/load_delivery.py target/debug/nemo --levels 1000 2500 5000 --cap 32
```

## Timed HTTPS workloads

| Workload | n | p50 ms | p95 ms | p99 ms | requests/s | MiB/s |
|---|---:|---:|---:|---:|---:|---:|
| tls_handshake | 60 | 29.713 | 64.234 | 74.243 | — | — |
| https_discovery | 1000 | 0.62 | 3.621 | 7.177 | 926.83 | 0.07 |
| asset_metadata | 100 | 0.578 | 2.058 | 2.532 | 978.24 | — |
| small_resource_delivery | 100 | 0.872 | 5.414 | 7.344 | 526.91 | 2.06 |
| items_dat_download | 40 | 2.49 | 5.787 | 8.456 | 286.75 | 71.69 |
| large_resource_delivery | 12 | 112.079 | 362.057 | 362.057 | 6.01 | 48.1 |
| uncached_origin_content | 3 | 11.87 | 12.603 | 12.603 | — | — |
| cached_origin_content | 50 | 1.434 | 7.341 | 13.975 | — | — |
| login_orchestration | 8 | 169.92 | 204.405 | 204.405 | — | — |
| session_refresh | 8 | 117.885 | 140.38 | 140.38 | — | — |
| logout | 8 | 109.337 | 120.186 | 120.186 | — | — |
| concurrent_auth_under_16_large_downloads | 6 | 174.771 | 208.326 | 208.326 | — | — |
| dependency_unavailability | 10 | 0.878 | 2.417 | 2.417 | — | — |

Local IP policy was measured within login, giving 14 workload categories including the untimed policy entry. Large download p95 time to first byte was 28.073 ms. Mean Kelp IPC latency was 145.096 ms across 32 calls, maximum 312.665 ms and zero control timeouts. The mean login versus refresh difference was 52.035 ms. This includes IPC variability. Isolated password hashing, redemption, internal routing and in-memory metadata timings require separate Kelp or gateway instrumentation. The eight sequential login samples are too few for capacity estimates.

RSS grew from 10.55 to 13.28 MiB. Reported peak RSS was 13,877,248 bytes. Open descriptors stayed at 13. Child CPU time was 4.1487 seconds. Cache telemetry recorded 322 hits, zero misses and 50 conditional responses. These local counters cannot establish Cloudflare hit rates.

## Disposable delivery bursts

Cold and warm runs used one source address with a concurrency cap of 32. The mix includes deliberate missing assets and unavailable login. Waves run for up to eight seconds with a three-second request limit. The table distinguishes requests never started from transport errors. Nemo counts per-IP connection drops separately from what the client observes. These bursts exercise admission control on one address. Only 32 requests could be in flight at once.

| Offered | Started | Unstarted | Seconds | 200 | 304 | 404 | 503 | 429 | Resets | Timeouts | Server IP drops |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 100 | 100 | 0 | 0.582811 | 47 | 10 | 10 | 9 | 0 | 24 | 0 | 24 |
| 100 | 100 | 0 | 0.667305 | 49 | 9 | 9 | 9 | 0 | 24 | 0 | 24 |
| 500 | 500 | 0 | 1.309071 | 62 | 12 | 12 | 12 | 0 | 402 | 0 | 402 |
| 500 | 500 | 0 | 0.983229 | 56 | 10 | 10 | 12 | 0 | 412 | 0 | 412 |
| 1000 | 1000 | 0 | 1.939901 | 75 | 14 | 12 | 16 | 0 | 883 | 0 | 883 |
| 1000 | 1000 | 0 | 1.433233 | 65 | 13 | 11 | 13 | 0 | 898 | 0 | 898 |
| 2500 | 2500 | 0 | 2.728516 | 84 | 21 | 19 | 17 | 0 | 2359 | 0 | 2359 |
| 2500 | 2500 | 0 | 3.415908 | 99 | 19 | 21 | 22 | 0 | 2339 | 0 | 2339 |
| 5000 | 2494 | 2506 | 8.083364 | 190 | 37 | 34 | 34 | 0 | 2171 | 28 | 2196 |
| 5000 | 2319 | 2681 | 8.11106 | 184 | 38 | 35 | 36 | 0 | 1998 | 28 | 2022 |

The 5,000-player objective remains unqualified. Higher concurrency, multi-IP soak, cold-start memory stability and controlled bandwidth targets require isolated staging.
