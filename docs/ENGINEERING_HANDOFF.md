# Engineering handoff · Nemo 0.9.1-beta

**Branch** `engineering/comfort-1.7-gateway` · **Review date** 2026-12-31 · **Release status** Beta, external qualification pending

## Revisions and evidence

| Component | Revision | Evidence |
| --- | --- | --- |
| Nemo gateway | `3ae041c02678700b154fd892f7e1e38d341f3986` | Generation-specific logout, bounded control admission, catalog checks |
| Paired test suite | `6d1a6c1f6bd41e0f92adc0ed55d7caf61aeaaf62` | N1–N6 including 16 minutes of gameplay, 16 protocol configurations and A–Z on both Kelp revisions |
| Nemo login interface and Google portal | `e2a4710b8b6b2802f9d56248e736943bfe5f0557` | 59 Rust tests per feature configuration, 10 Python tests, offline Google HTTPS and token checks, WebKit restart and Kelp handoff |
| Comfort core and security | `30e76a976ec46aeb031f3b5ce0efb44585a8f4ff` | 1.7.0-dev.1 resolved from an authorized local checkout |
| Kelp development | `11b3ed00db269d7edbbe43c242e23aa36ff1bbe7` | 26 of 26 paired scenarios passed locally |
| Kelp public baseline | `7b92bf4613d821714baa322f3e79c879b2812970` | 26 of 26 paired scenarios passed locally |

The full paired matrix and [performance measurements](performance/BENCHMARKS.md) predate the Google portal change. The Google integration uses a separate session and never issues a gameplay ticket. The [regression report](migration/REGRESSION_REPORT.md) describes the earlier build in detail.

## Reproduction

1. Obtain the exact [Comfort revision](COMFORT_INTEGRATION.md). The pinned Git object was unavailable from the canonical remote during review.
2. Run the [local HTTPS walkthrough](GETTING_STARTED.md). The expected status codes were verified using a temporary certificate.
3. Run [paired Kelp qualification](qa/KELP_INTEGRATION.md) on disposable infrastructure.
4. Run `python3 -B tests/google_sso.py target/debug/nemo` for offline redirect, origin and configuration checks. See [Google SSO](auth/GOOGLE_SSO.md) for live prerequisites.

## Release gates

| Owner | Required evidence |
| --- | --- |
| Comfort maintainer | Make the pinned revision available to authorized builders through the canonical dependency source |
| Nemo maintainer | Re-run [GitHub Actions](https://github.com/YanIanZ/Nemo/actions/workflows/rust.yml) after dependency resolution is available |
| Identity operator | Complete a live browser consent, callback and sign-out cycle with an approved OAuth client |
| Kelp maintainer | Define an authenticated linking and ticket exchange contract before enabling federated gameplay login |
| Staging operator | Verify live edge controls, provider quotas, multi-IP load and sustained operation |
| Release reviewer | Review stock-client behavior and security findings before release |

No player capacity claim follows from the single-address burst tests. The registry and custom content remain disabled by default.
