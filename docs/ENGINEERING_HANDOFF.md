# Gateway engineering handoff

Worktree Nemo-17 on engineering/comfort-1.7-gateway includes the local 0.9.1-beta migration over main 456edfa. Original checkout preserved. No publication.
Comfort 1.7.0-dev.1 (30e76a976ec46aeb031f3b5ce0efb44585a8f4ff) is currently local only. Kelp-next 11b3ed00db269d7edbbe43c242e23aa36ff1bbe7 runs its own Comfort 1.6 baseline. Both debug binaries built. Initial 56 Rust tests and strict Clippy passed. Paired tests use disposable loopback infrastructure.

## Local milestones

- Dependency pin isolated in commit `5a633d7a7c2987298e363aeaf11fbc89edd89aef`. Fresh Cargo Git cache resolved from the local repository with the documented command-only override.
- First 16-minute acceptance passed N1–N5. Paired A–Z passed against Kelp-next and public main 7b92bf4. WebKit and 16 protocol configurations passed. The final capacity build passed N1–N6, including the real 16-minute repeat. See [regression report](migration/REGRESSION_REPORT.md).
- External verification of provider behavior, capacity and hosted CI remains pending. No Kelp, Comfort or Wureta changes.

## Reproduction and remaining work

- Gateway commit `3ae041c02678700b154fd892f7e1e38d341f3986` and test commit `6d1a6c1f6bd41e0f92adc0ed55d7caf61aeaaf62` are local. Use the latter to reproduce the code and QA fixtures. No published branch or PR.
- The authorized local Comfort branch advanced to 7a69427 during qualification. Keep the tested 30e76a9 pin. The checkout needs the commit object, not a reset of its working tree.
- [Build setup](COMFORT_INTEGRATION.md), [paired acceptance](qa/KELP_INTEGRATION.md), [benchmark limitations](performance/BENCHMARKS.md). The clean archived source built frozen and passed 57 default Rust tests and 10 Python tests.
- Resolve upstream availability with the Comfort owner before hosted CI. Next perform isolated multi-IP Linux qualification and authorized live risk-provider tests. Keep private repositories and credentials out of CI artifacts.

## Login UI and Google SSO

The dashboard includes a responsive reef illustration and opt-in Google portal sign-in. See [configuration and Kelp handoff](auth/GOOGLE_SSO.md). The Google provider has not been exercised live. The Kelp 11b3ed0 loopback fixture verifies legacy login compatibility. Kelp-next 387c0d3 has no federated ticket exchange. Earlier A–Z and benchmark evidence belongs to the preceding gateway commit.
