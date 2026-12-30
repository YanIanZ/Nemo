# Remaining Qualification & Release Blockers (`0.9.1-beta` -> `1.0.0`)

## Local 0.9.1-beta worktree

Comfort 1.7.0-dev.1 commit `30e76a976ec46aeb031f3b5ce0efb44585a8f4ff` needs upstream availability for hosted CI. No publication, public deployment or release is part of this qualification. See [handoff](docs/ENGINEERING_HANDOFF.md) for current results and outstanding external checks.

All `0.1.0-dev` through `0.9.0-beta` engineering milestones are implemented and locally verified (with `0.1.0-dev` Kelp 0.9 logout N1–N6 also verified on hosted Ubuntu GitHub Actions CI in `YanIanZ/Nemo#1`).

Per Section 13 and Section 15 of the official roadmap, the following owner-gated or external-infrastructure qualification items remain open before cutting `1.0.0`:

1. **Live Cloudflare Edge Qualification (`0.9.1-beta`)**:
   - Verify Cloudflare proxied TLS, Authenticated Origin Pulls (`origin_pull_ca`), `CDN-Cache-Control` edge hit ratio (`>= 95%` target on repeated `/cache/sha256/` assets and `BYPASS` on `/player/*`), and live server-side Turnstile `siteverify` using an owner-authorized staging zone and Turnstile secret key.
2. **Live ProxyCheck.io v3 Credentialed Smoke Check (`0.9.1-beta`)**:
   - Local mock/coalescing/quota/circuit-breaker coverage is complete with zero paid calls. Run a bounded staging check with an owner-supplied `PROXYCHECK_API_KEY` to confirm live v3 account quota headers and fallback behavior.
3. **Progressive Multi-IP Concurrency & Soak Qualification (`0.9.1-beta`)**:
   - Execute `tools/qualify_0_9_1.py --mode soak` progressively across `100 -> 500 -> 1,000 -> 2,500 -> 5,000` concurrent connections and `30m / 2h / 8h / 24h` soak durations on isolated, authorized multi-IP Linux QA infrastructure (`docs/QUALIFICATION_0_9_1.md`).
4. **Stock Client Multi-Platform & Two-Player Visual Sign-Off (`0.9.1-beta`)**:
   - Paired ENet integration (`tests/kelp_qa.py --observers`) verifies `KELP`/`START` alias resolution, mutual spawn, movement, departure, and late logout across protocols `228` and `230`. Repeat visual verification with two concurrent stock clients in an isolated QA profile (`docs/CLIENT_QA.md`).
5. **Production Kelp Multi-Node Registry Barrier & Independent Security Review (`1.0.0`)**:
   - Complete persistent inventory activation barrier coordination in Kelp (`KELP_INTEGRATION.md`) and conduct an independent security review and dependency advisory audit of the final `0.9.1-beta` release candidate.
