# ProxyCheck & IP Intelligence Integration Guide

Nemo implements a compact, privacy-preserving security provider layer (`src/risk.rs` + `src/intelligence.rs`) prioritizing:
1. **Offline Local IP Intelligence Database** (`security.local_ip_db`) + built-in RFC 6598 CGNAT (`100.64.0.0/10`) and private/WireGuard classification.
2. **Optional ProxyCheck.io v3 Adapter** (`security.proxycheck`) with strict timeouts, coalesced TTL caching, circuit breaker, and hard daily/monthly spending caps.

Additional reputation providers (AbuseIPDB, IPQualityScore, MaxMind) are intentionally left as documented extension points implementing `RiskObservation` rather than built simultaneously.

## Privacy & Scope Rules

- **Auth-Only Invocation**: Security intelligence runs **only** during `/player/growid/login/validate`—never on `/cache/*` asset downloads, discovery, or health checks.
- **Zero PII / Credential Disclosure**: Passwords, usernames, cookies, device IDs, and login tickets are never sent to ProxyCheck.io. Only the public client IP is queried, and log/metric events redact the API key and raw IP.
- **In-Process Internal Short-Circuit**: Loopback, RFC 1918 private, RFC 4193 ULA, link-local, and RFC 6598 Carrier-Grade NAT (`100.64.0.0/10`) addresses resolve immediately in memory with `0` external API calls.

## Proportionate Risk Policy (No Blind VPN/CGNAT Bans)

Players legitimately connect from mobile networks, CGNAT, university campuses, shared residential NAT, commercial VPNs, and Kelp's WireGuard QA mesh. Nemo **never** permanently bans an account or IP solely for VPN, proxy, or hosting classification:

| Signal Combination | Default `RiskAction` | HTTP / Security Effect |
|---|---|---|
| Clean IP, `qa_wireguard`, `shared_nat`, `mobile`, `university`, or clean VPN with `0` failed logins | `Allow` (`qa_wireguard`) / `Observe` (clean VPN/NAT) | Permitted normally; counted in `SIGUSR1` telemetry |
| High-confidence `known_abuse` (`risk_score >= 85`) + repeated failures or registration | `TemporaryRestriction` (or `RequireVerification` when Turnstile is active) | Temporary `429` cooldown or Turnstile challenge |
| Proxy / Hosting / VPN + failed logins (`prior_failures >= 1`), registration, or rapid subnet/country jump | `RateLimit` (or `RequireVerification` when Turnstile is active) | Tightens `device::Guard` submission budget without blocking valid users |
| External provider timeout, HTTP error, circuit open, or quota exhausted | `fallback_on_outage` (`RateLimit` or `Observe`) | Mandatory local Shield, per-account backoff, and spray protections remain 100% active |

## Configuration Example

Create an optional offline CIDR table `/etc/nemo/ipdb.json` (`<= 1 MiB`, `<= 4,096` rules; kinds: `qa_wireguard`, `shared_nat`, `mobile`, `university`, `vpn`, `proxy`, `hosting`, `known_abuse`):

```json
[
  {"cidr": "10.77.0.0/16", "kind": "qa_wireguard"},
  {"cidr": "198.51.100.0/24", "kind": "university"}
]
```

Configure `security` in `CONFIG.json` (passing the ProxyCheck key via environment variable `NEMO_PROXYCHECK_KEY`):

```json
"security": {
  "local_ip_db": "/etc/nemo/ipdb.json",
  "policy": {
    "abuse_score_threshold": 85,
    "challenge_score_threshold": 65,
    "step_up_when_turnstile_available": true,
    "fallback_on_outage": "rate_limit"
  },
  "proxycheck": {
    "enabled": true,
    "api_key_env": "NEMO_PROXYCHECK_KEY",
    "timeout_ms": 600,
    "cache_ttl_seconds": 3600,
    "max_entries": 512,
    "concurrent": 2,
    "daily_quota": 500,
    "monthly_quota": 10000
  }
}
```

## Spending & Outage Safeguards

- **Bounded Lookups**: `timeout_ms` (`100..=3,000` ms, default `600` ms), `16 KiB` response cap, `concurrent` semaphore (`1..=8`, default `2`), and per-IP in-flight coalescing so simultaneous logins from one IP trigger at most one upstream call.
- **Bounded TTL Cache**: `max_entries` (`16..=16,384`, default `512`) with `cache_ttl_seconds` (`60..=86,400`s, default `1` hour).
- **Hard Quota Ceilings**: Enforces both UTC `daily_quota` and 31-day `monthly_quota` counters in-process; once reached, Nemo stops making external calls (`quota_skips` counter) and applies local fallback policy, preventing unbounded API billing.
- **Circuit Breaker**: `3` consecutive upstream errors or `denied`/`error` provider statuses open a `60`-second circuit breaker (`circuit_opens` counter).
