# Account Security Documentation

Nemo provides a layered account security perimeter in front of Kelp without duplicating Kelp's account database or password hashes.

## Ownership Matrix: Nemo vs. Kelp

| Responsibility | Authoritative Owner | Enforcement Mechanism |
|---|---|---|
| Account names & case-folding persistence | **Kelp** | Kelp stores canonical capitalization and treats ASCII case variants as one account |
| Password storage & Argon2id hashing | **Kelp** | Verified exclusively inside Kelp over Unix control v1 (`op 1`, `op 3`); Nemo never stores password hashes |
| Single-use game tickets & 2-minute expiry | **Kelp** | Issued by Kelp `op 3`/`op 4`/`op 6`, consumed atomically on ENet logon, expired after 120s |
| Browser CSRF, session & 24h logout cookies | **Nemo** | `__Host-nemo_form`, `__Host-nemo_session-<gen>` (900s), `__Host-nemo_logout-<gen>` (86,400s) |
| Account-wide session revocation | **Nemo + Kelp** | Nemo validates CSRF + `Nemo-Logout-Id` + generation cookie and invokes Kelp `op 5` |
| Pre-hash brute-force, spray & IP risk throttling | **Nemo** | `src/identity.rs`, `src/device.rs`, `src/cloudflare.rs`, `src/intelligence.rs` reject abusive traffic before touching Kelp's Argon2id worker |
| Account restrictions, bans & recovery | **Kelp** | Enforced authoritatively by Kelp account state; Nemo never issues permanent IP/VPN bans |

## Credential & Session Protections

1. **Strict Zeroizing Form Decoding (`src/auth.rs`)**:
   - Rejects malformed `%` escapes, non-UTF-8 sequences, NUL/control bytes, duplicate fields, and passwords outside `12..=128` bytes (`400 Bad Request`).
   - Decodes credentials directly into `Zeroizing<String>` buffers wiped on drop.
2. **Account Enumeration Resistance**:
   - Unknown accounts and wrong passwords both return identical `401` login error semantics without timing shortcuts or distinct error strings.
   - Pre-check throttling keys on an ephemeral per-process `HMAC-SHA256` tag of the ASCII-lowercased `growId`, preventing case-variant bypasses (`Alice`, `alice`, `ALICE` share one backoff counter) without storing usernames in memory.
3. **Brute-Force & Password-Spraying Defense (`src/identity.rs`)**:
   - **Per-Account Progressive Backoff**: After `4` consecutive failed logins on an account tag, Nemo enforces exponential cooldown (`2s`, `4s`, `8s`, `16s`, `32s`, capped at `60s`) before invoking Kelp.
   - **Per-Subnet Spray Detector**: Tracks distinct failed account tags within each IPv4 `/24` or IPv6 `/64` window (`60s`). Exceeding `10` distinct failed accounts triggers a `30s` subnet throttle (`429`), stopping low-and-slow credential stuffing and password spraying before Argon2id exhaustion.
4. **Suspicious Login Detection**:
   - Detects rapid `/24` or `/64` subnet jumps (`< 5` minutes) and `CF-IPCountry` transitions on an account tag, incrementing `account_security.attempts.suspicious_logins` in `SIGUSR1` telemetry and feeding `atypical_session` / `country_change` signals into `SecurityIntelligence` without auto-banning legitimate roaming users.
5. **Session Fixation, Hijacking & Generation Isolation (`src/logout.rs`)**:
   - Every login and refresh rotates the 24-character cookie suffix (`__Host-nemo_session-<gen>` and `__Host-nemo_logout-<gen>`), clears the prior suffix, and binds a 48-character `Nemo-Logout-Id` token.
   - Browser sessions expire after `900` seconds (`15` minutes); the separate logout-only cookie remains valid for `86,400` seconds (`24` hours) and can never authorize a token refresh (`logout_alone_is_never_a_saved_session`).
   - Transient Kelp outages (`503` / `504`) preserve logout cookies for safe retry; definitive `204` or `401` responses clear them.

## Evaluated Future Extensions (Post-`1.0.0`)

Per Section 4 and Section 13 (Integration Freeze), the following enhancements were evaluated and intentionally deferred until post-`1.0.0` so the core authentication contract stays minimal and auditable:
- **TOTP MFA & Recovery Codes**: Must be owned by Kelp's account store (adding an explicit control v2 step-up challenge reply rather than storing TOTP seeds in Nemo).
- **WebAuthn / Passkeys**: Compatible with Nemo's `https://<login_host>` RP ID boundary for browser dashboard flows, gated on stock WebView `navigator.credentials` support.
- **Login History & Security Notifications**: Must emit out of Kelp's authoritative account ledger rather than Nemo's ephemeral zero-PII memory tables.
