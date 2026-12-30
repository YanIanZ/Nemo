//! Account-level brute-force, password-spraying, anomaly tracking and enumeration-safe recovery guard.
//! Kelp remains the sole owner of password hashes (Argon2id PHC) and AccountIds.
use comfort_security::proxy::canonicalize_ip;
use hyper::StatusCode;
use rand::RngCore;
use ring::hmac;
use std::{
    collections::HashMap,
    fmt,
    net::IpAddr,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Mutex,
    },
    time::Instant,
};
use zeroize::Zeroizing;

pub type Tag = [u8; 32];

const MAX_ACCOUNTS: usize = 4096;
const MAX_SUBNETS: usize = 2048;
const ACCOUNT_WINDOW_SECS: u64 = 300;
const SPRAY_WINDOW_SECS: u64 = 60;
const RECOVERY_WINDOW_SECS: u64 = 600;
const CONTEXT_TTL_SECS: u64 = 86_400;
const RAPID_SWITCH_SECS: u64 = 300;
const ACCOUNT_FAILURE_THRESHOLD: u8 = 4;
const SUBNET_SPRAY_THRESHOLD: u8 = 8;

/// Refusal classification returned by Kelp Control v1 (`op 7` explained or `op 3` legacy).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefusalKind {
    /// `op 7` reason `1`: account does not exist. Charges subnet spray, never locks nonexistent account.
    UnknownAccount,
    /// `op 7` reason `2`: wrong password on existing account. Charges both account lockout and subnet spray.
    WrongPassword,
    /// `op 7` reason `0`: busy password worker, restricted/banned account, or store fault. Does not lock account.
    Indeterminate,
    /// `op 3` single-byte `0` fallback when paired with pre-`op 7` Kelp binaries.
    Legacy,
}

pub struct Username(Zeroizing<String>);

impl Username {
    pub fn parse(input: &str) -> Result<Self, StatusCode> {
        if !(3..=20).contains(&input.len()) || !input.bytes().all(|c| c.is_ascii_alphanumeric()) {
            return Err(StatusCode::BAD_REQUEST);
        }
        Ok(Self(Zeroizing::new(input.to_ascii_lowercase())))
    }
}

impl fmt::Debug for Username {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Username([REDACTED])")
    }
}

#[derive(Default)]
struct AccountFailure {
    attempts: u8,
    retry_at: u64,
    expires_at: u64,
}

#[derive(Default)]
struct SubnetFailure {
    failures: u8,
    last_account: Option<Tag>,
    distinct_accounts: u8,
    retry_at: u64,
    expires_at: u64,
}

struct SessionOrigin {
    subnet_tag: Tag,
    country_tag: Option<Tag>,
    seen_at: u64,
    expires_at: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LoginSignals {
    pub prior_failures: u8,
    pub atypical_session: bool,
    pub country_change: bool,
}

pub struct Attempts {
    key: hmac::Key,
    start: Instant,
    accounts: Mutex<HashMap<Tag, AccountFailure>>,
    subnets: Mutex<HashMap<Tag, SubnetFailure>>,
    origins: Mutex<HashMap<Tag, SessionOrigin>>,
    recoveries: Mutex<HashMap<Tag, (u64, u8)>>,
    account_throttled: AtomicU64,
    spray_throttled: AtomicU64,
    suspicious_logins: AtomicU64,
    recovery_requests: AtomicU64,
    recovery_throttled: AtomicU64,
}

impl fmt::Debug for Attempts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Attempts { .. }")
    }
}

pub fn subnet_bytes(ip: IpAddr) -> [u8; 9] {
    let mut out = [0u8; 9];
    match canonicalize_ip(ip) {
        IpAddr::V4(v4) => {
            out[0] = 4;
            let octets = v4.octets();
            out[1..4].copy_from_slice(&octets[..3]);
        }
        IpAddr::V6(v6) => {
            out[0] = 6;
            out[1..9].copy_from_slice(&v6.octets()[..8]);
        }
    }
    out
}

impl Default for Attempts {
    fn default() -> Self {
        Self::new()
    }
}

impl Attempts {
    pub fn new() -> Self {
        let mut bytes = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(&mut *bytes);
        Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, &*bytes),
            start: Instant::now(),
            accounts: Default::default(),
            subnets: Default::default(),
            origins: Default::default(),
            recoveries: Default::default(),
            account_throttled: AtomicU64::new(0),
            spray_throttled: AtomicU64::new(0),
            suspicious_logins: AtomicU64::new(0),
            recovery_requests: AtomicU64::new(0),
            recovery_throttled: AtomicU64::new(0),
        }
    }

    fn tag(&self, domain: u8, bytes: &[u8]) -> Tag {
        let mut ctx = hmac::Context::with_key(&self.key);
        ctx.update(&[domain]);
        ctx.update(bytes);
        ctx.sign().as_ref().try_into().expect("HMAC-SHA256 tag")
    }

    pub fn check(&self, name: &Username, ip: IpAddr) -> Result<(Tag, Tag, u8), StatusCode> {
        self.check_at(name, ip, self.start.elapsed().as_secs())
    }

    fn check_at(
        &self,
        name: &Username,
        ip: IpAddr,
        now: u64,
    ) -> Result<(Tag, Tag, u8), StatusCode> {
        let account_tag = self.tag(1, name.0.as_bytes());
        let subnet_tag = self.tag(2, &subnet_bytes(ip));

        {
            let mut subnets = self
                .subnets
                .lock()
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            if subnets.get(&subnet_tag).is_some_and(|s| now < s.retry_at) {
                self.spray_throttled.fetch_add(1, Relaxed);
                return Err(StatusCode::TOO_MANY_REQUESTS);
            }
            if subnets.len() >= MAX_SUBNETS && !subnets.contains_key(&subnet_tag) {
                subnets.retain(|_, v| now < v.expires_at);
                if subnets.len() >= MAX_SUBNETS {
                    return Err(StatusCode::TOO_MANY_REQUESTS);
                }
            }
        }

        let mut accounts = self
            .accounts
            .lock()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if accounts
            .get(&account_tag)
            .is_some_and(|entry| now < entry.retry_at)
        {
            self.account_throttled.fetch_add(1, Relaxed);
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        if accounts.len() >= MAX_ACCOUNTS && !accounts.contains_key(&account_tag) {
            accounts.retain(|_, v| now < v.expires_at);
            if accounts.len() >= MAX_ACCOUNTS {
                return Err(StatusCode::TOO_MANY_REQUESTS);
            }
        }
        let prior = accounts
            .get(&account_tag)
            .filter(|v| v.expires_at > now)
            .map_or(0, |v| v.attempts);
        Ok((account_tag, subnet_tag, prior))
    }

    pub fn check_recovery(&self, name: &Username, ip: IpAddr) -> Result<(), StatusCode> {
        let now = self.start.elapsed().as_secs();
        let subnet_tag = self.tag(4, &subnet_bytes(ip));
        let acct_tag = self.tag(5, name.0.as_bytes());
        let mut map = self
            .recoveries
            .lock()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if map.len() >= MAX_SUBNETS {
            map.retain(|_, (exp, _)| now < *exp);
            if map.len() >= MAX_SUBNETS && !map.contains_key(&subnet_tag) {
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
        }
        for (key, limit) in [(subnet_tag, 5u8), (acct_tag, 3u8)] {
            let entry = map.entry(key).or_insert((now + RECOVERY_WINDOW_SECS, 0));
            if entry.0 <= now {
                *entry = (now + RECOVERY_WINDOW_SECS, 0);
            }
            if entry.1 >= limit {
                self.recovery_throttled.fetch_add(1, Relaxed);
                return Err(StatusCode::TOO_MANY_REQUESTS);
            }
            entry.1 += 1;
        }
        self.recovery_requests.fetch_add(1, Relaxed);
        Ok(())
    }

    pub fn finish(
        &self,
        account_tag: Tag,
        subnet_tag: Tag,
        country_iso: Option<&str>,
        status: StatusCode,
        refusal: Option<RefusalKind>,
    ) -> LoginSignals {
        self.finish_at(
            account_tag,
            subnet_tag,
            country_iso,
            status,
            refusal,
            self.start.elapsed().as_secs(),
        )
    }

    fn finish_at(
        &self,
        account_tag: Tag,
        subnet_tag: Tag,
        country_iso: Option<&str>,
        status: StatusCode,
        refusal: Option<RefusalKind>,
        now: u64,
    ) -> LoginSignals {
        let mut signals = LoginSignals::default();
        let country_tag = country_iso
            .filter(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_alphabetic()))
            .map(|c| self.tag(3, c.to_ascii_uppercase().as_bytes()));

        if status.is_success() {
            if let Ok(mut accounts) = self.accounts.lock() {
                if let Some(prev) = accounts.remove(&account_tag) {
                    if prev.expires_at > now {
                        signals.prior_failures = prev.attempts;
                    }
                }
            }
            if let Ok(mut origins) = self.origins.lock() {
                if origins.len() >= MAX_ACCOUNTS && !origins.contains_key(&account_tag) {
                    origins.retain(|_, v| now < v.expires_at);
                }
                if let Some(prev) = origins.get(&account_tag).filter(|v| v.expires_at > now) {
                    if prev.subnet_tag != subnet_tag
                        && now.saturating_sub(prev.seen_at) < RAPID_SWITCH_SECS
                    {
                        signals.atypical_session = true;
                    }
                    if let (Some(old_c), Some(new_c)) = (prev.country_tag, country_tag) {
                        if old_c != new_c {
                            signals.country_change = true;
                        }
                    }
                }
                if origins.len() < MAX_ACCOUNTS || origins.contains_key(&account_tag) {
                    origins.insert(
                        account_tag,
                        SessionOrigin {
                            subnet_tag,
                            country_tag,
                            seen_at: now,
                            expires_at: now + CONTEXT_TTL_SECS,
                        },
                    );
                }
            }
            if signals.atypical_session || signals.country_change {
                self.suspicious_logins.fetch_add(1, Relaxed);
            }
            return signals;
        }

        if status != StatusCode::UNAUTHORIZED {
            return signals;
        }

        let kind = refusal.unwrap_or(RefusalKind::Legacy);
        if kind == RefusalKind::Indeterminate {
            // Busy password worker or account ban: do not falsely accuse or lock out for wrong password.
            return signals;
        }

        // Only WrongPassword (op 7) or Legacy (op 3) charges the per-account progressive lockout!
        if matches!(kind, RefusalKind::WrongPassword | RefusalKind::Legacy) {
            if let Ok(mut accounts) = self.accounts.lock() {
                let entry = accounts.entry(account_tag).or_default();
                if now >= entry.expires_at {
                    entry.attempts = 0;
                }
                entry.attempts = entry.attempts.saturating_add(1);
                entry.expires_at = now + ACCOUNT_WINDOW_SECS;
                signals.prior_failures = entry.attempts;
                if entry.attempts >= ACCOUNT_FAILURE_THRESHOLD {
                    let shift = (entry.attempts - ACCOUNT_FAILURE_THRESHOLD).min(5);
                    entry.retry_at = now + (1u64 << shift);
                }
            }
        }

        // Both UnknownAccount and WrongPassword charge the /24 or /64 subnet spray detector!
        if let Ok(mut subnets) = self.subnets.lock() {
            let entry = subnets.entry(subnet_tag).or_default();
            if now >= entry.expires_at {
                *entry = SubnetFailure::default();
            }
            entry.failures = entry.failures.saturating_add(1);
            if entry.last_account != Some(account_tag) {
                entry.last_account = Some(account_tag);
                entry.distinct_accounts = entry.distinct_accounts.saturating_add(1);
            }
            entry.expires_at = now + SPRAY_WINDOW_SECS;
            if (entry.distinct_accounts >= 4 && entry.failures >= 6)
                || entry.failures >= SUBNET_SPRAY_THRESHOLD
            {
                let shift = entry
                    .failures
                    .saturating_sub(SUBNET_SPRAY_THRESHOLD.min(6))
                    .min(4);
                entry.retry_at = now + (2u64 << shift);
            }
        }
        signals
    }

    pub fn sweep_expired(&self) {
        let now = self.start.elapsed().as_secs();
        if let Ok(mut a) = self.accounts.lock() {
            a.retain(|_, v| now < v.expires_at);
        }
        if let Ok(mut s) = self.subnets.lock() {
            s.retain(|_, v| now < v.expires_at);
        }
        if let Ok(mut o) = self.origins.lock() {
            o.retain(|_, v| now < v.expires_at);
        }
        if let Ok(mut r) = self.recoveries.lock() {
            r.retain(|_, (exp, _)| now < *exp);
        }
    }

    pub fn snapshot(&self) -> serde_json::Value {
        serde_json::json!({
            "account_throttled": self.account_throttled.load(Relaxed),
            "spray_throttled": self.spray_throttled.load(Relaxed),
            "suspicious_logins": self.suspicious_logins.load(Relaxed),
            "recovery_requests": self.recovery_requests.load(Relaxed),
            "recovery_throttled": self.recovery_throttled.load(Relaxed),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn case_folded_progressive_cooldown_and_op7_unknown_account_distinction() {
        let attempts = Attempts::new();
        let name = Username::parse("Alpha1").unwrap();
        let other = Username::parse("aLpHa1").unwrap();
        assert_eq!(format!("{name:?}"), "Username([REDACTED])");

        let ip: IpAddr = "198.51.100.10".parse().unwrap();
        let (tag1, sub1, _) = attempts.check_at(&name, ip, 0).unwrap();
        let (tag2, sub2, _) = attempts
            .check_at(&other, "198.51.100.99".parse().unwrap(), 0)
            .unwrap();
        assert_eq!(tag1, tag2);
        assert_eq!(sub1, sub2);

        // op 7 UnknownAccount does NOT lock out the nonexistent account name even after 5 probes
        // from distinct subnets (preventing pre-registration denial-of-service!):
        let ghost = Username::parse("FuturePlayer").unwrap();
        for idx in 0..5u8 {
            let probe_ip: IpAddr = format!("198.{idx}.10.1").parse().unwrap();
            let (gt, gs, _) = attempts.check_at(&ghost, probe_ip, 5).unwrap();
            attempts.finish_at(
                gt,
                gs,
                None,
                StatusCode::UNAUTHORIZED,
                Some(RefusalKind::UnknownAccount),
                5,
            );
        }
        assert!(attempts.check_at(&ghost, ip, 5).is_ok());

        // op 7 WrongPassword DOES lock out after 4 failures:
        for _ in 0..4 {
            attempts.finish_at(
                tag1,
                sub1,
                None,
                StatusCode::UNAUTHORIZED,
                Some(RefusalKind::WrongPassword),
                10,
            );
        }
        assert_eq!(
            attempts.check_at(&other, ip, 10),
            Err(StatusCode::TOO_MANY_REQUESTS)
        );
        assert!(attempts.check_at(&other, ip, 11).is_ok());

        // Successful login resets per-account failure streak:
        attempts.finish_at(tag1, sub1, Some("ID"), StatusCode::OK, None, 13);
        attempts.finish_at(
            tag1,
            sub1,
            Some("ID"),
            StatusCode::UNAUTHORIZED,
            Some(RefusalKind::WrongPassword),
            14,
        );
        assert!(attempts.check_at(&name, ip, 14).is_ok());
    }

    #[test]
    fn password_spraying_across_distinct_accounts_throttles_subnet() {
        let attempts = Attempts::new();
        let ip1: IpAddr = "203.0.113.5".parse().unwrap();
        let ip2: IpAddr = "203.0.113.200".parse().unwrap();
        let clean_subnet: IpAddr = "192.0.2.10".parse().unwrap();

        for idx in 0..6 {
            let user = Username::parse(&format!("Victim{idx}")).unwrap();
            let ip = if idx % 2 == 0 { ip1 } else { ip2 };
            let (acct, sub, _) = attempts.check_at(&user, ip, 100).unwrap();
            attempts.finish_at(
                acct,
                sub,
                None,
                StatusCode::UNAUTHORIZED,
                Some(RefusalKind::UnknownAccount),
                100,
            );
        }
        let next_victim = Username::parse("Victim99").unwrap();
        assert_eq!(
            attempts.check_at(&next_victim, ip2, 101),
            Err(StatusCode::TOO_MANY_REQUESTS)
        );
        assert!(attempts.check_at(&next_victim, clean_subnet, 101).is_ok());
        assert!(attempts.check_at(&next_victim, ip2, 110).is_ok());
    }

    #[test]
    fn suspicious_login_and_recovery_rate_limits() {
        let attempts = Attempts::new();
        let user = Username::parse("Traveler1").unwrap();
        let (acct, sub_a, _) = attempts
            .check_at(&user, "198.51.100.1".parse().unwrap(), 10)
            .unwrap();
        let first = attempts.finish_at(acct, sub_a, Some("US"), StatusCode::OK, None, 10);
        assert!(!first.atypical_session && !first.country_change);

        let (_, sub_b, _) = attempts
            .check_at(&user, "203.0.113.9".parse().unwrap(), 50)
            .unwrap();
        let second = attempts.finish_at(acct, sub_b, Some("SG"), StatusCode::OK, None, 50);
        assert!(second.atypical_session && second.country_change);

        let rec_ip: IpAddr = "198.51.100.55".parse().unwrap();
        for _ in 0..3 {
            attempts.check_recovery(&user, rec_ip).unwrap();
        }
        assert_eq!(
            attempts.check_recovery(&user, rec_ip),
            Err(StatusCode::TOO_MANY_REQUESTS)
        );
    }
}
