//! Generation-isolated browser session (`__Host-nemo_session-<gen>`) and 24-hour logout-only
//! (`__Host-nemo_logout-<gen>`) cookie management.
use crate::configuration::SessionPolicy;
use hyper::{header, HeaderMap, StatusCode};
use rand::{distributions::Alphanumeric, Rng};
use std::{
    collections::VecDeque,
    fmt,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Mutex,
    },
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;

// Allow 5,000 active players plus churn without preallocating unused slots.
const LIMIT: usize = 8192;
pub const SESSION_COOKIE: &str = "__Host-nemo_session";
pub const LOGOUT_PREFIX: &str = "__Host-nemo_logout";
pub const FORM_COOKIE: &str = "__Host-nemo_form=";

pub fn cookie_safe(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 128
        && token
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.~".contains(&c))
}

#[derive(Default)]
pub struct Credentials<'a> {
    pub suffix: &'a str,
    pub saved: Option<&'a str>,
    pub handle: Option<&'a str>,
}

impl fmt::Debug for Credentials<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credentials([REDACTED])")
    }
}

fn pairs(headers: &HeaderMap) -> impl Iterator<Item = Result<&str, StatusCode>> {
    headers.get_all(header::COOKIE).iter().flat_map(|h| {
        let raw = h.to_str().map_err(|_| StatusCode::FORBIDDEN);
        raw.unwrap_or("")
            .split(';')
            .map(move |pair| raw.map(|_| pair.trim()))
    })
}

pub fn credentials(headers: &HeaderMap) -> Result<Credentials<'_>, StatusCode> {
    let mut result = Credentials::default();
    for item in pairs(headers) {
        let item = item?;
        let (name, value) = item.split_once('=').unwrap_or((item, ""));
        let (suffix, slot) = if let Some(s) = name.strip_prefix(SESSION_COOKIE) {
            (s, &mut result.saved)
        } else if let Some(s) = name.strip_prefix(LOGOUT_PREFIX) {
            (s, &mut result.handle)
        } else {
            continue;
        };
        if !(suffix.is_empty()
            || (suffix.len() == 25
                && suffix.starts_with('-')
                && suffix[1..].bytes().all(|b| b.is_ascii_alphanumeric())))
            || !cookie_safe(value)
            || slot.replace(value).is_some()
            || (result.saved.is_some() && result.handle.is_some() && result.suffix != suffix)
        {
            return Err(StatusCode::FORBIDDEN);
        }
        result.suffix = suffix;
    }
    Ok(result)
}

pub fn saved_session(headers: &HeaderMap) -> Result<Option<&str>, StatusCode> {
    credentials(headers).map(|c| c.saved)
}

pub fn form_cookie(headers: &HeaderMap) -> Option<&str> {
    let mut found = None;
    for item in pairs(headers) {
        let Ok(item) = item else { return None };
        if let Some(token) = item.strip_prefix(FORM_COOKIE) {
            if !cookie_safe(token) || found.replace(token).is_some() {
                return None;
            }
        }
    }
    found.filter(|s| s.len() == 48 && s.bytes().all(|b| b.is_ascii_alphanumeric()))
}

pub fn session_cookie(suffix: &str, value: Option<&str>, ttl_secs: u64) -> header::HeaderValue {
    let (token, max_age) = value.map_or(("", 0), |token| (token, ttl_secs));
    header::HeaderValue::from_str(&format!(
        "{SESSION_COOKIE}{suffix}={token}; Path=/; Max-Age={max_age}; Secure; HttpOnly; SameSite=Strict"
    ))
    .expect("validated cookie token")
}

pub fn clear_logout(suffix: &str, headers: &mut HeaderMap) {
    headers.append(
        header::SET_COOKIE,
        format!("{LOGOUT_PREFIX}{suffix}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict")
            .parse()
            .unwrap(),
    );
}

pub fn issued_session(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter_map(|s| s.split(';').next())
        .filter_map(|s| s.split_once('='))
        .any(|(name, value)| name.starts_with(SESSION_COOKIE) && !value.is_empty())
}

struct Entry {
    suffix: String,
    handle: String,
    proof: String,
    token: String,
    issued: Instant,
}

pub struct SessionStore {
    entries: Mutex<VecDeque<Entry>>,
    session_ttl_secs: u64,
    logout_ttl: Duration,
    capacity_evictions: AtomicU64,
    issued_count: AtomicU64,
    rotated_count: AtomicU64,
    revoked_count: AtomicU64,
    logout_ok: AtomicU64,
    logout_unauthorized: AtomicU64,
    logout_retry_preserved: AtomicU64,
}

impl Default for SessionStore {
    fn default() -> Self {
        Self::new(&SessionPolicy::default())
    }
}

impl fmt::Debug for SessionStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionStore { .. }")
    }
}

fn random() -> String {
    rand::rngs::OsRng
        .sample_iter(Alphanumeric)
        .take(48)
        .map(char::from)
        .collect()
}

impl SessionStore {
    pub fn new(policy: &SessionPolicy) -> Self {
        Self {
            entries: Mutex::default(),
            session_ttl_secs: policy.session_ttl_secs,
            logout_ttl: Duration::from_secs(policy.logout_ttl_secs),
            capacity_evictions: AtomicU64::new(0),
            issued_count: AtomicU64::new(0),
            rotated_count: AtomicU64::new(0),
            revoked_count: AtomicU64::new(0),
            logout_ok: AtomicU64::new(0),
            logout_unauthorized: AtomicU64::new(0),
            logout_retry_preserved: AtomicU64::new(0),
        }
    }

    pub fn session_ttl_secs(&self) -> u64 {
        self.session_ttl_secs
    }

    pub fn issue(&self, token: &str, headers: &mut HeaderMap) {
        self.issued_count.fetch_add(1, Relaxed);
        let suffix = format!("-{}", &random()[..24]);
        headers.append(
            header::SET_COOKIE,
            session_cookie(&suffix, Some(token), self.session_ttl_secs),
        );
        let handle = random();
        let proof = random();
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        while entries
            .front()
            .is_some_and(|e| e.issued.elapsed() >= self.logout_ttl)
        {
            entries.pop_front();
        }
        if entries.len() >= LIMIT {
            entries.pop_front();
            self.capacity_evictions.fetch_add(1, Relaxed);
        }
        headers.append(
            header::SET_COOKIE,
            format!(
                "{LOGOUT_PREFIX}{suffix}={handle}; Path=/; Max-Age={}; Secure; HttpOnly; SameSite=Strict",
                self.logout_ttl.as_secs()
            )
            .parse()
            .unwrap(),
        );
        headers.insert("nemo-logout-id", proof.parse().unwrap());
        entries.push_back(Entry {
            suffix,
            handle,
            proof,
            token: token.to_owned(),
            issued: Instant::now(),
        });
    }

    pub fn rotate(&self, token: &str, old: Option<&str>, headers: &mut HeaderMap) {
        if let Some(suffix) = old {
            self.rotated_count.fetch_add(1, Relaxed);
            headers.append(
                header::SET_COOKIE,
                session_cookie(suffix, None, self.session_ttl_secs),
            );
            clear_logout(suffix, headers);
        }
        self.issue(token, headers);
    }

    pub fn lookup(
        &self,
        suffix: &str,
        handle: &str,
        saved: Option<&str>,
    ) -> Option<(String, String)> {
        let mut entries = self.entries.lock().ok()?;
        while entries
            .front()
            .is_some_and(|e| e.issued.elapsed() >= self.logout_ttl)
        {
            entries.pop_front();
        }
        let entry = entries.iter().find(|e| {
            e.suffix == suffix && bool::from(e.handle.as_bytes().ct_eq(handle.as_bytes()))
        })?;
        if saved.is_some_and(|s| !bool::from(s.as_bytes().ct_eq(entry.token.as_bytes()))) {
            return None;
        }
        Some((entry.proof.clone(), entry.token.clone()))
    }

    pub fn forget(&self, token: &str) {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|e| e.token != token);
    }

    pub fn record_logout_outcome(&self, status: StatusCode) {
        match status {
            StatusCode::NO_CONTENT => {
                self.logout_ok.fetch_add(1, Relaxed);
                self.revoked_count.fetch_add(1, Relaxed);
            }
            StatusCode::UNAUTHORIZED => {
                self.logout_unauthorized.fetch_add(1, Relaxed);
            }
            _ => {
                self.logout_retry_preserved.fetch_add(1, Relaxed);
            }
        }
    }

    pub fn sweep_expired(&self) {
        if let Ok(mut entries) = self.entries.lock() {
            while entries
                .front()
                .is_some_and(|e| e.issued.elapsed() >= self.logout_ttl)
            {
                entries.pop_front();
            }
        }
    }

    pub fn snapshot(&self) -> serde_json::Value {
        self.sweep_expired();
        let active = self.entries.lock().map_or(0, |e| e.len());
        serde_json::json!({
            "active_logout_handles": active,
            "logout_handle_limit": LIMIT,
            "logout_capacity_evictions": self.capacity_evictions.load(Relaxed),
            "issued": self.issued_count.load(Relaxed),
            "rotated": self.rotated_count.load(Relaxed),
            "revoked": self.revoked_count.load(Relaxed),
            "logout_204": self.logout_ok.load(Relaxed),
            "logout_401": self.logout_unauthorized.load(Relaxed),
            "logout_retry_preserved": self.logout_retry_preserved.load(Relaxed),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn five_thousand_handles_survive_and_capacity_eviction_is_observable() {
        let store = SessionStore::default();
        let mut headers = HeaderMap::new();
        store.issue("initial_session", &mut headers);
        let (suffix, handle) = {
            let entries = store.entries.lock().unwrap();
            (entries[0].suffix.clone(), entries[0].handle.clone())
        };
        for i in 1..5000 {
            store.issue(&format!("session_{i}"), &mut HeaderMap::new());
        }
        assert!(store.lookup(&suffix, &handle, None).is_some());
        assert_eq!(store.snapshot()["logout_capacity_evictions"], 0);
        for i in 5000..=LIMIT {
            store.issue(&format!("session_{i}"), &mut HeaderMap::new());
        }
        assert!(store.lookup(&suffix, &handle, None).is_none());
        assert_eq!(store.snapshot()["active_logout_handles"], LIMIT);
        assert_eq!(store.snapshot()["logout_capacity_evictions"], 1);
    }

    #[test]
    fn handles_are_distinct_expiring_and_bound_to_one_session() {
        let logouts = SessionStore::default();
        let mut headers = HeaderMap::new();
        logouts.issue("first_valid_session_token", &mut headers);
        let cookie = headers
            .get_all(header::SET_COOKIE)
            .iter()
            .nth(1)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(cookie.contains("Secure; HttpOnly; SameSite=Strict"));
        let suffix = cookie
            .split_once('=')
            .unwrap()
            .0
            .strip_prefix(LOGOUT_PREFIX)
            .unwrap();
        let handle = cookie.split(';').next().unwrap().split_once('=').unwrap().1;
        assert_ne!(handle, "first_valid_session_token");
        assert!(logouts.lookup("-wrong", handle, None).is_none());
        let (proof, target) = logouts.lookup(suffix, handle, None).unwrap();
        assert_eq!(target, "first_valid_session_token");
        assert_eq!(headers["nemo-logout-id"], proof);
        assert!(logouts.lookup(suffix, handle, Some("other")).is_none());
        let mut next = HeaderMap::new();
        logouts.issue("second_valid_session_token", &mut next);
        assert_ne!(next["nemo-logout-id"], proof);
        logouts.entries.lock().unwrap()[0].issued -= logouts.logout_ttl;
        assert!(logouts.lookup(suffix, handle, None).is_none());
        logouts.forget("second_valid_session_token");
        assert!(logouts.entries.lock().unwrap().is_empty());
    }

    #[test]
    fn delayed_logout_deletes_only_the_submitted_generation() {
        let store = SessionStore::default();
        let mut jar = std::collections::BTreeMap::new();
        let apply = |jar: &mut std::collections::BTreeMap<String, String>, headers: &HeaderMap| {
            for h in headers.get_all(header::SET_COOKIE) {
                let value = h.to_str().unwrap();
                let (name, token) = value.split(';').next().unwrap().split_once('=').unwrap();
                if value.contains("Max-Age=0;") {
                    jar.remove(name);
                } else {
                    jar.insert(name.into(), token.into());
                }
            }
        };
        let request = |jar: &std::collections::BTreeMap<String, String>| {
            let mut headers = HeaderMap::new();
            for (key, value) in jar {
                headers.append(header::COOKIE, format!("{key}={value}").parse().unwrap());
            }
            headers
        };
        let mut first = HeaderMap::new();
        store.issue("first_session_token_1234", &mut first);
        apply(&mut jar, &first);
        let original = request(&jar);
        let old = credentials(&original).unwrap();
        let mut delayed = HeaderMap::new();
        delayed.append(header::SET_COOKIE, session_cookie(old.suffix, None, 900));
        clear_logout(old.suffix, &mut delayed);

        let mut next = HeaderMap::new();
        store.rotate("second_session_token_5678", Some(old.suffix), &mut next);
        apply(&mut jar, &next);
        apply(&mut jar, &delayed);
        let current = request(&jar);
        let new = credentials(&current).unwrap();
        assert_ne!(new.suffix, old.suffix);
        assert_eq!(new.saved, Some("second_session_token_5678"));
        assert_ne!(new.handle, old.handle);
        assert_eq!(
            store
                .lookup(new.suffix, new.handle.unwrap(), new.saved)
                .unwrap()
                .1,
            "second_session_token_5678"
        );
    }

    #[test]
    fn logout_alone_is_never_a_saved_session_and_ambiguous_is_rejected() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            "__Host-nemo_logout-aaaaaaaaaaaaaaaaaaaaaaaa=handle_token_123456"
                .parse()
                .unwrap(),
        );
        let parsed = credentials(&headers).unwrap();
        assert_eq!(parsed.saved, None);
        assert_eq!(parsed.handle, Some("handle_token_123456"));
        headers.append(
            header::COOKIE,
            "__Host-nemo_session-bbbbbbbbbbbbbbbbbbbbbbbb=other_token_123456"
                .parse()
                .unwrap(),
        );
        assert_eq!(credentials(&headers).unwrap_err(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn trace_distinguishes_form_and_session_cookies() {
        let mut headers = HeaderMap::new();
        headers.append(header::SET_COOKIE, "__Host-nemo_form=test".parse().unwrap());
        headers.append(header::SET_COOKIE, session_cookie("", None, 900));
        assert!(!issued_session(&headers));
        headers.append(header::SET_COOKIE, session_cookie("", Some("token"), 900));
        assert!(issued_session(&headers));
    }
}
