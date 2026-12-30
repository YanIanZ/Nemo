//! A browser can end play after its refresh cookie expires. Only op 5
//! may resolve these handles. Kelp owns expiry and login ordering.
use hyper::{header, HeaderMap};
use rand::{distributions::Alphanumeric, Rng};
use std::{
    collections::VecDeque,
    sync::Mutex,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;

const LIMIT: usize = 1024;
const TTL: Duration = Duration::from_secs(24 * 3600);
pub const PREFIX: &str = "__Host-nemo_logout";

struct Entry {
    suffix: String,
    handle: String,
    proof: String,
    token: String,
    issued: Instant,
}

#[derive(Default)]
pub struct Logouts(Mutex<VecDeque<Entry>>);

impl std::fmt::Debug for Logouts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Logouts { .. }")
    }
}

fn random() -> String {
    rand::rngs::OsRng
        .sample_iter(Alphanumeric)
        .take(48)
        .map(char::from)
        .collect()
}

pub fn clear(suffix: &str, headers: &mut HeaderMap) {
    headers.append(
        header::SET_COOKIE,
        format!("{PREFIX}{suffix}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict")
            .parse()
            .unwrap(),
    );
}

impl Logouts {
    pub fn issue(&self, token: &str, headers: &mut HeaderMap) {
        let suffix = format!("-{}", &random()[..24]);
        headers.append(
            header::SET_COOKIE,
            super::session_cookie(&suffix, Some(token)),
        );
        let mut entries = self.0.lock().unwrap();
        if entries.len() >= LIMIT {
            entries.pop_front();
        }
        let handle = random();
        let proof = random();
        headers.append(
            header::SET_COOKIE,
            format!(
                "{PREFIX}{suffix}={handle}; Path=/; Max-Age={}; Secure; HttpOnly; SameSite=Strict",
                TTL.as_secs()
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

    pub fn lookup(
        &self,
        suffix: &str,
        handle: &str,
        saved: Option<&str>,
    ) -> Option<(String, String)> {
        let mut entries = self.0.lock().ok()?;
        while entries.front().is_some_and(|e| e.issued.elapsed() >= TTL) {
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
        self.0.lock().unwrap().retain(|e| e.token != token);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_are_distinct_expiring_and_bound_to_one_session() {
        let logouts = Logouts::default();
        let mut headers = HeaderMap::new();
        logouts.issue("first", &mut headers);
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
            .strip_prefix(PREFIX)
            .unwrap();
        let handle = cookie.split(';').next().unwrap().split_once('=').unwrap().1;
        assert_ne!(handle, "first");
        assert!(logouts.lookup("-wrong", handle, None).is_none());
        let (proof, target) = logouts.lookup(suffix, handle, None).unwrap();
        assert_eq!(target, "first");
        assert_eq!(headers["nemo-logout-id"], proof);
        assert!(logouts.lookup(suffix, handle, Some("other")).is_none());
        let mut next = HeaderMap::new();
        logouts.issue("second", &mut next);
        assert_ne!(next["nemo-logout-id"], proof);
        logouts.0.lock().unwrap()[0].issued -= TTL;
        assert!(logouts.lookup(suffix, handle, None).is_none());
        logouts.forget("second");
        assert!(logouts.0.lock().unwrap().is_empty());
    }
}

#[test]
fn delayed_logout_deletes_only_the_submitted_generation() {
    use crate::auth::{credentials, Gateway};
    let gateway = Gateway::for_test("unused".into(), "localhost".into());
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
    gateway.logouts.issue("first", &mut first);
    apply(&mut jar, &first);
    let original = request(&jar);
    let old = credentials(&original).unwrap();
    let mut delayed = HeaderMap::new();
    delayed.append(header::SET_COOKIE, super::session_cookie(old.suffix, None));
    clear(old.suffix, &mut delayed);

    let mut next = HeaderMap::new();
    super::rotate(&gateway, "second", Some(old.suffix), &mut next);
    apply(&mut jar, &next);
    apply(&mut jar, &delayed);
    let current = request(&jar);
    let new = credentials(&current).unwrap();
    assert_ne!(new.suffix, old.suffix);
    assert_eq!(new.saved, Some("second"));
    assert_ne!(new.handle, old.handle);
    assert_eq!(
        gateway
            .logouts
            .lookup(new.suffix, new.handle.unwrap(), new.saved)
            .unwrap()
            .1,
        "second"
    );
}

#[test]
fn logout_alone_is_never_a_saved_session() {
    use crate::auth::credentials;
    let mut headers = HeaderMap::new();
    headers.insert(
        header::COOKIE,
        "__Host-nemo_logout-aaaaaaaaaaaaaaaaaaaaaaaa=handle"
            .parse()
            .unwrap(),
    );
    let parsed = credentials(&headers).unwrap();
    assert_eq!(parsed.saved, None);
    assert_eq!(parsed.handle, Some("handle"));
    headers.append(
        header::COOKIE,
        "__Host-nemo_session-bbbbbbbbbbbbbbbbbbbbbbbb=other"
            .parse()
            .unwrap(),
    );
    assert!(credentials(&headers).is_err());
}
