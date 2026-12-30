//! Short-lived abuse counters. Client claims never grant access or identify an account.
use hyper::StatusCode;
use rand::RngCore;
use ring::hmac;
use std::{collections::HashMap, fmt, net::IpAddr, sync::Mutex, time::Instant};

type Tag = [u8; 32];
const CAPACITY: usize = 4096;
const WINDOW: u64 = 600;

#[derive(Default)]
struct State {
    forms: HashMap<Tag, (u64, Vec<Tag>)>,
    counts: HashMap<Tag, (u64, u8)>,
    sweep: u64,
}

pub struct Guard {
    key: hmac::Key,
    start: Instant,
    state: Mutex<State>,
}

impl std::fmt::Debug for Guard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Guard { .. }")
    }
}

fn network(ip: IpAddr) -> Vec<u8> {
    match ip.to_canonical() {
        IpAddr::V4(v) => v.octets().to_vec(),
        IpAddr::V6(v) => v.octets()[..8].to_vec(),
    }
}

impl Default for Guard {
    fn default() -> Self {
        Self::new()
    }
}

impl Guard {
    pub fn new() -> Self {
        let mut secret = [0; 32];
        rand::rngs::OsRng.fill_bytes(&mut secret);
        Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, &secret),
            start: Instant::now(),
            state: Mutex::default(),
        }
    }

    fn tag(&self, domain: u8, data: &[u8]) -> Tag {
        let mut ctx = hmac::Context::with_key(&self.key);
        ctx.update(&[domain]);
        ctx.update(data);
        ctx.sign().as_ref().try_into().expect("SHA256 output")
    }

    fn claims(&self, body: &[u8]) -> Vec<Tag> {
        let mut tags = [None; 5];
        let mut add = |name: &str, value: &str| {
            let index = match name.trim().to_ascii_lowercase().as_str() {
                "device_id" | "deviceid" | "device-id" => 0,
                "hwid" | "hardwareid" | "hardware_id" | "hardware-id" => 1,
                "fingerprint" | "device_fingerprint" | "devicefingerprint"
                | "device-fingerprint" => 2,
                "rid" => 3,
                "wk" => 4,
                _ => return,
            };
            let value = value.trim();
            if tags[index].is_some()
                || !(8..=128).contains(&value.len())
                || !value
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-_:.".contains(&c))
            {
                return;
            }
            let normalized: Vec<u8> = value
                .bytes()
                .filter(u8::is_ascii_alphanumeric)
                .map(|b| b.to_ascii_lowercase())
                .collect();
            if normalized.len() < 8
                || normalized.iter().all(|b| *b == normalized[0])
                || matches!(
                    normalized.as_slice(),
                    b"undefined"
                        | b"notavailable"
                        | b"unavailable"
                        | b"unknownid"
                        | b"placeholder"
                        | b"notprovided"
                        | b"notfound"
                        | b"12345678"
                        | b"0123456789"
                        | b"1234567890"
                )
            {
                return;
            }
            tags[index] = Some(self.tag(10 + index as u8, &normalized));
        };
        let mut lines = |text: &str| {
            for line in text.trim_end_matches('\0').lines() {
                if let Some((k, v)) = line.split_once('|') {
                    add(k, v);
                }
            }
        };
        if let Ok(raw) = std::str::from_utf8(body) {
            lines(raw);
        }
        for (k, v) in form_urlencoded::parse(body) {
            if k == "clientData" {
                lines(&v);
            } else if v.is_empty() {
                lines(&k);
            }
        }
        for (k, v) in form_urlencoded::parse(body) {
            add(&k, &v);
        }
        tags.into_iter().flatten().collect()
    }

    pub fn dashboard(&self, form: &str, body: &[u8]) {
        let claims = self.claims(body);
        if claims.is_empty() {
            return;
        }
        let now = self.start.elapsed().as_secs();
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        state.sweep(now);
        let key = self.tag(3, form.as_bytes());
        if state.forms.len() < CAPACITY || state.forms.contains_key(&key) {
            state.forms.insert(key, (now + WINDOW, claims));
        }
    }

    pub fn check(&self, ip: IpAddr, form: &str, register: bool) -> Result<(), StatusCode> {
        self.check_at(ip, form, register, self.start.elapsed().as_secs())
    }

    pub fn sweep_expired(&self) {
        let now = self.start.elapsed().as_secs();
        if let Ok(mut state) = self.state.lock() {
            state.forms.retain(|_, (end, _)| *end > now);
            state.counts.retain(|_, (end, _)| *end > now);
        }
    }

    fn check_at(&self, ip: IpAddr, form: &str, register: bool, now: u64) -> Result<(), StatusCode> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        state.sweep(now);
        let net = network(ip);
        let form = self.tag(3, form.as_bytes());
        let (domain, ttl, network_limit, client_limit) = if register {
            (4, WINDOW, 12, 3)
        } else {
            (5, 60, 60, 12)
        };
        state.charge(self.tag(domain, &net), now, ttl, network_limit)?;
        let claims = state
            .forms
            .get(&form)
            .filter(|(end, _)| *end > now)
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        for claim in std::iter::once(form).chain(claims) {
            let key = self.tag(domain, &[net.as_slice(), claim.as_slice()].concat());
            state.charge(key, now, ttl, client_limit)?;
        }
        Ok(())
    }
}

impl State {
    fn sweep(&mut self, now: u64) {
        if now >= self.sweep {
            self.sweep = now + 15;
            self.forms.retain(|_, (end, _)| *end > now);
            self.counts.retain(|_, (end, _)| *end > now);
        }
    }
    fn charge(&mut self, key: Tag, now: u64, ttl: u64, limit: u8) -> Result<(), StatusCode> {
        if self.counts.len() >= CAPACITY && !self.counts.contains_key(&key) {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        let counter = self.counts.entry(key).or_insert((now + ttl, 0));
        if counter.0 <= now {
            *counter = (now + ttl, 0);
        }
        if counter.1 >= limit {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        counter.1 += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aliases_and_ignored_secrets() {
        let guard = Guard::new();
        let expected = guard.claims(b"device_id|FixtureA\nhwid|Hardware1\0");
        assert_eq!(expected.len(), 2);
        for body in [
            b"deviceId=fixturea&HWID=hardware1".as_slice(),
            b"clientData=device_id%7Cfixturea%0Ahwid%7CHardware1",
            b"deviceId%7CFIXTUREA%0Ahwid%7Chardware1=",
        ] {
            assert_eq!(guard.claims(body), expected);
        }
        assert!(guard
            .claims(b"tankIDPass|FixtureA\nusername|FixtureA\nhwid|00000000\ndevice_id|short")
            .is_empty());
        assert_ne!(Guard::new().claims(b"device_id|FixtureA")[0], expected[0]);
    }

    #[test]
    fn aliases_are_independent_and_placeholders_ignored() {
        let guard = Guard::new();
        let five = guard.claims(b"device-id|ABCDEF12\nhardware_ID|ABCDEF12\nDEVICE_FINGERPRINT|abcdef12\nRID|ABCDEF12\nWK|ABCDEF12");
        assert_eq!(five.len(), 5);
        for (i, tag) in five.iter().enumerate() {
            assert!(!five[..i].contains(tag));
        }
        assert_eq!(guard.claims(b"wk=abcdef12&rid=ab-cd-ef-12&hwid=AbCDef12&deviceId=abcdef12&device_id=changed99&fingerprint=ab%3Acd%3Aef%3A12"), five);
        assert!(guard.claims(b"rid|0000-0000\nwk|NONE0\nhwid|FFFFFFFFFFFF\nfingerprint|undefined\ndevice_id|not_available\nIP|203.0.113.7").is_empty());
    }

    #[test]
    fn changing_claims_cannot_reset_the_peer_budget() {
        let guard = Guard::new();
        let ip = "192.0.2.8".parse().unwrap();
        for i in 0..12 {
            let form = format!("guest{i}");
            guard.dashboard(
                &form,
                format!("fingerprint|Spoofed{i}\nip|192.0.2.{i}").as_bytes(),
            );
            guard.check_at(ip, &form, true, 0).unwrap();
        }
        assert_eq!(
            guard.check_at(ip, "fresh", true, 1),
            Err(StatusCode::TOO_MANY_REQUESTS)
        );
    }

    #[test]
    fn separate_budgets_and_expiry() {
        let guard = Guard::new();
        let ip = "192.0.2.1".parse().unwrap();
        for form in ["one", "two", "three"] {
            guard.dashboard(form, b"hwid|Hardware1");
            guard.check_at(ip, form, true, 0).unwrap();
        }
        guard.dashboard("four", b"hwid|hardware1");
        assert_eq!(
            guard.check_at(ip, "four", true, 1),
            Err(StatusCode::TOO_MANY_REQUESTS)
        );
        guard.check_at(ip, "four", false, 1).unwrap();
        guard
            .check_at("192.0.2.2".parse().unwrap(), "four", true, 1)
            .unwrap();
        guard.check_at(ip, "four", true, 601).unwrap();
        assert!(guard.state.lock().unwrap().forms.is_empty());
    }

    #[test]
    fn network_budget_survives_cookie_changes() {
        let guard = Guard::new();
        let ip = "2001:db8::1".parse().unwrap();
        for i in 0..12 {
            guard.check_at(ip, &i.to_string(), true, 0).unwrap();
        }
        assert_eq!(
            guard.check_at("2001:db8::2".parse().unwrap(), "new", true, 1),
            Err(StatusCode::TOO_MANY_REQUESTS)
        );
        assert_eq!(
            network("::ffff:192.0.2.1".parse().unwrap()),
            network("192.0.2.1".parse().unwrap())
        );
        for _ in 0..12 {
            guard.check_at(ip, "guest", false, 0).unwrap();
        }
        assert_eq!(
            guard.check_at(ip, "guest", false, 1),
            Err(StatusCode::TOO_MANY_REQUESTS)
        );
        guard.check_at(ip, "guest", false, 60).unwrap();
    }

    #[test]
    fn bounded_counters_recover() {
        let mut state = State::default();
        for i in 0..CAPACITY {
            let mut key = [0; 32];
            key[..8].copy_from_slice(&(i as u64).to_le_bytes());
            state.charge(key, 0, 60, 1).unwrap();
        }
        assert_eq!(
            state.charge([255; 32], 1, 60, 1),
            Err(StatusCode::SERVICE_UNAVAILABLE)
        );
        state.sweep(61);
        state.charge([255; 32], 61, 60, 1).unwrap();
    }
}
