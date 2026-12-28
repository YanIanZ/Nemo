//! Short-lived abuse counters. Client claims never grant access or identify an account.
use hyper::StatusCode;
use rand::RngCore;
use ring::hmac;
use std::{collections::HashMap, net::IpAddr, sync::Mutex, time::Instant};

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

fn network(ip: IpAddr) -> Vec<u8> {
    match ip.to_canonical() {
        IpAddr::V4(v) => v.octets().to_vec(),
        IpAddr::V6(v) => v.octets()[..8].to_vec(),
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
        let mut tags = Vec::new();
        let mut add = |name: &str, value: &str| {
            let kind = match name.to_ascii_lowercase().as_str() {
                "device_id" | "deviceid" => 1,
                "hwid" => 2,
                _ => return,
            };
            if !(8..=128).contains(&value.len())
                || !value
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-_:.".contains(&c))
                || !value
                    .bytes()
                    .any(|b| b.is_ascii_alphanumeric() && b != b'0')
            {
                return;
            }
            let tag = self.tag(kind, value.to_ascii_lowercase().as_bytes());
            if tags.len() < 4 && !tags.contains(&tag) {
                tags.push(tag);
            }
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
        tags
    }

    pub fn dashboard(&self, form: &str, body: &[u8]) {
        let claims = self.claims(body);
        if claims.is_empty() {
            return;
        }
        let now = self.start.elapsed().as_secs();
        let mut state = self.state.lock().expect("device state");
        state.sweep(now);
        if state.forms.len() < CAPACITY {
            state
                .forms
                .insert(self.tag(3, form.as_bytes()), (now + WINDOW, claims));
        }
    }

    pub fn check(&self, ip: IpAddr, form: &str, register: bool) -> Result<(), StatusCode> {
        self.check_at(ip, form, register, self.start.elapsed().as_secs())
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
        // Charge the network first, even when a client changes its cookie or claims.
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
