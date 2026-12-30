//! Layered gateway traffic protection, Comfort 1.7 Shield route isolation, per-IP/subnet connection
//! leases, temporary strike cooldowns and single-pass request hygiene.
pub mod device;

use crate::configuration::{DeploymentMode, LoginBudget, RuntimeLimits};
use comfort_core::{ComfortError, ComfortResult, ShieldConfig};
use comfort_security::{
    firewall::AppFirewallFallback,
    metrics::SentinelMetrics,
    proxy::{canonicalize_ip, TrustedProxyPolicy},
    shield::{ShieldEngine, SubnetKey},
};
use hyper::{header, Method, Request, StatusCode};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Instant,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteClass {
    Health,
    Status,
    Discovery,
    Login,
    Refresh,
    Logout,
    Recovery,
    AssetMetadata,
    LargeAssetDownload,
    Other,
}

impl RouteClass {
    pub fn classify(method: &Method, path: &str) -> Self {
        match (method, path) {
            (_, p) if p == "/player/sso" || p.starts_with("/player/sso/") => Self::Login,
            (&Method::GET | &Method::HEAD, "/healthz" | "/readyz") => Self::Health,
            (&Method::GET | &Method::HEAD, "/" | "/index.html" | "/api/status") => Self::Status,
            (&Method::POST, "/growtopia/server_data.php")
            | (
                &Method::GET,
                "/player/login/dashboard" | "/player/validate/close" | "/player/account",
            ) => Self::Discovery,
            (&Method::POST, "/player/growid/login/validate" | "/player/login/dashboard") => {
                Self::Login
            }
            (
                &Method::POST | &Method::GET,
                "/player/growid/checktoken" | "/player/growid/validate/checktoken",
            ) => {
                if *method == Method::POST {
                    Self::Refresh
                } else {
                    Self::Discovery
                }
            }
            (&Method::POST, "/player/logout" | "/player/account/switch") => Self::Logout,
            (&Method::GET | &Method::POST, "/player/recover") => Self::Recovery,
            (&Method::HEAD, p) if p.starts_with("/cache/") => Self::AssetMetadata,
            (&Method::GET, p) if p.starts_with("/cache/") => Self::LargeAssetDownload,
            _ => Self::Other,
        }
    }
}

struct StrikeEntry {
    count: u32,
    expires_ms: u64,
}

#[derive(Default)]
struct ConnectionTable {
    per_ip: HashMap<IpAddr, usize>,
    per_subnet: HashMap<SubnetKey, usize>,
}

pub struct ConnectionLease {
    gate: Arc<Admission>,
    ip: IpAddr,
    subnet: SubnetKey,
}

impl Drop for ConnectionLease {
    fn drop(&mut self) {
        if let Ok(mut tbl) = self.gate.active_conns.lock() {
            if let Some(count) = tbl.per_ip.get_mut(&self.ip) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    tbl.per_ip.remove(&self.ip);
                }
            }
            if let Some(scount) = tbl.per_subnet.get_mut(&self.subnet) {
                *scount = scount.saturating_sub(1);
                if *scount == 0 {
                    tbl.per_subnet.remove(&self.subnet);
                }
            }
        }
    }
}

pub struct Admission {
    mode: DeploymentMode,
    limits: RuntimeLimits,
    proxies: TrustedProxyPolicy,
    start: Instant,
    latency: [AtomicU64; 5],
    active_conns: Mutex<ConnectionTable>,
    strikes: Mutex<HashMap<IpAddr, StrikeEntry>>,
    cooldowns: AppFirewallFallback,
    cooldown_drops: AtomicU64,
    per_ip_conn_drops: AtomicU64,
    hygiene_drops: AtomicU64,
    connections: ShieldEngine,
    health: ShieldEngine,
    status: ShieldEngine,
    discovery: ShieldEngine,
    login: ShieldEngine,
    registration: ShieldEngine,
    logout: ShieldEngine,
    recovery: ShieldEngine,
    metadata: ShieldEngine,
    downloads: ShieldEngine,
    requests: ShieldEngine,
    pub metrics: SentinelMetrics,
}

impl Admission {
    pub fn new(
        mode: DeploymentMode,
        budget: &LoginBudget,
        proxies: &[String],
        limits: RuntimeLimits,
    ) -> ComfortResult<Self> {
        let auth_cfg = ShieldConfig {
            per_ip_rps: budget.rps,
            per_ip_burst: budget.burst,
            ..Default::default()
        };
        let reg_cfg = ShieldConfig {
            per_ip_rps: budget.rps.clamp(1, 2),
            per_ip_burst: budget.burst.clamp(2, 6),
            ..Default::default()
        };
        let status_cfg = ShieldConfig {
            per_ip_rps: 4,
            per_ip_burst: 12,
            ..Default::default()
        };
        Ok(Self {
            mode,
            limits,
            proxies: TrustedProxyPolicy::from_cidr_strings(proxies)?,
            start: Instant::now(),
            latency: Default::default(),
            active_conns: Mutex::default(),
            strikes: Mutex::default(),
            cooldowns: AppFirewallFallback::new(1024),
            cooldown_drops: AtomicU64::new(0),
            per_ip_conn_drops: AtomicU64::new(0),
            hygiene_drops: AtomicU64::new(0),
            connections: ShieldEngine::new(Default::default(), 0),
            health: ShieldEngine::new(Default::default(), 0),
            status: ShieldEngine::new(status_cfg, 0),
            discovery: ShieldEngine::new(Default::default(), 0),
            login: ShieldEngine::new(auth_cfg.clone(), 0),
            registration: ShieldEngine::new(reg_cfg.clone(), 0),
            logout: ShieldEngine::new(auth_cfg, 0),
            recovery: ShieldEngine::new(reg_cfg, 0),
            metadata: ShieldEngine::new(Default::default(), 0),
            downloads: ShieldEngine::new(Default::default(), 0),
            requests: ShieldEngine::new(Default::default(), 0),
            metrics: SentinelMetrics::default(),
        })
    }

    pub fn resolve_peer(
        &self,
        peer: IpAddr,
        headers: &hyper::HeaderMap,
    ) -> Option<crate::providers::cloudflare::PeerIdentity> {
        let direct_peer = canonicalize_ip(peer);
        if !self.proxies.is_trusted(direct_peer) {
            return Some(crate::providers::cloudflare::PeerIdentity {
                direct_peer,
                client_ip: direct_peer,
                via_trusted_proxy: false,
                country_iso: None,
            });
        }
        if self.mode == DeploymentMode::Cloudflare {
            return crate::providers::cloudflare::extract_cloudflare_client(direct_peer, headers);
        }
        if headers.contains_key("forwarded")
            || headers.contains_key("cf-connecting-ip")
            || headers.contains_key("true-client-ip")
        {
            return None;
        }
        let mut values = headers.get_all("x-forwarded-for").iter();
        let xff = values.next().map(|v| v.to_str()).transpose().ok()?;
        if values.next().is_some() {
            return None;
        }
        let client_ip = self.proxies.checked_client_ip(direct_peer, xff, None)?;
        Some(crate::providers::cloudflare::PeerIdentity {
            direct_peer,
            client_ip,
            via_trusted_proxy: true,
            country_iso: None,
        })
    }

    #[cfg(test)]
    pub fn client(&self, peer: IpAddr, headers: &hyper::HeaderMap) -> Option<IpAddr> {
        self.resolve_peer(peer, headers).map(|p| p.client_ip)
    }

    fn now(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    pub fn sweep_expired(&self) {
        let now = self.now();
        if let Ok(mut map) = self.strikes.lock() {
            map.retain(|_, v| v.expires_ms > now);
        }
    }

    pub fn record_strike(&self, ip: IpAddr) {
        let ip = canonicalize_ip(ip);
        let now = self.now();
        let Ok(mut map) = self.strikes.lock() else {
            return;
        };
        if map.len() >= 1024 && !map.contains_key(&ip) {
            map.retain(|_, v| v.expires_ms > now);
            if map.len() >= 1024 {
                return;
            }
        }
        let entry = map.entry(ip).or_insert(StrikeEntry {
            count: 0,
            expires_ms: now + 30_000,
        });
        if entry.expires_ms <= now {
            entry.count = 0;
            entry.expires_ms = now + 30_000;
        }
        entry.count = entry.count.saturating_add(1);
        if entry.count >= self.limits.abuse_strike_threshold {
            map.remove(&ip);
            self.cooldowns
                .block_temporarily(ip, self.limits.cooldown_ms, now);
        }
    }

    pub fn connect(self: &Arc<Self>, ip: IpAddr, active: usize) -> Option<ConnectionLease> {
        let ip = canonicalize_ip(ip);
        let subnet = SubnetKey::from_ip(ip);
        let now = self.now();
        if self.cooldowns.is_blocked(ip, now) {
            self.cooldown_drops.fetch_add(1, Ordering::Relaxed);
            self.metrics
                .record_error(comfort_core::ErrorKind::RateLimited);
            return None;
        }
        let (per_ip_cap, per_subnet_cap) = if (self.mode == DeploymentMode::Local
            && ip.is_loopback())
            || self.proxies.is_trusted(ip)
        {
            (self.limits.max_connections, self.limits.max_connections)
        } else {
            (
                self.limits.max_connections_per_ip,
                self.limits
                    .max_connections_per_subnet
                    .max(self.limits.max_connections_per_ip),
            )
        };
        {
            let Ok(mut tbl) = self.active_conns.lock() else {
                return None;
            };
            let cur_ip = tbl.per_ip.get(&ip).copied().unwrap_or(0);
            let cur_sub = tbl.per_subnet.get(&subnet).copied().unwrap_or(0);
            if cur_ip >= per_ip_cap
                || cur_sub >= per_subnet_cap
                || active >= self.limits.max_connections
            {
                self.per_ip_conn_drops.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .record_error(comfort_core::ErrorKind::Overloaded);
                return None;
            }
            if let Err(e) = self.connections.check_connection_admission(
                ip,
                active,
                self.limits.max_connections,
                now,
            ) {
                self.metrics.record_error(e.kind());
                return None;
            }
            tbl.per_ip.insert(ip, cur_ip + 1);
            tbl.per_subnet.insert(subnet, cur_sub + 1);
        }
        Some(ConnectionLease {
            gate: self.clone(),
            ip,
            subnet,
        })
    }

    #[cfg(test)]
    pub fn active_connections_for(&self, ip: IpAddr) -> usize {
        self.active_conns
            .lock()
            .ok()
            .and_then(|m| m.per_ip.get(&canonicalize_ip(ip)).copied())
            .unwrap_or(0)
    }

    pub fn validate_hygiene<B>(&self, request: &Request<B>) -> Result<(), StatusCode> {
        // Reject forward-proxy and diagnostic reflection methods immediately (migrated from Wureta app.rs & harden.rs).
        if matches!(*request.method(), Method::CONNECT | Method::TRACE) {
            self.hygiene_drops.fetch_add(1, Ordering::Relaxed);
            return Err(StatusCode::BAD_REQUEST);
        }
        let uri = request.uri();
        if request.version() != hyper::Version::HTTP_2
            && (uri.scheme().is_some() || uri.authority().is_some())
        {
            self.hygiene_drops.fetch_add(1, Ordering::Relaxed);
            return Err(StatusCode::BAD_REQUEST);
        }
        let path_and_query = uri.path_and_query().map_or(uri.path(), |pq| pq.as_str());
        if path_and_query.len() > self.limits.max_uri_bytes {
            self.hygiene_drops.fetch_add(1, Ordering::Relaxed);
            return Err(StatusCode::URI_TOO_LONG);
        }
        if path_and_query
            .bytes()
            .any(|b| b < 0x21 || b == 0x7f || b == b'\\')
            || uri.path().split('/').any(|seg| seg == "..")
            || has_encoded_traversal_or_nul(uri.path().as_bytes())
        {
            self.hygiene_drops.fetch_add(1, Ordering::Relaxed);
            return Err(StatusCode::BAD_REQUEST);
        }
        let headers = request.headers();
        if headers.len() > self.limits.max_headers {
            self.hygiene_drops.fetch_add(1, Ordering::Relaxed);
            return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
        }
        let mut total_bytes = 0usize;
        for (name, value) in headers {
            let line = name.as_str().len().saturating_add(value.as_bytes().len());
            total_bytes = total_bytes.saturating_add(line);
            if line > 4096 || total_bytes > self.limits.max_header_bytes {
                self.hygiene_drops.fetch_add(1, Ordering::Relaxed);
                return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
            }
        }
        for forbidden in [
            "x-original-url",
            "x-rewrite-url",
            "x-host",
            "x-forwarded-host",
            "proxy-authorization",
            "proxy-connection",
        ] {
            if headers.contains_key(forbidden) {
                self.hygiene_drops.fetch_add(1, Ordering::Relaxed);
                return Err(StatusCode::BAD_REQUEST);
            }
        }
        for single in [
            header::CONTENT_LENGTH,
            header::CONTENT_TYPE,
            header::AUTHORIZATION,
            header::ORIGIN,
            header::USER_AGENT,
        ] {
            if headers.get_all(single).iter().count() > 1 {
                self.hygiene_drops.fetch_add(1, Ordering::Relaxed);
                return Err(StatusCode::BAD_REQUEST);
            }
        }
        let cl_count = headers.get_all(header::CONTENT_LENGTH).iter().count();
        let has_te = headers.contains_key(header::TRANSFER_ENCODING);
        if has_te && cl_count > 0 {
            self.hygiene_drops.fetch_add(1, Ordering::Relaxed);
            return Err(StatusCode::BAD_REQUEST);
        }
        if let Some(cl) = headers.get(header::CONTENT_LENGTH) {
            if cl.as_bytes().is_empty() || !cl.as_bytes().iter().all(u8::is_ascii_digit) {
                self.hygiene_drops.fetch_add(1, Ordering::Relaxed);
                return Err(StatusCode::BAD_REQUEST);
            }
        }
        if matches!(*request.method(), Method::GET | Method::HEAD) {
            let non_zero_cl = headers
                .get(header::CONTENT_LENGTH)
                .is_some_and(|v| v.as_bytes() != b"0");
            if has_te || non_zero_cl {
                self.hygiene_drops.fetch_add(1, Ordering::Relaxed);
                return Err(StatusCode::BAD_REQUEST);
            }
        }
        Ok(())
    }

    pub fn request(&self, ip: IpAddr, class: RouteClass) -> ComfortResult<()> {
        self.metrics.inc_http_request();
        let ip = canonicalize_ip(ip);
        let now = self.now();
        if self.cooldowns.is_blocked(ip, now) {
            self.cooldown_drops.fetch_add(1, Ordering::Relaxed);
            return Err(ComfortError::rate_limited(
                "temporary abuse cooldown active",
            ));
        }
        // Check aggregate per-IP request Shield alongside isolated route class Shield (except /healthz).
        if class != RouteClass::Health {
            if let Err(err) = self.requests.check_pre_auth(ip, 1, now) {
                self.record_strike(ip);
                return Err(err);
            }
        }
        let engine = match class {
            RouteClass::Health => &self.health,
            RouteClass::Status => &self.status,
            RouteClass::Discovery => &self.discovery,
            RouteClass::Login | RouteClass::Refresh => &self.login,
            RouteClass::Logout => &self.logout,
            RouteClass::Recovery => &self.recovery,
            RouteClass::AssetMetadata => &self.metadata,
            RouteClass::LargeAssetDownload => &self.downloads,
            RouteClass::Other => return Ok(()),
        };
        if let Err(err) = engine.check_pre_auth(ip, 1, now) {
            self.record_strike(ip);
            return Err(err);
        }
        Ok(())
    }

    pub fn check_registration(&self, ip: IpAddr) -> Result<(), StatusCode> {
        let ip = canonicalize_ip(ip);
        let now = self.now();
        self.registration.check_pre_auth(ip, 1, now).map_err(|err| {
            self.record_strike(ip);
            StatusCode::from_u16(err.kind().http_status()).unwrap_or(StatusCode::TOO_MANY_REQUESTS)
        })
    }

    pub fn observe(&self, elapsed: std::time::Duration) {
        let bucket = [1, 10, 100, 1000]
            .partition_point(|ms| elapsed > std::time::Duration::from_millis(*ms));
        self.latency[bucket].fetch_add(1, Ordering::Relaxed);
    }

    pub fn total_requests(&self) -> u64 {
        self.latency.iter().map(|n| n.load(Ordering::Relaxed)).sum()
    }

    pub fn rate_limited_total(&self) -> u64 {
        let req_drops = self.requests.snapshot().dropped_ip_rate
            + self.status.snapshot().dropped_ip_rate
            + self.discovery.snapshot().dropped_ip_rate
            + self.downloads.snapshot().dropped_ip_rate
            + self.metadata.snapshot().dropped_ip_rate
            + self.health.snapshot().dropped_ip_rate;
        let auth_drops = self.login.snapshot().dropped_ip_rate
            + self.registration.snapshot().dropped_ip_rate
            + self.logout.snapshot().dropped_ip_rate
            + self.recovery.snapshot().dropped_ip_rate;
        req_drops + auth_drops + self.cooldown_drops.load(Ordering::Relaxed)
    }

    pub fn report(&self, extra_telemetry: Option<serde_json::Value>) {
        let request_drops = self.requests.snapshot().dropped_ip_rate
            + self.status.snapshot().dropped_ip_rate
            + self.discovery.snapshot().dropped_ip_rate
            + self.downloads.snapshot().dropped_ip_rate
            + self.metadata.snapshot().dropped_ip_rate
            + self.health.snapshot().dropped_ip_rate;
        let login_drops = self.login.snapshot().dropped_ip_rate
            + self.registration.snapshot().dropped_ip_rate
            + self.logout.snapshot().dropped_ip_rate
            + self.recovery.snapshot().dropped_ip_rate;
        println!(
            "{}",
            serde_json::json!({
                "event":"metrics",
                "handler_ms_bounds":[1,10,100,1000],
                "handler_counts":self.latency.each_ref().map(|n| n.load(Ordering::Relaxed)),
                "prometheus":self.metrics.render_prometheus_with_shield(&self.connections),
                "request_ip_drops":request_drops,
                "login_ip_drops":login_drops,
                "cooldown_drops":self.cooldown_drops.load(Ordering::Relaxed),
                "per_ip_conn_drops":self.per_ip_conn_drops.load(Ordering::Relaxed),
                "hygiene_drops":self.hygiene_drops.load(Ordering::Relaxed),
                "account_security":extra_telemetry,
            })
        );
    }
}

fn has_encoded_traversal_or_nul(path: &[u8]) -> bool {
    let mut i = 0;
    while i < path.len() {
        if path[i] == b'%' {
            let Some(pair) = path.get(i + 1..i + 3) else {
                return true;
            };
            if !pair.iter().all(u8::is_ascii_hexdigit) {
                return true;
            }
            let hi = (pair[0] as char).to_digit(16).unwrap_or(0) as u8;
            let lo = (pair[1] as char).to_digit(16).unwrap_or(0) as u8;
            let byte = (hi << 4) | lo;
            if byte == 0 || byte == b'\\' || byte == b'/' || byte == b'.' {
                return true;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_gate() -> Arc<Admission> {
        Arc::new(
            Admission::new(
                DeploymentMode::PrivateQa,
                &Default::default(),
                &[],
                RuntimeLimits {
                    max_connections: 64,
                    max_connections_per_ip: 2,
                    max_connections_per_subnet: 3,
                    abuse_strike_threshold: 8,
                    cooldown_ms: 5_000,
                    ..Default::default()
                },
            )
            .unwrap(),
        )
    }

    #[test]
    fn route_isolation_protects_login_logout_discovery_and_health_during_floods() {
        let gate = test_gate();
        let peer2 = "198.51.100.26".parse().unwrap();
        for _ in 0..12 {
            gate.request(peer2, RouteClass::Login).unwrap();
        }
        assert_eq!(
            gate.request(peer2, RouteClass::Login)
                .unwrap_err()
                .kind()
                .http_status(),
            429
        );
        gate.request(peer2, RouteClass::Logout).unwrap();
        gate.request(peer2, RouteClass::Discovery).unwrap();
        gate.request(peer2, RouteClass::Health).unwrap();
    }

    #[test]
    fn per_ip_and_subnet_connection_lease_and_cooldown_work() {
        let gate = test_gate();
        let ip1: IpAddr = "203.0.113.44".parse().unwrap();
        let ip2: IpAddr = "203.0.113.45".parse().unwrap();
        let l1 = gate.connect(ip1, 0).expect("conn 1");
        let l2 = gate.connect(ip1, 1).expect("conn 2");
        assert!(gate.connect(ip1, 2).is_none()); // per-IP cap = 2
        let l3 = gate.connect(ip2, 2).expect("conn 3 same /24");
        assert!(gate.connect(ip2, 3).is_none()); // per-subnet cap = 3!
        drop(l1);
        drop(l2);
        drop(l3);
        assert_eq!(gate.active_connections_for(ip1), 0);

        let abuser: IpAddr = "203.0.113.99".parse().unwrap();
        for _ in 0..8 {
            gate.record_strike(abuser);
        }
        assert!(gate.connect(abuser, 0).is_none());
    }

    #[test]
    fn request_hygiene_rejects_encoded_traversal_proxy_smuggling_and_poisoning() {
        let gate = test_gate();
        let bad_cases = [
            (
                Request::builder()
                    .method(Method::GET)
                    .uri("/cache/%2e%2e/secret")
                    .body(())
                    .unwrap(),
                StatusCode::BAD_REQUEST,
            ),
            (
                Request::builder()
                    .method(Method::GET)
                    .uri("/cache/file%00.png")
                    .body(())
                    .unwrap(),
                StatusCode::BAD_REQUEST,
            ),
            (
                Request::builder()
                    .method(Method::GET)
                    .uri("/cache/a%5cb")
                    .body(())
                    .unwrap(),
                StatusCode::BAD_REQUEST,
            ),
            (
                Request::builder()
                    .method(Method::CONNECT)
                    .uri("/healthz")
                    .body(())
                    .unwrap(),
                StatusCode::BAD_REQUEST,
            ),
            (
                Request::builder()
                    .method(Method::GET)
                    .uri("/healthz")
                    .header("proxy-authorization", "Basic dGVzdA==")
                    .body(())
                    .unwrap(),
                StatusCode::BAD_REQUEST,
            ),
            (
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/cache/{}", "a".repeat(1030)))
                    .body(())
                    .unwrap(),
                StatusCode::URI_TOO_LONG,
            ),
            (
                Request::builder()
                    .method(Method::GET)
                    .uri("/cache/test")
                    .header("x-original-url", "/player/logout")
                    .body(())
                    .unwrap(),
                StatusCode::BAD_REQUEST,
            ),
            (
                Request::builder()
                    .method(Method::POST)
                    .uri("/growtopia/server_data.php")
                    .header(header::CONTENT_LENGTH, "2")
                    .header(header::TRANSFER_ENCODING, "chunked")
                    .body(())
                    .unwrap(),
                StatusCode::BAD_REQUEST,
            ),
        ];
        for (req, expected) in bad_cases {
            assert_eq!(gate.validate_hygiene(&req), Err(expected));
        }
    }

    #[test]
    fn proxy_trust_is_explicit() {
        let peer = "127.0.0.1".parse().unwrap();
        let mut headers = hyper::HeaderMap::new();
        headers.insert("x-forwarded-for", "192.0.2.1, 192.0.2.2".parse().unwrap());
        let untrusted = Admission::new(
            DeploymentMode::Local,
            &Default::default(),
            &[],
            Default::default(),
        )
        .unwrap();
        assert_eq!(untrusted.client(peer, &headers), Some(peer));
        let gate = Admission::new(
            DeploymentMode::Local,
            &Default::default(),
            &[peer.to_string()],
            Default::default(),
        )
        .unwrap();
        assert_eq!(
            gate.client(peer, &headers).unwrap().to_string(),
            "192.0.2.2"
        );
        headers.append("x-forwarded-for", "192.0.2.3".parse().unwrap());
        assert_eq!(gate.client(peer, &headers), None);
        headers.clear();
        headers.insert("forwarded", "for=192.0.2.1".parse().unwrap());
        assert_eq!(gate.client(peer, &headers), None);
    }
}
