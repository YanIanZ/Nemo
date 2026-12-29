use comfort_core::{ComfortResult, ShieldConfig};
use comfort_security::proxy::TrustedProxyPolicy;
use comfort_security::{metrics::SentinelMetrics, shield::ShieldEngine};
use std::{
    net::IpAddr,
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

pub struct Admission {
    proxies: TrustedProxyPolicy,
    max_connections: usize,
    start: Instant,
    latency: [AtomicU64; 5],
    connections: ShieldEngine,
    requests: ShieldEngine,
    login: ShieldEngine,
    pub metrics: SentinelMetrics,
}

impl Admission {
    pub fn new(
        budget: &crate::config::LoginBudget,
        proxies: &[String],
        max_connections: usize,
    ) -> ComfortResult<Self> {
        let login = ShieldConfig {
            per_ip_rps: budget.rps,
            per_ip_burst: budget.burst,
            ..Default::default()
        };
        Ok(Self {
            proxies: TrustedProxyPolicy::from_cidr_strings(proxies)?,
            max_connections: max_connections.max(1),
            start: Instant::now(),
            latency: Default::default(),
            connections: ShieldEngine::new(Default::default(), 0),
            requests: ShieldEngine::new(Default::default(), 0),
            login: ShieldEngine::new(login, 0),
            metrics: SentinelMetrics::default(),
        })
    }

    pub fn client(&self, peer: IpAddr, headers: &hyper::HeaderMap) -> Option<IpAddr> {
        if !self.proxies.is_trusted(peer) {
            return self.proxies.checked_client_ip(peer, None, None);
        }
        // The configured ingress overwrites XFF. Do not trust a second header family.
        let mut values = headers.get_all("x-forwarded-for").iter();
        let xff = values.next().map(|v| v.to_str()).transpose().ok()?;
        if values.next().is_some() || headers.contains_key("forwarded") {
            return None;
        }
        self.proxies.checked_client_ip(peer, xff, None)
    }

    fn now(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    pub fn connect(&self, ip: IpAddr, active: usize) -> bool {
        match self.connections.check_connection_admission(
            ip,
            active,
            self.max_connections,
            self.now(),
        ) {
            Ok(()) => true,
            Err(e) => {
                self.metrics.record_error(e.kind());
                false
            }
        }
    }

    pub fn request(&self, ip: IpAddr, login: bool) -> ComfortResult<()> {
        self.metrics.inc_http_request();
        let now = self.now();
        self.requests.check_pre_auth(ip, 1, now)?;
        if login {
            self.login.check_pre_auth(ip, 1, now)?;
        }
        Ok(())
    }

    pub fn observe(&self, elapsed: std::time::Duration) {
        let bucket = [1, 10, 100, 1000]
            .partition_point(|ms| elapsed > std::time::Duration::from_millis(*ms));
        self.latency[bucket].fetch_add(1, Ordering::Relaxed);
    }

    pub fn report(&self, account_security: Option<serde_json::Value>) {
        println!(
            "{}",
            serde_json::json!({
                "event":"metrics",
                "handler_ms_bounds":[1,10,100,1000],
                "handler_counts":self.latency.each_ref().map(|n| n.load(Ordering::Relaxed)),
                "prometheus":self.metrics.render_prometheus_with_shield(&self.connections),
                "request_ip_drops":self.requests.snapshot().dropped_ip_rate,
                "login_ip_drops":self.login.snapshot().dropped_ip_rate,
                "account_security":account_security,
            })
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_burst_spares_discovery_and_refills() {
        let gate = Admission::new(&Default::default(), &[], 64).unwrap();
        let ip = "127.0.0.1".parse().unwrap();
        for _ in 0..12 {
            gate.request(ip, true).unwrap();
        }
        assert_eq!(
            gate.request(ip, true).unwrap_err().kind().http_status(),
            429
        );
        gate.request(ip, false).unwrap();
        gate.login.check_pre_auth(ip, 1, gate.now() + 1000).unwrap();
    }

    #[test]
    fn proxy_trust_is_explicit() {
        let peer = "127.0.0.1".parse().unwrap();
        let mut headers = hyper::HeaderMap::new();
        headers.insert("x-forwarded-for", "192.0.2.1, 192.0.2.2".parse().unwrap());
        assert_eq!(
            Admission::new(&Default::default(), &[], 64)
                .unwrap()
                .client(peer, &headers),
            Some(peer)
        );
        let gate = Admission::new(&Default::default(), &[peer.to_string()], 64).unwrap();
        assert_eq!(
            gate.client(peer, &headers).unwrap().to_string(),
            "192.0.2.2"
        );
        headers.append("x-forwarded-for", "192.0.2.3".parse().unwrap());
        assert_eq!(gate.client(peer, &headers), None);
        for value in ["invalid", "192.0.2.1, bad", "", "192.0.2.3,"] {
            headers.insert("x-forwarded-for", value.parse().unwrap());
            assert_eq!(gate.client(peer, &headers), None);
        }
        headers.clear();
        assert_eq!(gate.client(peer, &headers), Some(peer));
        headers.insert("forwarded", "for=192.0.2.1".parse().unwrap());
        assert_eq!(gate.client(peer, &headers), None);
        assert_eq!(
            Admission::new(&Default::default(), &[], 64)
                .unwrap()
                .client(peer, &headers),
            Some(peer)
        );
    }

    #[test]
    fn overload_recovers() {
        let gate = Admission::new(&Default::default(), &[], 64).unwrap();
        let ip = "::1".parse().unwrap();
        assert!(!gate.connect(ip, 60));
        assert!(gate.connect(ip, 0));
    }
}
