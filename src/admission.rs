use comfort_core::{ComfortResult, ShieldConfig};
use comfort_security::{metrics::SentinelMetrics, shield::ShieldEngine};
use std::{
    net::IpAddr,
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

pub struct Admission {
    start: Instant,
    latency: [AtomicU64; 5],
    connections: ShieldEngine,
    requests: ShieldEngine,
    login: ShieldEngine,
    pub metrics: SentinelMetrics,
}

impl Admission {
    pub fn new() -> Self {
        let login = ShieldConfig {
            per_ip_rps: 4,
            per_ip_burst: 12,
            ..Default::default()
        };
        Self {
            start: Instant::now(),
            latency: Default::default(),
            connections: ShieldEngine::new(Default::default(), 0),
            requests: ShieldEngine::new(Default::default(), 0),
            login: ShieldEngine::new(login, 0),
            metrics: SentinelMetrics::default(),
        }
    }

    fn now(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    pub fn connect(&self, ip: IpAddr, active: usize) -> bool {
        match self.connections.check_connection_admission(
            ip,
            active,
            super::CONNECTIONS,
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

    pub fn report(&self) {
        println!(
            "{}",
            serde_json::json!({
                "event":"metrics",
                "handler_ms_bounds":[1,10,100,1000],
                "handler_counts":self.latency.each_ref().map(|n| n.load(Ordering::Relaxed)),
                "prometheus":self.metrics.render_prometheus_with_shield(&self.connections),
                "request_ip_drops":self.requests.snapshot().dropped_ip_rate,
                "login_ip_drops":self.login.snapshot().dropped_ip_rate,
            })
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_burst_spares_discovery_and_refills() {
        let gate = Admission::new();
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
    fn overload_recovers() {
        let gate = Admission::new();
        let ip = "::1".parse().unwrap();
        assert!(!gate.connect(ip, 60));
        assert!(gate.connect(ip, 0));
    }
}
