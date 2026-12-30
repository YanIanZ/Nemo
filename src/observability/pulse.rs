//! Process-local HTTP route timing (Pulse schema 1).
use hyper::StatusCode;
use std::{
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    time::{Duration, Instant},
};

const BOUNDS_US: [u64; 13] = [
    10, 50, 100, 250, 500, 1_000, 5_000, 10_000, 50_000, 100_000, 500_000, 1_000_000, 5_000_000,
];

#[derive(Default)]
struct Route {
    bins: [AtomicU64; BOUNDS_US.len() + 1],
    sum_us: AtomicU64,
    cancelled: AtomicU64,
    errors_4xx: AtomicU64,
    errors_5xx: AtomicU64,
}

impl Route {
    fn start(&'static self) -> Timer {
        Timer {
            route: self,
            started: Instant::now(),
            complete: false,
        }
    }

    fn observe(&self, elapsed: Duration, status: StatusCode) {
        let index = BOUNDS_US.partition_point(|&upper| elapsed > Duration::from_micros(upper));
        self.bins[index].fetch_add(1, Relaxed);
        self.sum_us.fetch_add(elapsed.as_micros() as u64, Relaxed);
        if status.is_client_error() {
            self.errors_4xx.fetch_add(1, Relaxed);
        } else if status.is_server_error() {
            self.errors_5xx.fetch_add(1, Relaxed);
        }
    }

    fn snapshot(&self) -> serde_json::Value {
        let bins = self.bins.each_ref().map(|value| value.load(Relaxed));
        serde_json::json!({
            "bins": bins, "responses": bins.iter().sum::<u64>(),
            "sum_us": self.sum_us.load(Relaxed),
            "cancelled": self.cancelled.load(Relaxed),
            "http_4xx": self.errors_4xx.load(Relaxed),
            "http_5xx": self.errors_5xx.load(Relaxed),
        })
    }
}

#[derive(Default)]
struct Pulse {
    health: Route,
    discovery: Route,
    dashboard: Route,
    login: Route,
    refresh: Route,
    logout: Route,
    cache: Route,
    other: Route,
    full: AtomicU64,
    partial: AtomicU64,
    not_modified: AtomicU64,
    missing: AtomicU64,
    unsatisfiable: AtomicU64,
    rate_limited: AtomicU64,
    unavailable: AtomicU64,
    cache_other: AtomicU64,
    selected_bytes: AtomicU64,
}

static PULSE: std::sync::LazyLock<Pulse> = std::sync::LazyLock::new(Pulse::default);

pub(crate) struct Timer {
    route: &'static Route,
    started: Instant,
    complete: bool,
}

pub(crate) fn start(path: &str) -> Timer {
    let route = match path {
        "/healthz" | "/readyz" => &PULSE.health,
        "/growtopia/server_data.php" => &PULSE.discovery,
        "/player/login/dashboard" => &PULSE.dashboard,
        "/player/growid/login/validate" => &PULSE.login,
        "/player/growid/checktoken" | "/player/growid/validate/checktoken" => &PULSE.refresh,
        "/player/logout" => &PULSE.logout,
        _ if path.starts_with("/cache/") => &PULSE.cache,
        _ => &PULSE.other,
    };
    route.start()
}

impl Timer {
    pub(crate) fn finish(mut self, status: StatusCode, bytes: u64) {
        self.complete = true;
        self.route.observe(self.started.elapsed(), status);
        if std::ptr::eq(self.route, &PULSE.cache) {
            let counter = match status {
                StatusCode::OK => &PULSE.full,
                StatusCode::PARTIAL_CONTENT => &PULSE.partial,
                StatusCode::NOT_MODIFIED => &PULSE.not_modified,
                StatusCode::NOT_FOUND => &PULSE.missing,
                StatusCode::RANGE_NOT_SATISFIABLE => &PULSE.unsatisfiable,
                StatusCode::TOO_MANY_REQUESTS => &PULSE.rate_limited,
                StatusCode::SERVICE_UNAVAILABLE => &PULSE.unavailable,
                _ => &PULSE.cache_other,
            };
            counter.fetch_add(1, Relaxed);
            if matches!(status, StatusCode::OK | StatusCode::PARTIAL_CONTENT) {
                PULSE.selected_bytes.fetch_add(bytes, Relaxed);
            }
        }
    }
}

impl Drop for Timer {
    fn drop(&mut self) {
        if !self.complete {
            self.route.cancelled.fetch_add(1, Relaxed);
        }
    }
}

pub(crate) fn selected_bytes_total() -> u64 {
    PULSE.selected_bytes.load(Relaxed)
}

pub(crate) fn report() {
    let pulse = &*PULSE;
    let snapshot = serde_json::json!({
        "event": "pulse", "schema": 1, "bounds_us": BOUNDS_US,
        "routes": {
            "health": pulse.health.snapshot(), "discovery": pulse.discovery.snapshot(),
            "dashboard": pulse.dashboard.snapshot(), "login": pulse.login.snapshot(),
            "refresh": pulse.refresh.snapshot(), "logout": pulse.logout.snapshot(),
            "cache": pulse.cache.snapshot(), "other": pulse.other.snapshot(),
        },
        "cache": {
            "full": pulse.full.load(Relaxed), "partial": pulse.partial.load(Relaxed),
            "not_modified": pulse.not_modified.load(Relaxed), "missing": pulse.missing.load(Relaxed),
            "unsatisfiable": pulse.unsatisfiable.load(Relaxed), "other": pulse.cache_other.load(Relaxed),
            "rate_limited": pulse.rate_limited.load(Relaxed),
            "unavailable": pulse.unavailable.load(Relaxed),
            "selected_bytes": pulse.selected_bytes.load(Relaxed),
        }
    });
    println!("{snapshot}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_boundaries_and_overflow() {
        let route = Route::default();
        for bound in BOUNDS_US {
            route.observe(Duration::from_micros(bound), StatusCode::OK);
        }
        route.observe(Duration::from_secs(6), StatusCode::GATEWAY_TIMEOUT);
        let snapshot = route.snapshot();
        assert!(snapshot["bins"].as_array().unwrap().iter().all(|n| n == 1));
        assert_eq!(snapshot["http_5xx"], 1);
        assert_eq!(
            snapshot["sum_us"],
            BOUNDS_US.iter().sum::<u64>() + 6_000_000
        );
    }

    #[test]
    fn cancellation_does_not_invent_a_response() {
        let route = Box::leak(Box::new(Route::default()));
        drop(route.start());
        assert_eq!(route.snapshot()["cancelled"], 1);
        assert_eq!(route.snapshot()["responses"], 0);
    }
}
