//! Structured low-cardinality runtime observability: TLS handshake, auth outcomes,
//! TTFB, memory/CPU usage (`getrusage`) and service error counters.
pub mod pulse;
pub mod status;

use crate::accounts::RefusalKind;
use std::{
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    time::{Duration, Instant},
};

pub struct RuntimeTelemetry {
    started: Instant,
    tls_handshakes_ok: AtomicU64,
    tls_handshakes_failed: AtomicU64,
    tls_handshake_us_sum: AtomicU64,
    tls_handshake_us_max: AtomicU64,
    auth_login_ok: AtomicU64,
    auth_register_ok: AtomicU64,
    auth_refresh_ok: AtomicU64,
    auth_failed_wrong_password: AtomicU64,
    auth_failed_unknown_account: AtomicU64,
    auth_failed_other: AtomicU64,
    auth_latency_us_sum: AtomicU64,
    cache_ttfb_us_sum: AtomicU64,
    cache_ttfb_samples: AtomicU64,
    service_errors_5xx: AtomicU64,
    active_tasks: AtomicU64,
}

impl Default for RuntimeTelemetry {
    fn default() -> Self {
        Self::new()
    }
}

impl RuntimeTelemetry {
    pub fn new() -> Self {
        Self {
            started: Instant::now(),
            tls_handshakes_ok: AtomicU64::new(0),
            tls_handshakes_failed: AtomicU64::new(0),
            tls_handshake_us_sum: AtomicU64::new(0),
            tls_handshake_us_max: AtomicU64::new(0),
            auth_login_ok: AtomicU64::new(0),
            auth_register_ok: AtomicU64::new(0),
            auth_refresh_ok: AtomicU64::new(0),
            auth_failed_wrong_password: AtomicU64::new(0),
            auth_failed_unknown_account: AtomicU64::new(0),
            auth_failed_other: AtomicU64::new(0),
            auth_latency_us_sum: AtomicU64::new(0),
            cache_ttfb_us_sum: AtomicU64::new(0),
            cache_ttfb_samples: AtomicU64::new(0),
            service_errors_5xx: AtomicU64::new(0),
            active_tasks: AtomicU64::new(0),
        }
    }

    pub fn uptime_secs(&self) -> u64 {
        self.started.elapsed().as_secs()
    }

    pub fn set_active_tasks(&self, count: usize) {
        self.active_tasks.store(count as u64, Relaxed);
    }

    pub fn active_tasks(&self) -> u64 {
        self.active_tasks.load(Relaxed)
    }

    pub fn record_tls_handshake(&self, ok: bool, elapsed: Duration) {
        if ok {
            let us = elapsed.as_micros() as u64;
            self.tls_handshakes_ok.fetch_add(1, Relaxed);
            self.tls_handshake_us_sum.fetch_add(us, Relaxed);
            self.tls_handshake_us_max.fetch_max(us, Relaxed);
        } else {
            self.tls_handshakes_failed.fetch_add(1, Relaxed);
        }
    }

    pub fn record_auth_success(&self, register: bool, refresh: bool, elapsed: Duration) {
        self.auth_latency_us_sum
            .fetch_add(elapsed.as_micros() as u64, Relaxed);
        if refresh {
            self.auth_refresh_ok.fetch_add(1, Relaxed);
        } else if register {
            self.auth_register_ok.fetch_add(1, Relaxed);
        } else {
            self.auth_login_ok.fetch_add(1, Relaxed);
        }
    }

    pub fn record_auth_failure(&self, kind: Option<RefusalKind>, elapsed: Duration) {
        self.auth_latency_us_sum
            .fetch_add(elapsed.as_micros() as u64, Relaxed);
        match kind {
            Some(RefusalKind::WrongPassword) => {
                self.auth_failed_wrong_password.fetch_add(1, Relaxed);
            }
            Some(RefusalKind::UnknownAccount) => {
                self.auth_failed_unknown_account.fetch_add(1, Relaxed);
            }
            _ => {
                self.auth_failed_other.fetch_add(1, Relaxed);
            }
        }
    }

    pub fn record_cache_ttfb(&self, elapsed: Duration) {
        self.cache_ttfb_us_sum
            .fetch_add(elapsed.as_micros() as u64, Relaxed);
        self.cache_ttfb_samples.fetch_add(1, Relaxed);
    }

    pub fn record_5xx(&self) {
        self.service_errors_5xx.fetch_add(1, Relaxed);
    }

    pub fn snapshot(&self, rate_limited: u64) -> serde_json::Value {
        let hs_ok = self.tls_handshakes_ok.load(Relaxed);
        let hs_mean_us = self
            .tls_handshake_us_sum
            .load(Relaxed)
            .checked_div(hs_ok)
            .unwrap_or(0);
        let auth_total = self.auth_login_ok.load(Relaxed)
            + self.auth_register_ok.load(Relaxed)
            + self.auth_refresh_ok.load(Relaxed)
            + self.auth_failed_wrong_password.load(Relaxed)
            + self.auth_failed_unknown_account.load(Relaxed)
            + self.auth_failed_other.load(Relaxed);
        let auth_mean_us = self
            .auth_latency_us_sum
            .load(Relaxed)
            .checked_div(auth_total)
            .unwrap_or(0);
        let ttfb_n = self.cache_ttfb_samples.load(Relaxed);
        let ttfb_mean_us = self
            .cache_ttfb_us_sum
            .load(Relaxed)
            .checked_div(ttfb_n)
            .unwrap_or(0);
        let (user_cpu_us, sys_cpu_us, max_rss_bytes) = sample_process_rusage();
        serde_json::json!({
            "uptime_secs": self.uptime_secs(),
            "pending_connection_tasks": self.active_tasks.load(Relaxed),
            "tls_handshake": {
                "succeeded": hs_ok,
                "failed": self.tls_handshakes_failed.load(Relaxed),
                "mean_us": hs_mean_us,
                "max_us": self.tls_handshake_us_max.load(Relaxed),
            },
            "authentication": {
                "login_ok": self.auth_login_ok.load(Relaxed),
                "register_ok": self.auth_register_ok.load(Relaxed),
                "refresh_ok": self.auth_refresh_ok.load(Relaxed),
                "failed_wrong_password": self.auth_failed_wrong_password.load(Relaxed),
                "failed_unknown_account": self.auth_failed_unknown_account.load(Relaxed),
                "failed_other": self.auth_failed_other.load(Relaxed),
                "mean_latency_us": auth_mean_us,
            },
            "downloads": {
                "selected_bytes": pulse::selected_bytes_total(),
                "ttfb_samples": ttfb_n,
                "ttfb_mean_us": ttfb_mean_us,
            },
            "process": {
                "user_cpu_us": user_cpu_us,
                "sys_cpu_us": sys_cpu_us,
                "peak_rss_bytes": max_rss_bytes,
                "rate_limited_total": rate_limited,
                "service_errors_5xx": self.service_errors_5xx.load(Relaxed),
            }
        })
    }
}

#[cfg(unix)]
fn sample_process_rusage() -> (u64, u64, u64) {
    #[repr(C)]
    struct Timeval {
        tv_sec: i64,
        tv_usec: i64,
    }
    #[repr(C)]
    struct Rusage {
        ru_utime: Timeval,
        ru_stime: Timeval,
        ru_maxrss: isize,
        _rest: [isize; 13],
    }
    extern "C" {
        fn getrusage(who: i32, usage: *mut Rusage) -> i32;
    }
    let mut u = std::mem::MaybeUninit::<Rusage>::zeroed();
    // SAFETY: RUSAGE_SELF == 0 on all POSIX platforms; u points to valid writable stack storage.
    let rc = unsafe { getrusage(0, u.as_mut_ptr()) };
    if rc != 0 {
        return (0, 0, 0);
    }
    let u = unsafe { u.assume_init() };
    let user_us = (u.ru_utime.tv_sec.max(0) as u64)
        .saturating_mul(1_000_000)
        .saturating_add(u.ru_utime.tv_usec.max(0) as u64);
    let sys_us = (u.ru_stime.tv_sec.max(0) as u64)
        .saturating_mul(1_000_000)
        .saturating_add(u.ru_stime.tv_usec.max(0) as u64);
    #[cfg(target_os = "macos")]
    let rss_bytes = u.ru_maxrss.max(0) as u64;
    #[cfg(not(target_os = "macos"))]
    let rss_bytes = (u.ru_maxrss.max(0) as u64).saturating_mul(1024);
    (user_us, sys_us, rss_bytes)
}

#[cfg(not(unix))]
fn sample_process_rusage() -> (u64, u64, u64) {
    (0, 0, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telemetry_tracks_tls_auth_and_process_rusage_without_secrets() {
        let t = RuntimeTelemetry::new();
        t.record_tls_handshake(true, Duration::from_micros(1200));
        t.record_auth_success(true, false, Duration::from_millis(25));
        t.record_auth_failure(Some(RefusalKind::WrongPassword), Duration::from_millis(20));
        t.record_auth_failure(Some(RefusalKind::UnknownAccount), Duration::from_millis(2));
        t.record_cache_ttfb(Duration::from_micros(150));
        let snap = t.snapshot(3);
        assert_eq!(snap["tls_handshake"]["succeeded"], 1);
        assert_eq!(snap["authentication"]["register_ok"], 1);
        assert_eq!(snap["authentication"]["failed_wrong_password"], 1);
        assert_eq!(snap["authentication"]["failed_unknown_account"], 1);
        assert_eq!(snap["process"]["rate_limited_total"], 3);
    }
}
