//! Single-use Kelp game ticket envelope, 2-minute TTL accounting and redacted serialization.
//! Kelp remains authoritative for cryptographic ticket redemption and one-time consumption on UDP logon.
use std::{
    collections::VecDeque,
    fmt,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Mutex,
    },
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

pub const TICKET_TTL: Duration = Duration::from_secs(120);
const TRACKED_ISSUANCES: usize = 2048;

pub struct LoginResult {
    pub ticket: Zeroizing<String>,
    pub refresh: Option<Zeroizing<String>>,
}

impl fmt::Debug for LoginResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginResult")
            .field("ticket", &"[REDACTED]")
            .field("has_refresh", &self.refresh.is_some())
            .finish()
    }
}

impl LoginResult {
    pub fn body(&self) -> String {
        serde_json::json!({
            "status": "success",
            "message": "Account validated.",
            "token": &*self.ticket,
            "url": "",
            "accountType": "growtopia",
            "accountAge": 2
        })
        .to_string()
    }
}

/// Secret-free issuance timestamp tracker measuring active vs 2-minute-expired ticket windows
/// without retaining any raw ticket characters in gateway memory.
#[derive(Default)]
pub struct TicketTracker {
    issued_total: AtomicU64,
    expired_windows: AtomicU64,
    invalid_frames: AtomicU64,
    windows: Mutex<VecDeque<Instant>>,
}

impl TicketTracker {
    pub fn record_issued(&self) {
        self.issued_total.fetch_add(1, Relaxed);
        let now = Instant::now();
        if let Ok(mut q) = self.windows.lock() {
            Self::drain_expired(&mut q, now, &self.expired_windows);
            if q.len() >= TRACKED_ISSUANCES {
                q.pop_front();
            }
            q.push_back(now);
        }
    }

    pub fn record_invalid_frame(&self) {
        self.invalid_frames.fetch_add(1, Relaxed);
    }

    pub fn sweep_expired(&self) {
        if let Ok(mut q) = self.windows.lock() {
            Self::drain_expired(&mut q, Instant::now(), &self.expired_windows);
        }
    }

    fn drain_expired(q: &mut VecDeque<Instant>, now: Instant, expired: &AtomicU64) {
        let mut count = 0u64;
        while q
            .front()
            .is_some_and(|ts| now.saturating_duration_since(*ts) >= TICKET_TTL)
        {
            q.pop_front();
            count += 1;
        }
        if count > 0 {
            expired.fetch_add(count, Relaxed);
        }
    }

    pub fn snapshot(&self) -> serde_json::Value {
        self.sweep_expired();
        let active_window = self.windows.lock().map_or(0, |q| q.len());
        serde_json::json!({
            "issued_total": self.issued_total.load(Relaxed),
            "active_2m_window": active_window,
            "expired_2m_windows": self.expired_windows.load(Relaxed),
            "invalid_control_frames": self.invalid_frames.load(Relaxed),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ticket_debug_redacts_secret_and_tracker_sweeps_expiry() {
        let res = LoginResult {
            ticket: Zeroizing::new("secret-ticket-token".into()),
            refresh: Some(Zeroizing::new("refresh-secret".into())),
        };
        let dbg = format!("{res:?}");
        assert!(!dbg.contains("secret-ticket-token") && !dbg.contains("refresh-secret"));
        let tracker = TicketTracker::default();
        tracker.record_issued();
        assert_eq!(tracker.snapshot()["issued_total"], 1);
        assert_eq!(tracker.snapshot()["active_2m_window"], 1);
        tracker.windows.lock().unwrap()[0] -= TICKET_TTL;
        assert_eq!(tracker.snapshot()["active_2m_window"], 0);
        assert_eq!(tracker.snapshot()["expired_2m_windows"], 1);
    }
}
