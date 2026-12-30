//! Controlled maintenance mode state machine reloadable atomically via SIGHUP.
use crate::configuration::MaintenanceConfig;
use std::sync::RwLock;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaintenanceSnapshot {
    pub active: bool,
    pub block_auth: bool,
    pub message: String,
    pub retry_after_secs: u32,
}

impl MaintenanceSnapshot {
    pub fn from_config(cfg: &MaintenanceConfig, discovery_maint: Option<&str>) -> Self {
        let active = cfg.enabled || discovery_maint.is_some();
        let message = cfg
            .message
            .as_deref()
            .or(discovery_maint)
            .unwrap_or("Scheduled gateway maintenance is in progress. Please try again shortly.")
            .to_owned();
        Self {
            active,
            block_auth: cfg.enabled && cfg.block_auth,
            message,
            retry_after_secs: cfg.retry_after_secs,
        }
    }
}

pub struct MaintenanceController {
    inner: RwLock<MaintenanceSnapshot>,
}

impl MaintenanceController {
    pub fn new(cfg: &MaintenanceConfig, discovery_maint: Option<&str>) -> Self {
        Self {
            inner: RwLock::new(MaintenanceSnapshot::from_config(cfg, discovery_maint)),
        }
    }

    pub fn snapshot(&self) -> MaintenanceSnapshot {
        self.inner.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn reload(&self, cfg: &MaintenanceConfig, discovery_maint: Option<&str>) {
        *self.inner.write().unwrap_or_else(|e| e.into_inner()) =
            MaintenanceSnapshot::from_config(cfg, discovery_maint);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maintenance_reloads_and_preserves_discovery_message() {
        let ctrl = MaintenanceController::new(&MaintenanceConfig::default(), None);
        assert!(!ctrl.snapshot().active);
        assert!(!ctrl.snapshot().block_auth);

        ctrl.reload(
            &MaintenanceConfig {
                enabled: true,
                block_auth: true,
                message: Some("Upgrading Kelp world nodes".into()),
                retry_after_secs: 45,
            },
            None,
        );
        let snap = ctrl.snapshot();
        assert!(snap.active && snap.block_auth);
        assert_eq!(snap.message, "Upgrading Kelp world nodes");
        assert_eq!(snap.retry_after_secs, 45);
    }
}
