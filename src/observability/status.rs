//! Opt-in 1-second cached redacted gateway status endpoint (`GET /api/status` & `GET /`).
//! Never exposes client IPs, subnets, TLS fingerprints, account identifiers or filesystem paths.
use crate::{
    authentication::ui, configuration::StatusPageConfig, content::catalog::CatalogStatus,
    maintenance::MaintenanceSnapshot, routing::reply,
};
use http_body_util::Full;
use hyper::{body::Bytes, header, Response, StatusCode};
use std::{
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub struct StatusInput<'a> {
    pub cfg: &'a StatusPageConfig,
    pub gateway_ready: bool,
    pub kelp_ready: bool,
    pub maintenance: &'a MaintenanceSnapshot,
    pub catalog_status: CatalogStatus,
    pub catalog_distribution: &'static str,
    pub active_connections: u64,
    pub total_requests: u64,
    pub uptime_secs: u64,
}

pub struct StatusCache {
    cached: Mutex<Option<(Instant, Bytes)>>,
}

impl Default for StatusCache {
    fn default() -> Self {
        Self {
            cached: Mutex::new(None),
        }
    }
}

impl StatusCache {
    pub fn json_response(&self, input: &StatusInput<'_>, head: bool) -> Response<Full<Bytes>> {
        let now = Instant::now();
        let payload = 'cached: {
            if let Ok(guard) = self.cached.lock() {
                if let Some((until, ref bytes)) = *guard {
                    if now < until {
                        break 'cached bytes.clone();
                    }
                }
            }
            let generated_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let state_label = if !input.gateway_ready {
                "draining"
            } else if input.maintenance.active {
                "maintenance"
            } else if !input.kelp_ready {
                "degraded"
            } else {
                "operational"
            };
            let avg_rps = if input.uptime_secs > 0 {
                ((input.total_requests as f64 / input.uptime_secs as f64) * 100.0).round() / 100.0
            } else {
                0.0
            };
            let doc = serde_json::json!({
                "schema": 1,
                "service": input.cfg.service_name,
                "version": env!("CARGO_PKG_VERSION"),
                "generated_at": generated_unix,
                "state": state_label,
                "kelp_auth_ready": input.kelp_ready,
                "maintenance": {
                    "active": input.maintenance.active,
                    "auth_restricted": input.maintenance.block_auth,
                    "message": input.maintenance.active.then_some(input.maintenance.message.as_str()),
                },
                "catalog": {
                    "status": input.catalog_status.as_str(),
                    "distribution": input.catalog_distribution,
                },
                "traffic": {
                    "active_connections": input.active_connections,
                    "uptime_secs": input.uptime_secs,
                    "average_rps": avg_rps,
                }
            });
            let bytes = Bytes::from(doc.to_string());
            if let Ok(mut guard) = self.cached.lock() {
                *guard = Some((now + Duration::from_secs(1), bytes.clone()));
            }
            bytes
        };

        let len = payload.len();
        let body = if head { Bytes::new() } else { payload };
        let mut resp = reply(StatusCode::OK, body);
        let out = resp.headers_mut();
        out.insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("application/json; charset=utf-8"),
        );
        out.insert(header::CONTENT_LENGTH, header::HeaderValue::from(len));
        out.insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("public, max-age=1"),
        );
        resp
    }

    pub fn html_response(&self, input: &StatusInput<'_>, head: bool) -> Response<Full<Bytes>> {
        ui::render_status_page(input, head)
    }
}
