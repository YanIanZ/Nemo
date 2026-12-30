//! Validated gateway configuration, deployment profiles, session policies and read-only catalog settings.
use comfort_security::proxy::IpCidr;
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::NonZeroU16,
    path::{Path, PathBuf},
};

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Certificate {
    pub certificate: PathBuf,
    pub private_key: PathBuf,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeploymentMode {
    #[default]
    Local,
    #[serde(alias = "private_staging")]
    PrivateQa,
    WireguardQa,
    ReverseProxy,
    Cloudflare,
    DirectHttps,
}

impl DeploymentMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::PrivateQa => "private_qa",
            Self::WireguardQa => "wireguard_qa",
            Self::ReverseProxy => "reverse_proxy",
            Self::Cloudflare => "cloudflare",
            Self::DirectHttps => "direct_https",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RuntimeLimits {
    pub max_control_requests: usize,
    pub max_connections: usize,
    pub max_connections_per_ip: usize,
    pub max_connections_per_subnet: usize,
    pub max_concurrent_downloads: usize,
    pub max_downloads_per_connection: usize,
    pub handshake_timeout_ms: u64,
    pub request_timeout_ms: u64,
    pub connection_idle_secs: u64,
    pub http1_max_requests: usize,
    pub http2_max_streams: u32,
    pub max_headers: usize,
    pub max_header_bytes: usize,
    pub max_uri_bytes: usize,
    pub max_post_bytes: usize,
    pub abuse_strike_threshold: u32,
    pub cooldown_ms: u64,
}

impl Default for RuntimeLimits {
    fn default() -> Self {
        Self {
            max_control_requests: 1,
            max_connections: 64,
            max_connections_per_ip: 32,
            max_connections_per_subnet: 64,
            max_concurrent_downloads: 16,
            max_downloads_per_connection: 2,
            handshake_timeout_ms: 3_000,
            request_timeout_ms: 5_000,
            connection_idle_secs: 15,
            http1_max_requests: 16,
            http2_max_streams: 8,
            max_headers: 64,
            max_header_bytes: 8_192,
            max_uri_bytes: 1_024,
            max_post_bytes: 4_096,
            abuse_strike_threshold: 64,
            cooldown_ms: 10_000,
        }
    }
}

impl RuntimeLimits {
    pub fn valid(&self) -> bool {
        (1..=16).contains(&self.max_control_requests)
            && (1..=20_000).contains(&self.max_connections)
            && (1..=20_000).contains(&self.max_connections_per_ip)
            && self.max_connections_per_ip <= self.max_connections
            && (1..=20_000).contains(&self.max_connections_per_subnet)
            && (1..=1_024).contains(&self.max_concurrent_downloads)
            && (1..=32).contains(&self.max_downloads_per_connection)
            && self.max_downloads_per_connection <= self.max_concurrent_downloads
            && (250..=30_000).contains(&self.handshake_timeout_ms)
            && (500..=60_000).contains(&self.request_timeout_ms)
            && (1..=300).contains(&self.connection_idle_secs)
            && (1..=1_024).contains(&self.http1_max_requests)
            && (1..=256).contains(&self.http2_max_streams)
            && (8..=256).contains(&self.max_headers)
            && (1_024..=65_536).contains(&self.max_header_bytes)
            && (128..=4_096).contains(&self.max_uri_bytes)
            && (512..=65_536).contains(&self.max_post_bytes)
            && (8..=10_000).contains(&self.abuse_strike_threshold)
            && (1_000..=600_000).contains(&self.cooldown_ms)
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SessionPolicy {
    pub session_ttl_secs: u64,
    pub logout_ttl_secs: u64,
    pub recovery_notice: Option<String>,
}

impl Default for SessionPolicy {
    fn default() -> Self {
        Self {
            session_ttl_secs: 900,
            logout_ttl_secs: 86_400,
            recovery_notice: None,
        }
    }
}

impl SessionPolicy {
    pub fn valid(&self) -> bool {
        (60..=7_776_000).contains(&self.session_ttl_secs)
            && (300..=7_776_000).contains(&self.logout_ttl_secs)
            && self.logout_ttl_secs >= self.session_ttl_secs
            && self.recovery_notice.as_ref().is_none_or(|msg| {
                !msg.is_empty() && msg.len() <= 240 && !msg.chars().any(char::is_control)
            })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CatalogDistribution {
    #[default]
    Auto,
    ClientManaged,
    AuthorizedLocal,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CatalogPolicy {
    pub distribution: CatalogDistribution,
    pub expected_version: Option<u16>,
    pub expected_checksum: Option<u32>,
    pub expected_sha256: Option<String>,
    pub supported_client_version: Option<String>,
    pub require_compatible_for_ready: bool,
}

impl CatalogPolicy {
    pub fn valid(&self) -> bool {
        let sha_ok = self.expected_sha256.as_ref().is_none_or(|h| {
            h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        });
        let client_ok = self.supported_client_version.as_ref().is_none_or(|v| {
            !v.is_empty()
                && v.len() <= 32
                && v.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        });
        sha_ok && client_ok
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MaintenanceConfig {
    pub enabled: bool,
    pub block_auth: bool,
    pub message: Option<String>,
    pub retry_after_secs: u32,
}

impl Default for MaintenanceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            block_auth: false,
            message: None,
            retry_after_secs: 60,
        }
    }
}

impl MaintenanceConfig {
    pub fn valid(&self) -> bool {
        (5..=86_400).contains(&self.retry_after_secs)
            && self.message.as_ref().is_none_or(|m| {
                !m.is_empty()
                    && m.len() <= 256
                    && !m.contains('|')
                    && !m.chars().any(char::is_control)
            })
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StatusPageConfig {
    pub enabled: bool,
    pub service_name: String,
    pub support_hint: Option<String>,
}

impl Default for StatusPageConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            service_name: "Nemo HTTPS Gateway".to_owned(),
            support_hint: None,
        }
    }
}

impl StatusPageConfig {
    pub fn valid(&self) -> bool {
        (1..=64).contains(&self.service_name.len())
            && !self.service_name.chars().any(char::is_control)
            && self
                .support_hint
                .as_ref()
                .is_none_or(|s| !s.is_empty() && s.len() <= 160 && !s.chars().any(char::is_control))
    }
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub google_client_id: Option<String>,
    #[serde(default)]
    pub deployment_mode: DeploymentMode,
    #[serde(default)]
    pub allow_direct_public_https: bool,
    #[serde(default)]
    pub limits: RuntimeLimits,
    #[serde(default)]
    pub sessions: SessionPolicy,
    #[serde(default)]
    pub catalog: CatalogPolicy,
    #[serde(default)]
    pub maintenance: MaintenanceConfig,
    #[serde(default)]
    pub status_page: StatusPageConfig,
    #[serde(default = "default_true")]
    pub allow_tls12: bool,
    pub origin_pull_ca: Option<PathBuf>,
    #[serde(default)]
    pub turnstile: crate::providers::cloudflare::TurnstileConfig,
    #[serde(default)]
    pub security: crate::providers::SecurityProvidersConfig,
    #[serde(default)]
    pub login_budget: LoginBudget,
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    pub listen: SocketAddr,
    pub game: SocketAddr,
    #[serde(default)]
    pub discovery: crate::content::discovery::Profile,
    pub login_host: String,
    pub login_port: Option<NonZeroU16>,
    pub control_socket: Option<PathBuf>,
    #[cfg(feature = "custom-items")]
    pub registry_delta: Option<nemo::registry::DeltaPolicy>,
    #[cfg(feature = "custom-items")]
    pub registry: Option<nemo::registry::Source>,
    #[cfg(not(feature = "custom-items"))]
    pub registry_delta: Option<serde_json::Value>,
    #[cfg(not(feature = "custom-items"))]
    pub registry: Option<serde_json::Value>,
    pub items_dat: Option<PathBuf>,
    pub cache_origin: Option<Origin>,
    #[serde(default)]
    pub trace_auth: bool,
    #[serde(default)]
    pub cache: BTreeMap<String, PathBuf>,
    #[serde(default)]
    pub large_assets: BTreeMap<String, PathBuf>,
    #[serde(default)]
    pub sni: BTreeMap<String, Certificate>,
    pub certificate: PathBuf,
    pub private_key: PathBuf,
}

fn is_private_or_loopback(ip: IpAddr) -> bool {
    match comfort_security::proxy::canonicalize_ip(ip) {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
        IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

fn cidr_is_loopback_only(raw: &str) -> bool {
    let Ok(cidr) = IpCidr::parse(raw) else {
        return false;
    };
    match cidr {
        IpCidr::V4 { network, mask } => {
            mask >= 0xff00_0000 && (network & 0xff00_0000) == 0x7f00_0000
        }
        IpCidr::V6 { network, mask } => mask == u128::MAX && network == 1,
    }
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("deployment_mode", &self.deployment_mode)
            .field("listen", &self.listen)
            .field("login_host", &self.login_host)
            .finish_non_exhaustive()
    }
}

impl Config {
    pub fn authority(&self, bound_port: u16) -> String {
        let port = self.login_port.map_or(bound_port, |p| p.get());
        if port == 443 {
            self.login_host.clone()
        } else {
            format!("{}:{port}", self.login_host)
        }
    }

    pub fn load(path: &Path) -> io::Result<Self> {
        let mut bytes = Vec::new();
        File::open(path)?.take(16385).read_to_end(&mut bytes)?;
        if bytes.len() > 16384 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "configuration exceeds 16 KiB",
            ));
        }
        let config: Self = serde_json::from_slice(&bytes)?;
        // Mock transports use plaintext. Never route deployment secrets to them.
        for key in ["NEMO_QA_MOCK_PROXYCHECK", "NEMO_QA_MOCK_TURNSTILE"] {
            if let Some(value) = std::env::var_os(key) {
                let addr = value
                    .to_str()
                    .and_then(|s| s.parse::<std::net::SocketAddr>().ok());
                if config.deployment_mode != DeploymentMode::PrivateQa
                    || !addr
                        .is_some_and(|a| a.ip() == std::net::Ipv4Addr::LOCALHOST && a.port() > 0)
                    || config.security.proxycheck.api_key_env.is_some()
                    || (config.turnstile.enabled
                        && std::env::var("NEMO_TURNSTILE_SECRET_KEY").as_deref()
                            != Ok("1x0000000000000000000000000000000AA"))
                {
                    return Err(io::Error::other(
                        "provider mocks require private QA and test credentials",
                    ));
                }
            }
        }
        config.validate_with(
            std::env::var_os("KELP_LISTEN").as_deref(),
            std::env::var_os("KELP_TUNNEL").as_deref(),
            wireguard,
        )?;
        Ok(config)
    }

    pub fn validate_with(
        &self,
        kelp_listen: Option<&std::ffi::OsStr>,
        kelp_tunnel: Option<&std::ffi::OsStr>,
        verify_wg: impl FnOnce(&str) -> bool,
    ) -> io::Result<()> {
        let reject = || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid QA endpoint configuration",
            )
        };
        #[cfg(not(feature = "custom-items"))]
        if self.registry.is_some() || self.registry_delta.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "custom item distribution is disabled; use official read-only catalog compatibility",
            ));
        }
        if !self.limits.valid()
            || !self.sessions.valid()
            || !self.catalog.valid()
            || !self.maintenance.valid()
            || !self.status_page.valid()
            || (self.catalog.distribution == CatalogDistribution::AuthorizedLocal
                && self.items_dat.is_none())
            || (self.catalog.distribution == CatalogDistribution::ClientManaged
                && self.items_dat.is_some())
            || self.sni.len() > 128
            || !(1..=64).contains(&self.login_budget.rps)
            || !(1..=256).contains(&self.login_budget.burst)
            || self.trusted_proxies.len() > 64
            || self
                .trusted_proxies
                .iter()
                .any(|entry| IpCidr::parse(entry).is_err())
            || self
                .sni
                .keys()
                .any(|name| *name != name.to_ascii_lowercase())
            || self.listen.ip().is_unspecified()
            || self.login_host.len() > 253
            || self.login_host.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err(reject());
        }

        match self.deployment_mode {
            DeploymentMode::Local => {
                if !(1..=4).contains(&self.login_budget.rps)
                    || !(1..=12).contains(&self.login_budget.burst)
                    || self.trusted_proxies.len() > 8
                    || self
                        .trusted_proxies
                        .iter()
                        .any(|entry| !cidr_is_loopback_only(entry))
                    || !self.listen.ip().is_loopback()
                    || !game_allowed(self.game, kelp_listen, kelp_tunnel, verify_wg)
                {
                    return Err(reject());
                }
            }
            DeploymentMode::PrivateQa => {
                if !is_private_or_loopback(self.listen.ip())
                    || self.trusted_proxies.iter().any(|entry| {
                        matches!(
                            IpCidr::parse(entry),
                            Ok(IpCidr::V4 { mask: 0, .. } | IpCidr::V6 { mask: 0, .. })
                        )
                    })
                    || !private_game_allowed(self.game, kelp_listen)
                {
                    return Err(reject());
                }
            }
            DeploymentMode::WireguardQa => {
                if !is_private_or_loopback(self.listen.ip())
                    || kelp_tunnel.is_none()
                    || !game_allowed(self.game, kelp_listen, kelp_tunnel, verify_wg)
                {
                    return Err(reject());
                }
            }
            DeploymentMode::ReverseProxy | DeploymentMode::Cloudflare => {
                if self.trusted_proxies.is_empty()
                    || !is_private_or_loopback(self.listen.ip())
                    || self.trusted_proxies.iter().any(|entry| {
                        matches!(
                            IpCidr::parse(entry),
                            Ok(IpCidr::V4 { mask: 0, .. } | IpCidr::V6 { mask: 0, .. })
                        )
                    })
                    || !reverse_proxy_game_allowed(self.game, kelp_listen)
                {
                    return Err(reject());
                }
            }
            DeploymentMode::DirectHttps => {
                if !self.allow_direct_public_https
                    || !self.trusted_proxies.is_empty()
                    || self.login_host.eq_ignore_ascii_case("localhost")
                    || !reverse_proxy_game_allowed(self.game, kelp_listen)
                {
                    return Err(reject());
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Origin {
    pub address: SocketAddr,
    pub ca: Option<PathBuf>,
    pub host: Option<String>,
    pub prefix: Option<String>,
    pub max_bytes: Option<usize>,
    #[serde(default)]
    pub warm_keys: Vec<String>,
    pub keys: Vec<String>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginBudget {
    pub rps: u32,
    pub burst: u32,
}

impl Default for LoginBudget {
    fn default() -> Self {
        Self { rps: 4, burst: 12 }
    }
}

fn private_game_allowed(game: SocketAddr, listen: Option<&std::ffi::OsStr>) -> bool {
    let SocketAddr::V4(addr) = game else {
        return false;
    };
    addr.port() != 0
        && (addr.ip().is_loopback() || addr.ip().is_private())
        && listen.is_none_or(|v| v.to_str().and_then(|s| s.parse().ok()) == Some(game))
}

fn reverse_proxy_game_allowed(game: SocketAddr, listen: Option<&std::ffi::OsStr>) -> bool {
    let SocketAddr::V4(addr) = game else {
        return false;
    };
    addr.port() != 0
        && !addr.ip().is_unspecified()
        && !addr.ip().is_broadcast()
        && !addr.ip().is_multicast()
        && listen.is_none_or(|v| v.to_str().and_then(|s| s.parse().ok()) == Some(game))
}

fn game_allowed(
    game: SocketAddr,
    listen: Option<&std::ffi::OsStr>,
    tunnel: Option<&std::ffi::OsStr>,
    verify: impl FnOnce(&str) -> bool,
) -> bool {
    let SocketAddr::V4(addr) = game else {
        return false;
    };
    if addr.port() == 0
        || listen.is_some_and(|v| v.to_str().and_then(|s| s.parse().ok()) != Some(game))
    {
        return false;
    }
    if addr.ip().is_loopback() {
        return tunnel.is_none() && (listen.is_none() || *addr.ip() == Ipv4Addr::LOCALHOST);
    }
    let Some(name) = tunnel.and_then(|t| t.to_str()) else {
        return false;
    };
    listen.is_some()
        && addr.ip().is_private()
        && addr.port() >= 1024
        && (1..=15).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        && verify(name)
}

#[cfg(target_os = "linux")]
fn wireguard(name: &str) -> bool {
    std::fs::read_to_string(format!("/sys/class/net/{name}/uevent"))
        .is_ok_and(|text| text.lines().any(|line| line == "DEVTYPE=wireguard"))
}

#[cfg(target_os = "macos")]
fn wireguard(name: &str) -> bool {
    name.strip_prefix("utun")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        && std::fs::read_dir("/var/run/wireguard").is_ok_and(|entries| {
            entries
                .flatten()
                .filter_map(|e| {
                    (e.path().extension() == Some("name".as_ref()))
                        .then(|| std::fs::read_to_string(e.path()).ok())
                        .flatten()
                })
                .any(|real| real.trim() == name)
        })
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn wireguard(_: &str) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_json(extra: serde_json::Value) -> Config {
        let mut base = serde_json::json!({
            "listen": "127.0.0.1:8443",
            "game": "127.0.0.1:17091",
            "login_host": "localhost",
            "certificate": "/tmp/c.pem",
            "private_key": "/tmp/k.pem"
        });
        if let (Some(obj), Some(ext)) = (base.as_object_mut(), extra.as_object()) {
            for (k, v) in ext {
                obj.insert(k.clone(), v.clone());
            }
        }
        serde_json::from_value(base).unwrap()
    }

    #[test]
    fn forwarded_login_authority() {
        let cfg = minimal_json(serde_json::json!({"login_host": "qa.test"}));
        assert_eq!(cfg.authority(8443), "qa.test:8443");
        let port443 = minimal_json(serde_json::json!({"login_host": "qa.test", "login_port": 443}));
        assert_eq!(port443.authority(8443), "qa.test");
    }

    #[test]
    fn discovery_requires_matching_authenticated_endpoint() {
        let cfg = minimal_json(serde_json::json!({}));
        assert!(cfg.validate_with(None, None, |_| false).is_ok());
        assert!(cfg
            .validate_with(Some("127.0.0.1:9999".as_ref()), None, |_| false)
            .is_err());
        let wg = minimal_json(serde_json::json!({
            "deployment_mode": "wireguard_qa",
            "listen": "10.77.0.2:8443",
            "game": "10.77.0.2:17091"
        }));
        assert!(wg
            .validate_with(
                Some("10.77.0.2:17091".as_ref()),
                Some("utun3".as_ref()),
                |name| name == "utun3"
            )
            .is_ok());
    }

    #[test]
    fn environment_profiles_enforce_local_default_and_explicit_proxy_modes() {
        let bad_local = minimal_json(serde_json::json!({"listen": "10.0.0.5:8443"}));
        assert!(bad_local.validate_with(None, None, |_| false).is_err());

        let staging = minimal_json(serde_json::json!({
            "deployment_mode": "private_staging",
            "listen": "10.0.0.5:8443",
            "game": "10.0.0.5:17091"
        }));
        assert!(staging.validate_with(None, None, |_| false).is_ok());

        let cf_missing_proxies = minimal_json(serde_json::json!({
            "deployment_mode": "cloudflare",
            "listen": "10.0.0.5:8443"
        }));
        assert!(cf_missing_proxies
            .validate_with(None, None, |_| false)
            .is_err());

        let cf_valid = minimal_json(serde_json::json!({
            "deployment_mode": "cloudflare",
            "trusted_proxies": ["173.245.48.0/20"],
            "listen": "10.0.0.5:8443",
            "game": "203.0.113.10:17091"
        }));
        assert!(cf_valid.validate_with(None, None, |_| false).is_ok());

        let direct_unconfirmed = minimal_json(serde_json::json!({
            "deployment_mode": "direct_https",
            "listen": "203.0.113.10:443",
            "login_host": "auth.kelp.example"
        }));
        assert!(direct_unconfirmed
            .validate_with(None, None, |_| false)
            .is_err());

        let direct_valid = minimal_json(serde_json::json!({
            "deployment_mode": "direct_https",
            "allow_direct_public_https": true,
            "listen": "203.0.113.10:443",
            "game": "203.0.113.10:17091",
            "login_host": "auth.kelp.example"
        }));
        assert!(direct_valid.validate_with(None, None, |_| false).is_ok());
    }

    #[cfg(not(feature = "custom-items"))]
    #[test]
    fn custom_items_are_rejected_in_default_builds() {
        let cfg = minimal_json(serde_json::json!({
            "registry": {"root": "/tmp/r", "public_key": "00", "release": "11"}
        }));
        assert!(cfg.validate_with(None, None, |_| false).is_err());
    }
}
