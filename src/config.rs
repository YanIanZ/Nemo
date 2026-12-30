use comfort_security::proxy::IpCidr;
use serde::Deserialize;
use std::{
    fs::File,
    io::{self, Read},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};

#[derive(Deserialize)]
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
    PrivateQa,
    WireguardQa,
    ReverseProxy,
    Cloudflare,
}

impl DeploymentMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::PrivateQa => "private_qa",
            Self::WireguardQa => "wireguard_qa",
            Self::ReverseProxy => "reverse_proxy",
            Self::Cloudflare => "cloudflare",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RuntimeLimits {
    pub max_connections: usize,
    pub max_connections_per_ip: usize,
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
            max_connections: 64,
            max_connections_per_ip: 32,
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
        (1..=10_000).contains(&self.max_connections)
            && (1..=10_000).contains(&self.max_connections_per_ip)
            && self.max_connections_per_ip <= self.max_connections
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

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub deployment_mode: DeploymentMode,
    #[serde(default)]
    pub limits: RuntimeLimits,
    #[serde(default = "default_true")]
    pub allow_tls12: bool,
    pub origin_pull_ca: Option<PathBuf>,
    #[serde(default)]
    pub turnstile: crate::cloudflare::TurnstileConfig,
    #[serde(default)]
    pub security: crate::intelligence::SecurityProvidersConfig,
    #[serde(default)]
    pub login_budget: LoginBudget,
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    pub listen: SocketAddr,
    pub game: SocketAddr,
    #[serde(default)]
    pub discovery: crate::discovery::Profile,
    pub login_host: String,
    pub login_port: Option<std::num::NonZeroU16>,
    pub control_socket: Option<PathBuf>,
    pub registry_delta: Option<nemo::registry::DeltaPolicy>,
    pub registry: Option<nemo::registry::Source>,
    pub items_dat: Option<PathBuf>,
    pub cache_origin: Option<Origin>,
    #[serde(default)]
    pub trace_auth: bool,
    #[serde(default)]
    pub cache: std::collections::BTreeMap<String, PathBuf>,
    #[serde(default)]
    pub large_assets: std::collections::BTreeMap<String, PathBuf>,
    #[serde(default)]
    pub sni: std::collections::BTreeMap<String, Certificate>,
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
        if !self.limits.valid()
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

        // Keep local-only networking as the strict default; never expose listeners publicly by accident.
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
        }
        Ok(())
    }
}

#[derive(Deserialize)]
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

#[derive(Deserialize)]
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

// Discovery never overrides the operator's game address. Kelp verifies
// address ownership and binds ingress to the authenticated interface.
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
        return tunnel.is_none()
            && (listen.is_none() || *addr.ip() == std::net::Ipv4Addr::LOCALHOST);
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
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        && verify(name)
}

fn wireguard(name: &str) -> bool {
    cfg!(target_os = "linux")
        && std::fs::read_to_string(format!("/sys/class/net/{name}/uevent"))
            .is_ok_and(|v| v.lines().any(|l| l == "DEVTYPE=wireguard"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwarded_login_authority() {
        let mut config: Config = serde_json::from_str(r#"{"listen":"127.0.0.1:8446","game":"127.0.0.1:1","certificate":"file","private_key":"key","login_host":"localhost","login_port":443}"#).unwrap();
        assert_eq!(config.authority(8446), "localhost");
        config.login_port = None;
        assert_eq!(config.authority(8446), "localhost:8446");
        assert_eq!(config.deployment_mode, DeploymentMode::Local);
    }

    #[test]
    fn discovery_requires_matching_authenticated_endpoint() {
        let game = "10.8.0.1:17091";
        let check = |address: &str, listen: &str, tunnel: &str, verified: bool| {
            game_allowed(
                address.parse().unwrap(),
                Some(listen.as_ref()),
                Some(tunnel.as_ref()),
                |_| verified,
            )
        };
        assert!(check(game, game, "wg0", true));
        assert!(!check(game, game, "wg0", false));
        assert!(!check(game, game, "../wg", true));
        assert!(!check(game, "10.8.0.2:17091", "wg0", true));
        for bad in [
            "0.0.0.0:17091",
            "192.0.2.1:17091",
            "10.8.0.1:0",
            "[::]:17091",
        ] {
            assert!(!check(bad, bad, "wg0", true));
        }
    }

    #[test]
    fn environment_profiles_enforce_local_default_and_explicit_proxy_modes() {
        let parse = |value: serde_json::Value| -> Config { serde_json::from_value(value).unwrap() };
        // Default mode rejects non-loopback listen, non-loopback game, and external proxy CIDR.
        let non_local = parse(serde_json::json!({
            "listen": "10.0.0.5:8443",
            "game": "10.0.0.5:17091",
            "login_host": "qa.nemo.internal",
            "certificate": "cert.pem",
            "private_key": "key.pem"
        }));
        assert!(non_local.validate_with(None, None, |_| false).is_err());

        // Private QA allows private RFC 1918 bind and game, still rejects wildcard 0.0.0.0.
        let private_qa = parse(serde_json::json!({
            "deployment_mode": "private_qa",
            "listen": "10.0.0.5:8443",
            "game": "10.0.0.5:17091",
            "login_host": "qa.nemo.internal",
            "certificate": "cert.pem",
            "private_key": "key.pem"
        }));
        assert!(private_qa.validate_with(None, None, |_| false).is_ok());

        let wildcard = parse(serde_json::json!({
            "deployment_mode": "private_qa",
            "listen": "0.0.0.0:8443",
            "game": "10.0.0.5:17091",
            "login_host": "qa.nemo.internal",
            "certificate": "cert.pem",
            "private_key": "key.pem"
        }));
        assert!(wildcard.validate_with(None, None, |_| false).is_err());

        // WireGuard QA requires verified WireGuard interface and matching KELP_LISTEN.
        let wg_qa = parse(serde_json::json!({
            "deployment_mode": "wireguard_qa",
            "listen": "10.8.0.1:8443",
            "game": "10.8.0.1:17091",
            "login_host": "wg.nemo.internal",
            "certificate": "cert.pem",
            "private_key": "key.pem"
        }));
        assert!(wg_qa
            .validate_with(
                Some("10.8.0.1:17091".as_ref()),
                Some("wg0".as_ref()),
                |_| true
            )
            .is_ok());
        assert!(wg_qa
            .validate_with(
                Some("10.8.0.1:17091".as_ref()),
                Some("wg0".as_ref()),
                |_| false
            )
            .is_err());

        // Cloudflare & ReverseProxy modes require non-empty trusted_proxies and reject 0.0.0.0/0.
        let cf_missing_proxies = parse(serde_json::json!({
            "deployment_mode": "cloudflare",
            "listen": "127.0.0.1:8443",
            "game": "203.0.113.10:17091",
            "login_host": "login.kelp.example",
            "certificate": "cert.pem",
            "private_key": "key.pem"
        }));
        assert!(cf_missing_proxies
            .validate_with(None, None, |_| false)
            .is_err());

        let cf_wildcard_proxy = parse(serde_json::json!({
            "deployment_mode": "cloudflare",
            "listen": "127.0.0.1:8443",
            "game": "203.0.113.10:17091",
            "login_host": "login.kelp.example",
            "trusted_proxies": ["0.0.0.0/0"],
            "certificate": "cert.pem",
            "private_key": "key.pem"
        }));
        assert!(cf_wildcard_proxy
            .validate_with(None, None, |_| false)
            .is_err());

        let cf_valid = parse(serde_json::json!({
            "deployment_mode": "cloudflare",
            "listen": "127.0.0.1:8443",
            "game": "203.0.113.10:17091",
            "login_host": "login.kelp.example",
            "login_port": 443,
            "trusted_proxies": ["173.245.48.0/20", "2400:cb00::/32"],
            "certificate": "cert.pem",
            "private_key": "key.pem"
        }));
        assert!(cf_valid.validate_with(None, None, |_| false).is_ok());
    }
}
