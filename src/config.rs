use serde::Deserialize;
use std::{
    fs::File,
    io::{self, Read},
    net::SocketAddr,
    path::{Path, PathBuf},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Certificate {
    pub certificate: PathBuf,
    pub private_key: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub login_budget: LoginBudget,
    #[serde(default)]
    pub trusted_proxies: Vec<std::net::IpAddr>,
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
    pub sni: std::collections::BTreeMap<String, Certificate>,
    pub certificate: PathBuf,
    pub private_key: PathBuf,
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
        if config.sni.len() > 128
            || !(1..=4).contains(&config.login_budget.rps)
            || !(1..=12).contains(&config.login_budget.burst)
            || config.trusted_proxies.len() > 8
            || config.trusted_proxies.iter().any(|ip| !ip.is_loopback())
            || config
                .sni
                .keys()
                .any(|name| *name != name.to_ascii_lowercase())
            || !config.listen.ip().is_loopback()
            || !game_allowed(
                config.game,
                std::env::var_os("KELP_LISTEN").as_deref(),
                std::env::var_os("KELP_TUNNEL").as_deref(),
                wireguard,
            )
            || config.login_host.len() > 253
            || config.login_host.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid QA endpoint configuration",
            ));
        }
        Ok(config)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Origin {
    pub address: SocketAddr,
    pub ca: PathBuf,
    pub keys: Vec<String>,
}

#[test]
fn forwarded_login_authority() {
    let mut config: Config = serde_json::from_str(r#"{"listen":"127.0.0.1:8446","game":"127.0.0.1:1","certificate":"file","private_key":"key","login_host":"localhost","login_port":443}"#).unwrap();
    assert_eq!(config.authority(8446), "localhost");
    config.login_port = None;
    assert_eq!(config.authority(8446), "localhost:8446");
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
