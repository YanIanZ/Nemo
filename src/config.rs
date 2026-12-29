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
            || !config.game.is_ipv4()
            || !config.game.ip().is_loopback()
            || config.game.port() == 0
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
