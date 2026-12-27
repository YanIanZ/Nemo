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
    pub listen: SocketAddr,
    pub game: SocketAddr,
    pub login_host: String,
    pub control_socket: Option<PathBuf>,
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
