//! Authoritative TLS certificate validation, expiry tracking, mTLS origin pulls and atomic reload.
use crate::config::Config;
use comfort_security::tls::{AcmeChallengeStore, CertExpiryStatus, TlsCertManager};
use std::{
    io::{self, Read},
    path::Path,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

pub struct LoadedTls {
    pub acceptor: TlsAcceptor,
    pub remaining_secs: i64,
    pub status: CertExpiryStatus,
    pub mtls: bool,
}

pub fn read_pem(path: &Path, private: bool) -> io::Result<Zeroizing<Vec<u8>>> {
    let file = std::fs::File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "PEM must be a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if private && metadata.permissions().mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "TLS key must be private",
            ));
        }
    }
    let limit = if private { 32 * 1024 } else { 256 * 1024 };
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "PEM size exceeds limit",
        ));
    }
    Ok(bytes)
}

pub fn load(cfg: &Config) -> Result<LoadedTls, Box<dyn std::error::Error + Send + Sync>> {
    let cert_pem = read_pem(&cfg.certificate, false)?;
    let key_pem = read_pem(&cfg.private_key, true)?;
    let certificates =
        TlsCertManager::from_pem_bytes(&cert_pem, &key_pem, Arc::new(AcmeChallengeStore::new()))?;
    for (name, material) in &cfg.sni {
        let sni_cert = read_pem(&material.certificate, false)?;
        let sni_key = read_pem(&material.private_key, true)?;
        certificates.set_domain_certificate(name, &sni_cert, &sni_key)?;
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
    let remaining_secs = certificates.earliest_expiry_remaining_secs(now);
    let status = certificates.worst_expiry_status(now);
    if remaining_secs <= 0 || status == CertExpiryStatus::ExpiredOrNotYetValid {
        return Err("expired or not-yet-valid TLS identity".into());
    }
    let (server_cfg, mtls) = if let Some(ca_path) = &cfg.origin_pull_ca {
        let ca_pem = read_pem(ca_path, false)?;
        (certificates.build_mtls_server_config(&ca_pem)?, true)
    } else {
        (certificates.build_server_config(cfg.allow_tls12)?, false)
    };
    let mut tls = (*server_cfg).clone();
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(LoadedTls {
        acceptor: TlsAcceptor::from(Arc::new(tls)),
        remaining_secs,
        status,
        mtls,
    })
}

pub fn status_label(status: CertExpiryStatus) -> &'static str {
    match status {
        CertExpiryStatus::Healthy => "healthy",
        CertExpiryStatus::Warning => "warning",
        CertExpiryStatus::Critical => "critical",
        CertExpiryStatus::ExpiredOrNotYetValid => "expired",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use comfort_security::tls::{build_mtls_client_config, generate_self_signed_pem};
    use std::fs;
    use tokio_rustls::rustls::{pki_types::ServerName, ClientConnection, ServerConnection};

    fn write_fixture(dir: &Path, name: &str, data: &str, mode: u32) -> std::path::PathBuf {
        let path = dir.join(name);
        fs::write(&path, data).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        }
        path
    }

    #[test]
    fn key_permissions_sni_staging_and_mtls_origin_pull() {
        let dir = std::env::temp_dir().join(format!("nemo-tls-{:016x}", rand::random::<u64>()));
        fs::create_dir_all(&dir).unwrap();
        let (cert, key) = generate_self_signed_pem(&["localhost"]).unwrap();
        let (sni_cert, sni_key) = generate_self_signed_pem(&["api.nemo.test"]).unwrap();
        let (pull_cert, pull_key) = generate_self_signed_pem(&["origin-pull.test"]).unwrap();

        let cert_path = write_fixture(&dir, "cert.pem", &cert, 0o644);
        let insecure_key = write_fixture(&dir, "insecure.key", &key, 0o644);
        #[cfg(unix)]
        assert!(read_pem(&insecure_key, true).is_err());

        let key_path = write_fixture(&dir, "key.pem", &key, 0o600);
        let sni_cert_path = write_fixture(&dir, "sni.pem", &sni_cert, 0o644);
        let sni_key_path = write_fixture(&dir, "sni.key", &sni_key, 0o600);
        let pull_ca_path = write_fixture(&dir, "pull.pem", &pull_cert, 0o644);

        let raw = serde_json::json!({
            "listen": "127.0.0.1:8443",
            "game": "127.0.0.1:17091",
            "login_host": "localhost",
            "certificate": cert_path,
            "private_key": key_path,
            "origin_pull_ca": pull_ca_path,
            "sni": {
                "api.nemo.test": {
                    "certificate": sni_cert_path,
                    "private_key": sni_key_path
                }
            }
        });
        let cfg: Config = serde_json::from_value(raw).unwrap();
        let loaded = load(&cfg).unwrap();
        assert!(loaded.mtls);
        assert!(loaded.remaining_secs > 0);

        // Verify mTLS requires client certificate signed by pull_ca_path.
        let unauth_client =
            comfort_security::tls::build_secure_client_config(Some(cert.as_bytes())).unwrap();
        let run_handshake = |client_cfg: Arc<tokio_rustls::rustls::ClientConfig>| -> bool {
            let mut client =
                ClientConnection::new(client_cfg, ServerName::try_from("localhost").unwrap())
                    .unwrap();
            let mut server = ServerConnection::new(loaded.acceptor.config().clone()).unwrap();
            for _ in 0..8 {
                let mut buf = Vec::new();
                client.write_tls(&mut buf).unwrap();
                if !buf.is_empty() {
                    server.read_tls(&mut buf.as_slice()).unwrap();
                    if server.process_new_packets().is_err() {
                        return false;
                    }
                }
                buf.clear();
                server.write_tls(&mut buf).unwrap();
                if !buf.is_empty() {
                    client.read_tls(&mut buf.as_slice()).unwrap();
                    if client.process_new_packets().is_err() {
                        return false;
                    }
                }
                if !client.is_handshaking() && !server.is_handshaking() {
                    return server.peer_certificates().is_some();
                }
            }
            false
        };
        assert!(!run_handshake(unauth_client));
        let mtls_client =
            build_mtls_client_config(cert.as_bytes(), pull_cert.as_bytes(), pull_key.as_bytes())
                .unwrap();
        assert!(run_handshake(mtls_client));

        fs::remove_dir_all(dir).unwrap();
    }
}
