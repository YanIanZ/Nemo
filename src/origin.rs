//! Bounded HTTPS / object-storage origin cache with single-flight coalescing and LRU memory eviction.
use crate::{
    cache::{Asset, FILE},
    config,
};
use http_body_util::{BodyExt, Empty, Limited};
use hyper::{body::Bytes, header, Request, StatusCode};
use hyper_util::rt::TokioIo;
use std::{
    collections::BTreeMap,
    io,
    net::SocketAddr,
    sync::{Arc, Mutex as StdMutex},
    time::{Duration, Instant, SystemTime},
};
use tokio::{
    net::TcpStream,
    sync::{Mutex, Semaphore},
    time::timeout,
};
use tokio_rustls::{rustls::pki_types::ServerName, TlsConnector};

const DEFAULT_ORIGIN_BUDGET_BYTES: usize = 16 * 1024 * 1024;

struct CachedSlot {
    until: Instant,
    last_hit: Instant,
    value: Option<Asset>,
}

type Slot = Arc<Mutex<Option<CachedSlot>>>;

pub struct Origin {
    address: SocketAddr,
    host: String,
    prefix: String,
    tls: TlsConnector,
    slots: BTreeMap<String, Slot>,
    used_bytes: StdMutex<usize>,
    max_bytes: usize,
    permits: Semaphore,
    callers: Semaphore,
}

impl Origin {
    pub fn new(cfg: &config::Origin, local_mode: bool) -> io::Result<Self> {
        let host = cfg.host.as_deref().unwrap_or("localhost").to_owned();
        let prefix = cfg
            .prefix
            .as_deref()
            .unwrap_or("/cache")
            .trim_end_matches('/')
            .to_owned();
        if (local_mode && !cfg.address.ip().is_loopback())
            || cfg.address.ip().is_unspecified()
            || cfg.address.port() == 0
            || !(1..=64).contains(&cfg.keys.len())
            || (local_mode && cfg.keys.len() > 4)
            || host.is_empty()
            || host.len() > 253
            || (!prefix.is_empty() && !prefix.starts_with('/'))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid QA cache origin",
            ));
        }
        let ca = match &cfg.ca {
            Some(path) => Some(crate::tls::read_pem(path, false)?),
            None if !local_mode => None,
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "local cache_origin requires explicit CA file",
                ))
            }
        };
        let mut tls = (*comfort_security::tls::build_secure_client_config(
            ca.as_deref().map(|v| v.as_slice()),
        )
        .map_err(io::Error::other)?)
        .clone();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            address: cfg.address,
            host,
            prefix,
            tls: TlsConnector::from(Arc::new(tls)),
            slots: cfg
                .keys
                .iter()
                .map(|key| (key.clone(), Arc::new(Mutex::new(None))))
                .collect(),
            used_bytes: StdMutex::new(0),
            max_bytes: cfg
                .max_bytes
                .unwrap_or(DEFAULT_ORIGIN_BUDGET_BYTES)
                .clamp(FILE, 64 * 1024 * 1024),
            permits: Semaphore::new(2),
            callers: Semaphore::new(16),
        })
    }

    pub async fn get(&self, key: &str) -> Result<Asset, StatusCode> {
        let entry = self.slots.get(key).ok_or(StatusCode::NOT_FOUND)?;
        let _caller = self
            .callers
            .try_acquire()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let mut slot = timeout(Duration::from_secs(2), entry.lock())
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let now = Instant::now();
        if let Some(cached) = &mut *slot {
            if cached.until > now {
                cached.last_hit = now;
                return cached.value.clone().ok_or(StatusCode::NOT_FOUND);
            }
            if let Some(old) = cached.value.take() {
                self.release_bytes(old.len());
            }
        }
        *slot = None;
        let _permit = self
            .permits
            .try_acquire()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let value = timeout(Duration::from_secs(2), self.fetch(key))
            .await
            .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
            .map_err(|_| StatusCode::BAD_GATEWAY)?;
        if let Some(ref asset) = value {
            self.reserve_bytes(key, asset.len());
        }
        let ttl = if value.is_some() { 60 } else { 5 };
        *slot = Some(CachedSlot {
            until: Instant::now() + Duration::from_secs(ttl),
            last_hit: Instant::now(),
            value: value.clone(),
        });
        value.ok_or(StatusCode::NOT_FOUND)
    }

    pub async fn warm(&self, keys: &[String]) {
        for key in keys {
            if self.slots.contains_key(key) {
                let _ = self.get(key).await;
            }
        }
    }

    #[cfg(test)]
    pub async fn invalidate(&self, target: Option<&str>) -> usize {
        let mut cleared = 0usize;
        for (key, slot_arc) in &self.slots {
            if target.is_none_or(|t| t == key) {
                let mut guard = slot_arc.lock().await;
                if let Some(mut old) = guard.take() {
                    cleared += 1;
                    if let Some(asset) = old.value.take() {
                        self.release_bytes(asset.len());
                    }
                }
            }
        }
        cleared
    }

    fn release_bytes(&self, count: usize) {
        if let Ok(mut used) = self.used_bytes.lock() {
            *used = used.saturating_sub(count);
        }
    }

    fn reserve_bytes(&self, current_key: &str, needed: usize) {
        let mut candidates = Vec::new();
        for (k, slot_arc) in &self.slots {
            if k == current_key {
                continue;
            }
            if let Ok(guard) = slot_arc.try_lock() {
                if let Some(c) = &*guard {
                    if let Some(a) = &c.value {
                        candidates.push((c.last_hit, a.len(), slot_arc.clone()));
                    }
                }
            }
        }
        candidates.sort_by_key(|(hit, _, _)| *hit);
        let Ok(mut used) = self.used_bytes.lock() else {
            return;
        };
        for (_, _, slot_arc) in candidates {
            if used.saturating_add(needed) <= self.max_bytes {
                break;
            }
            if let Ok(mut guard) = slot_arc.try_lock() {
                if let Some(mut c) = guard.take() {
                    if let Some(a) = c.value.take() {
                        *used = used.saturating_sub(a.len());
                    }
                }
            }
        }
        *used = used.saturating_add(needed);
    }

    async fn fetch(
        &self,
        key: &str,
    ) -> Result<Option<Asset>, Box<dyn std::error::Error + Send + Sync>> {
        let tcp = TcpStream::connect(self.address).await?;
        let sni = ServerName::try_from(self.host.clone())?;
        let tls = self.tls.connect(sni, tcp).await?;
        let (mut tx, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
        let host_header = if self.address.port() == 443 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.address.port())
        };
        let uri = format!("{}/{key}", self.prefix);
        let request = Request::get(uri)
            .header(header::HOST, host_header)
            .header(header::CONNECTION, "close")
            .body(Empty::<Bytes>::new())?;
        // Drive Hyper alongside the consumer. Cancellation drops both futures.
        let consume = async {
            let response = tx.send_request(request).await?;
            match response.status() {
                StatusCode::NOT_FOUND => Ok(None),
                StatusCode::OK if !response.headers().contains_key(header::CONTENT_ENCODING) => {
                    let modified = response
                        .headers()
                        .get(header::LAST_MODIFIED)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| httpdate::parse_http_date(s).ok())
                        .unwrap_or_else(SystemTime::now);
                    let body = Limited::new(response.into_body(), FILE)
                        .collect()
                        .await?
                        .to_bytes();
                    Ok(Some(Asset::with_modified(body, modified)))
                }
                _ => Err("unexpected upstream response".into()),
            }
        };
        tokio::pin!(consume);
        tokio::select! {
            result = &mut consume => result,
            result = connection => { result?; consume.await }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn selective_origin_invalidation_releases_slots_and_bytes() {
        let dir = std::env::temp_dir().join(format!("nemo-orig-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let (cert, _) = comfort_security::tls::generate_self_signed_pem(&["localhost"]).unwrap();
        let ca_path = dir.join("ca.pem");
        std::fs::write(&ca_path, cert).unwrap();

        let origin = Origin::new(
            &config::Origin {
                address: "127.0.0.1:9443".parse().unwrap(),
                ca: Some(ca_path),
                host: None,
                prefix: None,
                max_bytes: None,
                warm_keys: Vec::new(),
                keys: vec!["k1".into(), "k2".into()],
            },
            true,
        )
        .unwrap();

        for k in ["k1", "k2"] {
            *origin.slots[k].lock().await = Some(CachedSlot {
                until: Instant::now() + Duration::from_secs(60),
                last_hit: Instant::now(),
                value: Some(Asset::with_modified(
                    Bytes::from_static(b"1234"),
                    SystemTime::now(),
                )),
            });
        }
        *origin.used_bytes.lock().unwrap() = 8;

        assert_eq!(origin.invalidate(Some("k1")).await, 1);
        assert_eq!(*origin.used_bytes.lock().unwrap(), 4);
        assert!(origin.slots["k1"].lock().await.is_none());
        assert!(origin.slots["k2"].lock().await.is_some());

        assert_eq!(origin.invalidate(None).await, 1);
        assert_eq!(*origin.used_bytes.lock().unwrap(), 0);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
