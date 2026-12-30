//! Bounded HTTPS / object-storage origin cache with single-flight coalescing, warm TLS connection
//! pooling, LRU memory eviction, `server|` payload-injection guard and hit/miss/eviction metrics.
use crate::{
    cache::{Asset, FILE},
    configuration,
};
use http_body_util::{BodyExt, Empty, Limited};
use hyper::{body::Bytes, client::conn::http1::SendRequest, header, Request, StatusCode};
use hyper_util::rt::TokioIo;
use std::{
    collections::BTreeMap,
    io,
    net::SocketAddr,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc, Mutex as StdMutex,
    },
    time::{Duration, Instant, SystemTime},
};
use tokio::{
    net::TcpStream,
    sync::{Mutex, Semaphore},
    time::timeout,
};
use tokio_rustls::{rustls::pki_types::ServerName, TlsConnector};

const DEFAULT_ORIGIN_BUDGET_BYTES: usize = 16 * 1024 * 1024;
const IDLE_POOL_CAP: usize = 4;
const IDLE_POOL_TTL: Duration = Duration::from_secs(25);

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
    pool: StdMutex<Vec<(SendRequest<Empty<Bytes>>, Instant)>>,
    slots: BTreeMap<String, Slot>,
    used_bytes: StdMutex<usize>,
    max_bytes: usize,
    permits: Semaphore,
    callers: Semaphore,
    hits: AtomicU64,
    misses: AtomicU64,
    evictions: AtomicU64,
}

impl Origin {
    pub fn new(cfg: &configuration::Origin, local_mode: bool) -> io::Result<Self> {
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
            Some(path) => Some(crate::gateway::tls::read_pem(path, false)?),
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
            pool: StdMutex::new(Vec::new()),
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
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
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
                self.hits.fetch_add(1, Relaxed);
                return cached.value.clone().ok_or(StatusCode::NOT_FOUND);
            }
            if let Some(old) = cached.value.take() {
                self.release_bytes(old.len());
            }
        }
        *slot = None;
        self.misses.fetch_add(1, Relaxed);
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

    pub fn sweep_expired(&self) {
        let now = Instant::now();
        if let Ok(mut pool) = self.pool.lock() {
            pool.retain(|(tx, ts)| {
                !tx.is_closed() && now.saturating_duration_since(*ts) < IDLE_POOL_TTL
            });
        }
        for slot_arc in self.slots.values() {
            if let Ok(mut guard) = slot_arc.try_lock() {
                if guard.as_ref().is_some_and(|c| c.until <= now) {
                    if let Some(mut old) = guard.take() {
                        if let Some(asset) = old.value.take() {
                            self.release_bytes(asset.len());
                        }
                    }
                }
            }
        }
    }

    pub fn snapshot(&self) -> serde_json::Value {
        let used = self.used_bytes.lock().map_or(0, |b| *b);
        serde_json::json!({
            "hits": self.hits.load(Relaxed),
            "misses": self.misses.load(Relaxed),
            "evictions": self.evictions.load(Relaxed),
            "used_bytes": used,
            "max_bytes": self.max_bytes,
        })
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
                        self.evictions.fetch_add(1, Relaxed);
                    }
                }
            }
        }
        *used = used.saturating_add(needed);
    }

    fn take_pooled_sender(&self) -> Option<SendRequest<Empty<Bytes>>> {
        let now = Instant::now();
        let mut pool = self.pool.lock().ok()?;
        while let Some((tx, ts)) = pool.pop() {
            if !tx.is_closed() && now.saturating_duration_since(ts) < IDLE_POOL_TTL {
                return Some(tx);
            }
        }
        None
    }

    fn return_pooled_sender(&self, tx: SendRequest<Empty<Bytes>>) {
        if tx.is_closed() {
            return;
        }
        if let Ok(mut pool) = self.pool.lock() {
            if pool.len() < IDLE_POOL_CAP {
                pool.push((tx, Instant::now()));
            }
        }
    }

    async fn connect_fresh(
        &self,
    ) -> Result<SendRequest<Empty<Bytes>>, Box<dyn std::error::Error + Send + Sync>> {
        let tcp = TcpStream::connect(self.address).await?;
        let sni = ServerName::try_from(self.host.clone())?;
        let tls = self.tls.connect(sni, tcp).await?;
        let (tx, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(tx)
    }

    async fn fetch(
        &self,
        key: &str,
    ) -> Result<Option<Asset>, Box<dyn std::error::Error + Send + Sync>> {
        let host_header = if self.address.port() == 443 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.address.port())
        };
        let uri = format!("{}/{key}", self.prefix);
        let build_req = || {
            Request::get(&uri)
                .header(header::HOST, &host_header)
                .header(header::CONNECTION, "keep-alive")
                .body(Empty::<Bytes>::new())
        };

        let mut sender = if let Some(mut pooled) = self.take_pooled_sender() {
            if pooled.ready().await.is_ok() {
                pooled
            } else {
                self.connect_fresh().await?
            }
        } else {
            self.connect_fresh().await?
        };
        let response = match sender.send_request(build_req()?).await {
            Ok(resp) => resp,
            Err(_) => {
                sender = self.connect_fresh().await?;
                sender.send_request(build_req()?).await?
            }
        };

        let keep = response
            .headers()
            .get(header::CONNECTION)
            .and_then(|v| v.to_str().ok())
            .is_none_or(|v| !v.eq_ignore_ascii_case("close"));

        let result = match response.status() {
            StatusCode::NOT_FOUND => {
                let _ = Limited::new(response.into_body(), 1024).collect().await;
                Ok(None)
            }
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
                // Prevent upstream server_data payload injection (migrated from Wureta §5).
                if body.starts_with(b"server|") {
                    return Err("upstream discovery payload injection blocked".into());
                }
                Ok(Some(Asset::with_modified(body, modified)))
            }
            _ => Err("unexpected upstream response".into()),
        };

        if keep && result.is_ok() {
            self.return_pooled_sender(sender);
        }
        result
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
            &configuration::Origin {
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
