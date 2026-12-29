//! Fixed loopback QA origin. Only configured keys get a cache slot.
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
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    net::TcpStream,
    sync::{Mutex, Semaphore},
    time::timeout,
};
use tokio_rustls::{rustls::pki_types::ServerName, TlsConnector};

type Slot = Mutex<Option<(Instant, Option<Asset>)>>;

pub struct Origin {
    address: SocketAddr,
    tls: TlsConnector,
    slots: BTreeMap<String, Slot>,
    permits: Semaphore,
    callers: Semaphore,
}

impl Origin {
    pub fn new(cfg: &config::Origin) -> io::Result<Self> {
        if !cfg.address.ip().is_loopback()
            || cfg.address.port() == 0
            || !(1..=4).contains(&cfg.keys.len())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid QA cache origin",
            ));
        }
        let ca = crate::tls::read_pem(&cfg.ca, false)?;
        let mut tls = (*comfort_security::tls::build_secure_client_config(Some(&ca))
            .map_err(io::Error::other)?)
        .clone();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            address: cfg.address,
            tls: TlsConnector::from(Arc::new(tls)),
            slots: cfg
                .keys
                .iter()
                .map(|key| (key.clone(), Mutex::new(None)))
                .collect(),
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
        if let Some((until, value)) = &*slot {
            if *until > Instant::now() {
                return value.clone().ok_or(StatusCode::NOT_FOUND);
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
        let ttl = if value.is_some() { 60 } else { 5 };
        *slot = Some((Instant::now() + Duration::from_secs(ttl), value.clone()));
        value.ok_or(StatusCode::NOT_FOUND)
    }

    async fn fetch(
        &self,
        key: &str,
    ) -> Result<Option<Asset>, Box<dyn std::error::Error + Send + Sync>> {
        let tcp = TcpStream::connect(self.address).await?;
        let tls = self
            .tls
            .connect(ServerName::try_from("localhost")?, tcp)
            .await?;
        let (mut tx, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
        let request = Request::get(format!("/cache/{key}"))
            .header(header::HOST, format!("localhost:{}", self.address.port()))
            .header(header::CONNECTION, "close")
            .body(Empty::<Bytes>::new())?;
        // Drive Hyper alongside the consumer. Cancellation drops both futures.
        let consume = async {
            let response = tx.send_request(request).await?;
            match response.status() {
                StatusCode::NOT_FOUND => Ok(None),
                StatusCode::OK if !response.headers().contains_key(header::CONTENT_ENCODING) => {
                    let body = Limited::new(response.into_body(), FILE)
                        .collect()
                        .await?
                        .to_bytes();
                    Ok(Some(Asset::new(body)))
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
