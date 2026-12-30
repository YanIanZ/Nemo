//! Optional Cloudflare edge integration:
//! - Trusted `CF-Connecting-IP` and `CF-IPCountry` restoration (strictly gated on trusted proxy peer).
//! - Server-side Cloudflare Turnstile verification for browser form flows with replay prevention and outage policy.
use crate::intelligence::routable_external_ip;
use comfort_security::proxy::canonicalize_ip;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{body::Bytes, header, HeaderMap, Request};
use hyper_util::rt::TokioIo;
use ring::hmac;
use serde::Deserialize;
use std::{
    collections::{HashMap, VecDeque},
    fmt,
    net::IpAddr,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::{net::TcpStream, sync::Semaphore, time::timeout};
use tokio_rustls::{rustls::pki_types::ServerName, TlsConnector};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnstileMode {
    #[default]
    RiskTriggered,
    Always,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnstileOutagePolicy {
    #[default]
    RateLimitFallback,
    FailClosed,
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TurnstileConfig {
    pub enabled: bool,
    pub site_key: Option<String>,
    pub secret_key_env: Option<String>,
    pub mode: TurnstileMode,
    pub timeout_ms: u64,
    pub outage_policy: TurnstileOutagePolicy,
}

impl Default for TurnstileConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            site_key: None,
            secret_key_env: None,
            mode: TurnstileMode::RiskTriggered,
            timeout_ms: 1500,
            outage_policy: TurnstileOutagePolicy::RateLimitFallback,
        }
    }
}

impl fmt::Debug for TurnstileConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TurnstileConfig")
            .field("enabled", &self.enabled)
            .field("mode", &self.mode)
            .field("outage_policy", &self.outage_policy)
            .finish()
    }
}

/// Resolved network identity distinguishing direct socket peer from trusted forwarded client address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerIdentity {
    pub direct_peer: IpAddr,
    pub client_ip: IpAddr,
    pub via_trusted_proxy: bool,
    pub country_iso: Option<[u8; 2]>,
}

impl PeerIdentity {
    pub fn country_str(&self) -> Option<&str> {
        self.country_iso
            .as_ref()
            .and_then(|c| std::str::from_utf8(c).ok())
    }
}

/// Extracts `CF-Connecting-IP` and optional `CF-IPCountry` ONLY when `peer` is already verified
/// against the configured Cloudflare `TrustedProxyPolicy`. Fails closed (`None`) on duplicate,
/// malformed, or spoofed conflicting forwarding headers.
pub fn extract_cloudflare_client(peer: IpAddr, headers: &HeaderMap) -> Option<PeerIdentity> {
    if headers.contains_key("forwarded") || headers.contains_key("true-client-ip") {
        return None;
    }
    let mut cf_ips = headers.get_all("cf-connecting-ip").iter();
    let raw_ip = cf_ips.next()?.to_str().ok()?.trim();
    if cf_ips.next().is_some() || raw_ip.is_empty() {
        return None;
    }
    let client_ip = canonicalize_ip(raw_ip.parse::<IpAddr>().ok()?);
    if client_ip.is_unspecified() || client_ip.is_multicast() {
        return None;
    }
    // If X-Forwarded-For is also present from Cloudflare, disallow multiple XFF header lines.
    if headers.get_all("x-forwarded-for").iter().count() > 1 {
        return None;
    }
    let mut countries = headers.get_all("cf-ipcountry").iter();
    let country_iso = match countries.next() {
        Some(val) => {
            if countries.next().is_some() {
                return None;
            }
            let s = val.to_str().ok()?.trim();
            if s.len() != 2 || !s.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return None;
            }
            let upper = s.to_ascii_uppercase();
            if upper == "XX" {
                None
            } else {
                Some([upper.as_bytes()[0], upper.as_bytes()[1]])
            }
        }
        None => None,
    };
    Some(PeerIdentity {
        direct_peer: canonicalize_ip(peer),
        client_ip,
        via_trusted_proxy: true,
        country_iso,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TurnstileOutcome {
    NotRequired,
    Verified,
    FallbackRateLimit,
    MissingOrInvalidToken,
    ProviderUnavailable,
}

#[derive(Default)]
struct ReplayTracker {
    seen: HashMap<[u8; 32], Instant>,
    order: VecDeque<([u8; 32], Instant)>,
}

impl ReplayTracker {
    fn reserve(&mut self, tag: [u8; 32], now: Instant) -> bool {
        while let Some(&(front, ts)) = self.order.front() {
            if now.duration_since(ts) > Duration::from_secs(300) {
                self.order.pop_front();
                self.seen.remove(&front);
            } else {
                break;
            }
        }
        if self.seen.contains_key(&tag) {
            return false;
        }
        if self.seen.len() >= 1024 {
            if let Some((old, _)) = self.order.pop_front() {
                self.seen.remove(&old);
            }
        }
        self.seen.insert(tag, now);
        self.order.push_back((tag, now));
        true
    }
}

pub struct TurnstileVerifier {
    cfg: TurnstileConfig,
    secret: Option<Zeroizing<String>>,
    expected_host: String,
    tls: Option<TlsConnector>,
    permits: Semaphore,
    replay_key: hmac::Key,
    replays: Mutex<ReplayTracker>,
    verified: AtomicU64,
    rejected: AtomicU64,
    fallbacks: AtomicU64,
    outages: AtomicU64,
    #[cfg(test)]
    mock_addr: Option<std::net::SocketAddr>,
}

impl fmt::Debug for TurnstileVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TurnstileVerifier { .. }")
    }
}

impl TurnstileVerifier {
    pub fn new(cfg: &TurnstileConfig, expected_host: String) -> std::io::Result<Self> {
        let bad = |msg| std::io::Error::new(std::io::ErrorKind::InvalidInput, msg);
        if !(100..=3_000).contains(&cfg.timeout_ms) {
            return Err(bad("invalid Turnstile timeout_ms"));
        }
        let replay_key = hmac::Key::generate(hmac::HMAC_SHA256, &ring::rand::SystemRandom::new())
            .map_err(|_| bad("RNG unavailable"))?;
        if !cfg.enabled {
            return Ok(Self {
                cfg: cfg.clone(),
                secret: None,
                expected_host,
                tls: None,
                permits: Semaphore::new(4),
                replay_key,
                replays: Mutex::default(),
                verified: AtomicU64::new(0),
                rejected: AtomicU64::new(0),
                fallbacks: AtomicU64::new(0),
                outages: AtomicU64::new(0),
                #[cfg(test)]
                mock_addr: None,
            });
        }
        let site_key = cfg
            .site_key
            .as_deref()
            .ok_or_else(|| bad("Turnstile site_key required when enabled"))?;
        if !(8..=128).contains(&site_key.len())
            || !site_key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(bad("invalid Turnstile site_key"));
        }
        let env_name = cfg
            .secret_key_env
            .as_deref()
            .ok_or_else(|| bad("Turnstile secret_key_env required when enabled"))?;
        if env_name != "NEMO_TURNSTILE_SECRET_KEY" {
            return Err(bad(
                "Turnstile secret_key_env must be NEMO_TURNSTILE_SECRET_KEY",
            ));
        }
        let secret = Zeroizing::new(
            std::env::var(env_name)
                .map_err(|_| bad("missing NEMO_TURNSTILE_SECRET_KEY environment variable"))?,
        );
        if !(8..=128).contains(&secret.len()) || !secret.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(bad("invalid NEMO_TURNSTILE_SECRET_KEY value"));
        }
        let mut tls = (*comfort_security::tls::build_secure_client_config(None)
            .map_err(|_| bad("TLS client config failed"))?)
        .clone();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            cfg: cfg.clone(),
            secret: Some(secret),
            expected_host,
            tls: Some(TlsConnector::from(Arc::new(tls))),
            permits: Semaphore::new(4),
            replay_key,
            replays: Mutex::default(),
            verified: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
            fallbacks: AtomicU64::new(0),
            outages: AtomicU64::new(0),
            #[cfg(test)]
            mock_addr: None,
        })
    }

    pub fn enabled(&self) -> bool {
        self.cfg.enabled
    }

    pub fn site_key(&self) -> Option<&str> {
        self.cfg
            .enabled
            .then_some(self.cfg.site_key.as_deref())
            .flatten()
    }

    pub fn requires_token(&self, risk_requested: bool) -> bool {
        self.cfg.enabled
            && match self.cfg.mode {
                TurnstileMode::Always => true,
                TurnstileMode::RiskTriggered => risk_requested,
            }
    }

    pub async fn verify(
        &self,
        token: Option<&str>,
        client_ip: IpAddr,
        risk_requested: bool,
    ) -> TurnstileOutcome {
        if !self.requires_token(risk_requested) && token.is_none() {
            return TurnstileOutcome::NotRequired;
        }
        if !self.cfg.enabled {
            return TurnstileOutcome::NotRequired;
        }
        let Some(token) = token.filter(|t| {
            (8..=2048).contains(&t.len())
                && t.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        }) else {
            self.rejected.fetch_add(1, Relaxed);
            return TurnstileOutcome::MissingOrInvalidToken;
        };

        let tag: [u8; 32] = hmac::sign(&self.replay_key, token.as_bytes())
            .as_ref()
            .try_into()
            .expect("HMAC-SHA256");
        {
            let Ok(mut replays) = self.replays.lock() else {
                return self.handle_outage();
            };
            if !replays.reserve(tag, Instant::now()) {
                self.rejected.fetch_add(1, Relaxed);
                return TurnstileOutcome::MissingOrInvalidToken;
            }
        }

        let Ok(_permit) = self.permits.try_acquire() else {
            return self.handle_outage();
        };

        let check = timeout(
            Duration::from_millis(self.cfg.timeout_ms),
            self.siteverify(token, client_ip),
        )
        .await;
        match check {
            Ok(Ok(true)) => {
                self.verified.fetch_add(1, Relaxed);
                TurnstileOutcome::Verified
            }
            Ok(Ok(false)) => {
                self.rejected.fetch_add(1, Relaxed);
                TurnstileOutcome::MissingOrInvalidToken
            }
            Ok(Err(())) | Err(_) => self.handle_outage(),
        }
    }

    fn handle_outage(&self) -> TurnstileOutcome {
        self.outages.fetch_add(1, Relaxed);
        match self.cfg.outage_policy {
            TurnstileOutagePolicy::RateLimitFallback => {
                self.fallbacks.fetch_add(1, Relaxed);
                TurnstileOutcome::FallbackRateLimit
            }
            TurnstileOutagePolicy::FailClosed => TurnstileOutcome::ProviderUnavailable,
        }
    }

    async fn siteverify(&self, token: &str, client_ip: IpAddr) -> Result<bool, ()> {
        let secret = self.secret.as_ref().ok_or(())?;
        let body = {
            let mut form = form_urlencoded::Serializer::new(String::new());
            form.append_pair("secret", secret);
            form.append_pair("response", token);
            if let Some(ext) = routable_external_ip(client_ip) {
                form.append_pair("remoteip", &ext.to_string());
            }
            Zeroizing::new(form.finish())
        };
        let req = Request::post("/turnstile/v0/siteverify")
            .header(header::HOST, "challenges.cloudflare.com")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::ACCEPT, "application/json")
            .header(header::CONNECTION, "close")
            .body(Full::new(Bytes::from(body.as_bytes().to_vec())))
            .map_err(|_| ())?;

        #[cfg(test)]
        if let Some(addr) = self.mock_addr {
            let tcp = TcpStream::connect(addr).await.map_err(|_| ())?;
            return self.exchange(tcp, req).await;
        }

        let tls = self.tls.as_ref().ok_or(())?;
        let addr = tokio::net::lookup_host(("challenges.cloudflare.com", 443))
            .await
            .map_err(|_| ())?
            .find(|a| routable_external_ip(a.ip()).is_some())
            .ok_or(())?;
        let tcp = TcpStream::connect(addr).await.map_err(|_| ())?;
        let stream = tls
            .connect(
                ServerName::try_from("challenges.cloudflare.com").map_err(|_| ())?,
                tcp,
            )
            .await
            .map_err(|_| ())?;
        self.exchange(stream, req).await
    }

    async fn exchange<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        &self,
        io: T,
        req: Request<Full<Bytes>>,
    ) -> Result<bool, ()> {
        let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
            .await
            .map_err(|_| ())?;
        let expected_host = &self.expected_host;
        let consume = async {
            let resp = tx.send_request(req).await.map_err(|_| ())?;
            if resp.status() != 200 || resp.headers().contains_key(header::CONTENT_ENCODING) {
                return Err(());
            }
            let bytes = Limited::new(resp.into_body(), 16_384)
                .collect()
                .await
                .map_err(|_| ())?
                .to_bytes();
            let json: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| ())?;
            let success = json["success"].as_bool().ok_or(())?;
            if !success {
                return Ok(false);
            }
            if let Some(host) = json["hostname"].as_str() {
                if !host.is_empty() && !host.eq_ignore_ascii_case(expected_host) {
                    return Ok(false);
                }
            }
            Ok(true)
        };
        tokio::pin!(consume);
        tokio::select! {
            res = &mut consume => res,
            done = conn => {
                done.map_err(|_| ())?;
                consume.await
            }
        }
    }

    pub fn snapshot(&self) -> serde_json::Value {
        serde_json::json!({
            "enabled": self.cfg.enabled,
            "verified": self.verified.load(Relaxed),
            "rejected": self.rejected.load(Relaxed),
            "fallbacks": self.fallbacks.load(Relaxed),
            "outages": self.outages.load(Relaxed),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn cloudflare_headers_require_single_valid_ip_and_reject_spoofing() {
        let proxy: IpAddr = "173.245.48.10".parse().unwrap();
        let mut h = HeaderMap::new();
        assert!(extract_cloudflare_client(proxy, &h).is_none());

        h.insert("cf-connecting-ip", "203.0.113.55".parse().unwrap());
        h.insert("cf-ipcountry", "id".parse().unwrap());
        let id = extract_cloudflare_client(proxy, &h).unwrap();
        assert_eq!(id.direct_peer, proxy);
        assert_eq!(id.client_ip, "203.0.113.55".parse::<IpAddr>().unwrap());
        assert!(id.via_trusted_proxy);
        assert_eq!(id.country_str(), Some("ID"));

        // Duplicate CF-Connecting-IP or conflicting Forwarded fails closed.
        h.append("cf-connecting-ip", "198.51.100.1".parse().unwrap());
        assert!(extract_cloudflare_client(proxy, &h).is_none());

        h.remove("cf-connecting-ip");
        h.insert("cf-connecting-ip", "2606:4700:4700::1111".parse().unwrap());
        assert_eq!(
            extract_cloudflare_client(proxy, &h).unwrap().client_ip,
            "2606:4700:4700::1111".parse::<IpAddr>().unwrap()
        );
        h.insert("forwarded", "for=1.1.1.1".parse().unwrap());
        assert!(extract_cloudflare_client(proxy, &h).is_none());
    }

    async fn mock_turnstile_server(
        delay_ms: u64,
        status: u16,
        body: &'static str,
    ) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            if status != 0 {
                let resp = format!(
                    "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn turnstile_verifies_blocks_replay_checks_hostname_and_handles_outages() {
        let replay_key =
            hmac::Key::generate(hmac::HMAC_SHA256, &ring::rand::SystemRandom::new()).unwrap();
        let make = |mode, outage_policy, addr| TurnstileVerifier {
            cfg: TurnstileConfig {
                enabled: true,
                site_key: Some("1x00000000000000000000AA".into()),
                secret_key_env: Some("NEMO_TURNSTILE_SECRET_KEY".into()),
                mode,
                timeout_ms: 150,
                outage_policy,
            },
            secret: Some(Zeroizing::new("1x0000000000000000000000000000000AA".into())),
            expected_host: "login.kelp.example".into(),
            tls: None,
            permits: Semaphore::new(4),
            replay_key: replay_key.clone(),
            replays: Mutex::default(),
            verified: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
            fallbacks: AtomicU64::new(0),
            outages: AtomicU64::new(0),
            mock_addr: Some(addr),
        };
        let ip: IpAddr = "8.8.8.8".parse().unwrap();

        // 1. Valid token passes once, immediate replay is rejected locally without network call!
        let addr_ok = mock_turnstile_server(
            0,
            200,
            r#"{"success":true,"hostname":"login.kelp.example"}"#,
        )
        .await;
        let verifier = make(
            TurnstileMode::Always,
            TurnstileOutagePolicy::FailClosed,
            addr_ok,
        );
        assert_eq!(
            verifier
                .verify(Some("valid_turnstile_token_01"), ip, false)
                .await,
            TurnstileOutcome::Verified
        );
        assert_eq!(
            verifier
                .verify(Some("valid_turnstile_token_01"), ip, false)
                .await,
            TurnstileOutcome::MissingOrInvalidToken
        );

        // 2. Hostname mismatch rejected!
        let addr_wrong_host =
            mock_turnstile_server(0, 200, r#"{"success":true,"hostname":"other.example"}"#).await;
        let v_host = make(
            TurnstileMode::Always,
            TurnstileOutagePolicy::FailClosed,
            addr_wrong_host,
        );
        assert_eq!(
            v_host
                .verify(Some("valid_turnstile_token_02"), ip, false)
                .await,
            TurnstileOutcome::MissingOrInvalidToken
        );

        // 3. Outage / timeout under RateLimitFallback vs FailClosed!
        let addr_slow1 = mock_turnstile_server(400, 0, "").await;
        let v_fallback = make(
            TurnstileMode::Always,
            TurnstileOutagePolicy::RateLimitFallback,
            addr_slow1,
        );
        assert_eq!(
            v_fallback
                .verify(Some("valid_turnstile_token_03"), ip, false)
                .await,
            TurnstileOutcome::FallbackRateLimit
        );

        let addr_slow2 = mock_turnstile_server(400, 0, "").await;
        let v_closed = make(
            TurnstileMode::Always,
            TurnstileOutagePolicy::FailClosed,
            addr_slow2,
        );
        assert_eq!(
            v_closed
                .verify(Some("valid_turnstile_token_04"), ip, false)
                .await,
            TurnstileOutcome::ProviderUnavailable
        );
    }
}
