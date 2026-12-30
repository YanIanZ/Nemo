//! Modular security provider architecture:
//! - Offline `LocalIpDatabase` (CIDR allowlist/denylist/WireGuard/CGNAT/university/proxy rules, SIGHUP reloadable).
//! - Optional `ProxyCheckProvider` v3 (bounded retry, coalesced TTL cache, circuit breaker, quotas, latency & failure metrics).
pub mod cloudflare;
pub mod risk;

use self::risk::{Confidence, RiskAction, RiskContext, RiskDecision, RiskObservation, RiskPolicy};
use comfort_security::proxy::{canonicalize_ip, IpCidr};
use http_body_util::{BodyExt, Empty, Limited};
use hyper::{body::Bytes, header, Request};
use hyper_util::rt::TokioIo;
use ring::hmac;
use serde::Deserialize;
use std::{
    collections::HashMap,
    fmt,
    fs::File,
    io::{self, Read},
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc, Mutex, RwLock,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    net::TcpStream,
    sync::{Mutex as AsyncMutex, Semaphore},
    time::timeout,
};
use tokio_rustls::{rustls::pki_types::ServerName, TlsConnector};
use zeroize::Zeroizing;

#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SecurityProvidersConfig {
    pub policy: RiskPolicy,
    pub local_ip_db: Option<PathBuf>,
    pub proxycheck: ProxyCheckSettings,
}

impl fmt::Debug for SecurityProvidersConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecurityProvidersConfig")
            .field("local_ip_db", &self.local_ip_db.is_some())
            .field("proxycheck_enabled", &self.proxycheck.enabled)
            .finish()
    }
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProxyCheckSettings {
    pub enabled: bool,
    pub api_key_env: Option<String>,
    pub timeout_ms: u64,
    pub max_retries: u8,
    pub cache_ttl_seconds: u64,
    pub max_entries: usize,
    pub concurrent: usize,
    pub daily_quota: u32,
    pub monthly_quota: u32,
}

impl Default for ProxyCheckSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            api_key_env: None,
            timeout_ms: 600,
            max_retries: 1,
            cache_ttl_seconds: 3600,
            max_entries: 512,
            concurrent: 2,
            daily_quota: 500,
            monthly_quota: 10_000,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalIpKind {
    Allowlist,
    Denylist,
    QaWireguard,
    SharedNat,
    Mobile,
    University,
    Vpn,
    Proxy,
    Hosting,
    KnownAbuse,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLocalIpRule {
    cidr: String,
    kind: LocalIpKind,
}

#[derive(Clone, Copy)]
struct LocalIpRule {
    cidr: IpCidr,
    kind: LocalIpKind,
}

#[derive(Default)]
pub struct LocalIpDatabase {
    rules: Vec<LocalIpRule>,
}

impl LocalIpDatabase {
    pub fn load(path: Option<&Path>) -> io::Result<Self> {
        let Some(path) = path else {
            return Ok(Self::default());
        };
        let meta = path.symlink_metadata()?;
        if !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "local_ip_db must be a regular file",
            ));
        }
        let mut bytes = Vec::new();
        File::open(path)?.take(1_048_577).read_to_end(&mut bytes)?;
        if bytes.len() > 1_048_576 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "local_ip_db exceeds 1 MiB",
            ));
        }
        let raw: Vec<RawLocalIpRule> = serde_json::from_slice(&bytes)?;
        if raw.len() > 4096 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "local_ip_db exceeds 4096 rules",
            ));
        }
        let mut rules = Vec::with_capacity(raw.len());
        for entry in raw {
            let cidr = IpCidr::parse(&entry.cidr).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid local_ip_db CIDR")
            })?;
            rules.push(LocalIpRule {
                cidr,
                kind: entry.kind,
            });
        }
        Ok(Self { rules })
    }

    pub fn classify(&self, ip: IpAddr, now_unix: u64) -> Option<RiskObservation> {
        let ip = canonicalize_ip(ip);
        let mut obs = RiskObservation {
            provider_available: true,
            expires_unix: now_unix.saturating_add(3600),
            ..Default::default()
        };
        let mut matched = false;

        if let IpAddr::V4(v4) = ip {
            let [a, b, ..] = v4.octets();
            if a == 100 && (64..=127).contains(&b) {
                obs.shared_nat_or_mobile = true;
                obs.confidence = Confidence::High;
                matched = true;
            }
        }

        for rule in &self.rules {
            if rule.cidr.contains(ip) {
                matched = true;
                obs.confidence = Confidence::High;
                match rule.kind {
                    LocalIpKind::Allowlist => obs.allowlisted = true,
                    LocalIpKind::Denylist => obs.denylisted = true,
                    LocalIpKind::QaWireguard => obs.authorized_qa_tunnel = true,
                    LocalIpKind::SharedNat | LocalIpKind::Mobile | LocalIpKind::University => {
                        obs.shared_nat_or_mobile = true;
                    }
                    LocalIpKind::Vpn => obs.vpn = true,
                    LocalIpKind::Proxy => obs.proxy = true,
                    LocalIpKind::Hosting => obs.hosting = true,
                    LocalIpKind::KnownAbuse => {
                        obs.known_abuse = true;
                        obs.reputation_score = Some(95);
                    }
                }
            }
        }
        matched.then_some(obs)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderError {
    Configuration,
    Unavailable,
    Timeout,
    QuotaExceeded,
    Busy,
    CircuitOpen,
    RateLimited,
    Schema,
}

fn epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn routable_external_ip(ip: IpAddr) -> Option<IpAddr> {
    match canonicalize_ip(ip) {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            if v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_documentation()
                || v4.is_broadcast()
                || v4.is_multicast()
                || a == 0
                || a >= 224
                || (a == 100 && (64..=127).contains(&b))
                || (a == 192 && (b == 0 || (b == 88 && c == 99)))
                || (a == 198 && (b == 18 || b == 19))
            {
                None
            } else {
                Some(IpAddr::V4(v4))
            }
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            let seg1 = v6.segments()[1];
            if v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00
                || (seg0 & 0xffc0) == 0xfe80
                || (seg0 == 0x2001 && seg1 == 0x0db8)
                || seg0 == 0x0100
            {
                None
            } else {
                Some(IpAddr::V6(v6))
            }
        }
    }
}

type CacheSlot = Arc<AsyncMutex<Option<(Instant, Result<RiskObservation, ProviderError>)>>>;

struct CacheEntry {
    slot: CacheSlot,
    last_access: Instant,
}

#[derive(Default)]
struct ProxyCheckState {
    entries: HashMap<[u8; 32], CacheEntry>,
    day_index: u64,
    month_start_day: u64,
    daily_used: u32,
    monthly_used: u32,
    consecutive_failures: u8,
    circuit_until: Option<Instant>,
    cache_hits: u64,
    cache_misses: u64,
    evictions: u64,
    requests: u64,
    errors: u64,
    latency_us_total: u64,
}

pub struct ProxyCheckProvider {
    cfg: ProxyCheckSettings,
    api_key: Option<Zeroizing<String>>,
    tls: TlsConnector,
    state: Mutex<ProxyCheckState>,
    permits: Semaphore,
    salt: hmac::Key,
    mock_addr: Option<std::net::SocketAddr>,
}

impl ProxyCheckProvider {
    pub fn new(cfg: &ProxyCheckSettings) -> Result<Option<Self>, ProviderError> {
        if !(50..=3_000).contains(&cfg.timeout_ms)
            || cfg.max_retries > 2
            || !(1..=86_400).contains(&cfg.cache_ttl_seconds)
            || !(1..=16_384).contains(&cfg.max_entries)
            || !(1..=8).contains(&cfg.concurrent)
            || cfg.daily_quota == 0
            || cfg.monthly_quota < cfg.daily_quota
            || cfg
                .api_key_env
                .as_deref()
                .is_some_and(|env_name| env_name != "NEMO_PROXYCHECK_API_KEY")
        {
            return Err(ProviderError::Configuration);
        }
        if !cfg.enabled {
            return Ok(None);
        }
        let api_key = if let Some(env_name) = &cfg.api_key_env {
            let val =
                Zeroizing::new(std::env::var(env_name).map_err(|_| ProviderError::Configuration)?);
            if !(1..=128).contains(&val.len())
                || !val
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                return Err(ProviderError::Configuration);
            }
            Some(val)
        } else {
            None
        };
        let mut tls = (*comfort_security::tls::build_secure_client_config(None)
            .map_err(|_| ProviderError::Configuration)?)
        .clone();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let mock_addr = std::env::var("NEMO_QA_MOCK_PROXYCHECK")
            .ok()
            .and_then(|raw| raw.parse::<std::net::SocketAddr>().ok())
            .filter(|a| a.ip() == IpAddr::V4(std::net::Ipv4Addr::LOCALHOST) && a.port() > 0);
        Ok(Some(Self {
            cfg: cfg.clone(),
            api_key,
            tls: TlsConnector::from(Arc::new(tls)),
            state: Mutex::default(),
            permits: Semaphore::new(cfg.concurrent),
            salt: hmac::Key::generate(hmac::HMAC_SHA256, &ring::rand::SystemRandom::new())
                .map_err(|_| ProviderError::Configuration)?,
            mock_addr,
        }))
    }

    fn build_request(&self, ip_text: &str) -> Result<Request<Empty<Bytes>>, ProviderError> {
        let path = match &self.api_key {
            Some(key) => format!("/v3/{ip_text}?key={}", key.as_str()),
            None => format!("/v3/{ip_text}"),
        };
        Request::get(path)
            .header(header::HOST, "proxycheck.io")
            .header(header::USER_AGENT, "Nemo-Gateway/0.9")
            .header(header::ACCEPT, "application/json")
            .header(header::CONNECTION, "close")
            .body(Empty::new())
            .map_err(|_| ProviderError::Configuration)
    }

    async fn fetch_once(&self, ip_text: &str) -> Result<RiskObservation, ProviderError> {
        let request = self.build_request(ip_text)?;
        if let Some(addr) = self.mock_addr {
            let tcp = TcpStream::connect(addr)
                .await
                .map_err(|_| ProviderError::Unavailable)?;
            return self.exchange(tcp, request, ip_text).await;
        }
        let addr = tokio::net::lookup_host(("proxycheck.io", 443))
            .await
            .map_err(|_| ProviderError::Unavailable)?
            .find(|candidate| routable_external_ip(candidate.ip()).is_some())
            .ok_or(ProviderError::Unavailable)?;
        let tcp = TcpStream::connect(addr)
            .await
            .map_err(|_| ProviderError::Unavailable)?;
        let tls = self
            .tls
            .connect(
                ServerName::try_from("proxycheck.io").map_err(|_| ProviderError::Configuration)?,
                tcp,
            )
            .await
            .map_err(|_| ProviderError::Unavailable)?;
        self.exchange(tls, request, ip_text).await
    }

    async fn fetch(&self, ip_text: &str) -> Result<RiskObservation, ProviderError> {
        let mut last_err = ProviderError::Unavailable;
        for attempt in 0..=self.cfg.max_retries {
            match self.fetch_once(ip_text).await {
                Ok(obs) => return Ok(obs),
                Err(ProviderError::Unavailable) if attempt < self.cfg.max_retries => {
                    last_err = ProviderError::Unavailable;
                }
                Err(err) => return Err(err),
            }
        }
        Err(last_err)
    }

    async fn exchange<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        &self,
        io: T,
        request: Request<Empty<Bytes>>,
        ip_text: &str,
    ) -> Result<RiskObservation, ProviderError> {
        let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
            .await
            .map_err(|_| ProviderError::Unavailable)?;
        let ttl = self.cfg.cache_ttl_seconds;
        let consume = async {
            let resp = tx
                .send_request(request)
                .await
                .map_err(|_| ProviderError::Unavailable)?;
            if resp.status() == 429 {
                return Err(ProviderError::RateLimited);
            }
            if resp.status() != 200 || resp.headers().contains_key(header::CONTENT_ENCODING) {
                return Err(ProviderError::Unavailable);
            }
            let body = Limited::new(resp.into_body(), 65_536)
                .collect()
                .await
                .map_err(|_| ProviderError::Schema)?
                .to_bytes();
            parse_proxycheck_v3(ip_text, &body, epoch_secs().saturating_add(ttl))
        };
        tokio::pin!(consume);
        tokio::select! {
            res = &mut consume => res,
            done = conn => {
                done.map_err(|_| ProviderError::Unavailable)?;
                consume.await
            }
        }
    }

    pub async fn lookup(&self, ip: IpAddr) -> Result<RiskObservation, ProviderError> {
        let Some(external_ip) = routable_external_ip(ip) else {
            return Err(ProviderError::Unavailable);
        };
        let ip_text = external_ip.to_string();
        let tag: [u8; 32] = hmac::sign(&self.salt, ip_text.as_bytes())
            .as_ref()
            .try_into()
            .expect("HMAC-SHA256");
        let slot = {
            let mut state = self.state.lock().map_err(|_| ProviderError::Unavailable)?;
            if state.entries.len() >= self.cfg.max_entries && !state.entries.contains_key(&tag) {
                let oldest = state
                    .entries
                    .iter()
                    .filter(|(_, entry)| Arc::strong_count(&entry.slot) == 1)
                    .min_by_key(|(_, entry)| entry.last_access)
                    .map(|(k, _)| *k)
                    .ok_or(ProviderError::Busy)?;
                state.entries.remove(&oldest);
                state.evictions = state.evictions.saturating_add(1);
            }
            let entry = state.entries.entry(tag).or_insert_with(|| CacheEntry {
                slot: Default::default(),
                last_access: Instant::now(),
            });
            entry.last_access = Instant::now();
            entry.slot.clone()
        };

        let mut guard = slot.lock().await;
        if let Some((expires_at, cached)) = &*guard {
            if Instant::now() < *expires_at {
                if let Ok(mut state) = self.state.lock() {
                    state.cache_hits = state.cache_hits.saturating_add(1);
                }
                return *cached;
            }
        }

        let _permit = self
            .permits
            .try_acquire()
            .map_err(|_| ProviderError::Busy)?;
        let started = Instant::now();
        {
            let mut state = self.state.lock().map_err(|_| ProviderError::Unavailable)?;
            state.cache_misses = state.cache_misses.saturating_add(1);
            if state.circuit_until.is_some_and(|until| started < until) {
                return Err(ProviderError::CircuitOpen);
            }
            let day = epoch_secs() / 86_400;
            if day > state.day_index {
                state.daily_used = 0;
                state.day_index = day;
            }
            if day >= state.month_start_day + 31 {
                state.monthly_used = 0;
                state.month_start_day = day;
            }
            if state.daily_used >= self.cfg.daily_quota
                || state.monthly_used >= self.cfg.monthly_quota
            {
                return Err(ProviderError::QuotaExceeded);
            }
            state.daily_used += 1;
            state.monthly_used += 1;
            state.requests += 1;
        }

        let result = timeout(
            Duration::from_millis(self.cfg.timeout_ms),
            self.fetch(&ip_text),
        )
        .await
        .unwrap_or(Err(ProviderError::Timeout));

        let mut state = self.state.lock().map_err(|_| ProviderError::Unavailable)?;
        state.latency_us_total = state
            .latency_us_total
            .saturating_add(started.elapsed().as_micros() as u64);
        if result.is_err() {
            state.errors += 1;
            state.consecutive_failures = state.consecutive_failures.saturating_add(1);
            if state.consecutive_failures >= 3 || matches!(result, Err(ProviderError::RateLimited))
            {
                state.circuit_until = Some(Instant::now() + Duration::from_secs(60));
            }
        } else {
            state.consecutive_failures = 0;
        }
        let ttl = if result.is_err() {
            5
        } else {
            self.cfg.cache_ttl_seconds
        };
        *guard = Some((Instant::now() + Duration::from_secs(ttl), result));
        result
    }

    pub fn sweep_expired(&self) {
        let now = Instant::now();
        if let Ok(mut s) = self.state.lock() {
            let ttl = Duration::from_secs(self.cfg.cache_ttl_seconds);
            s.entries.retain(|_, entry| {
                Arc::strong_count(&entry.slot) > 1
                    || now.saturating_duration_since(entry.last_access) <= ttl
            });
        }
    }

    pub fn metrics(&self) -> serde_json::Value {
        let Ok(s) = self.state.lock() else {
            return serde_json::Value::Null;
        };
        let failure_rate = if s.requests > 0 {
            (s.errors as f64) / (s.requests as f64)
        } else {
            0.0
        };
        serde_json::json!({
            "requests": s.requests,
            "cache_hits": s.cache_hits,
            "cache_misses": s.cache_misses,
            "evictions": s.evictions,
            "errors": s.errors,
            "failure_rate": (failure_rate * 10000.0).round() / 10000.0,
            "latency_us_total": s.latency_us_total,
            "daily_used": s.daily_used,
            "monthly_used": s.monthly_used,
            "circuit_open": s.circuit_until.is_some_and(|t| t > Instant::now()),
            "cached_entries": s.entries.len(),
        })
    }
}

fn parse_proxycheck_v3(
    ip_text: &str,
    bytes: &[u8],
    expires_unix: u64,
) -> Result<RiskObservation, ProviderError> {
    let json: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| ProviderError::Schema)?;
    let status = json["status"].as_str().unwrap_or("");
    if !matches!(status, "ok" | "warning") {
        return Err(ProviderError::Schema);
    }
    let detections = &json[ip_text]["detections"];
    if !detections.is_object() {
        return Err(ProviderError::Schema);
    }
    let req_bool = |field: &str| detections[field].as_bool().ok_or(ProviderError::Schema);
    let proxy = req_bool("proxy")?;
    let vpn = req_bool("vpn")?;
    let hosting = req_bool("hosting")?;
    let tor = req_bool("tor")?;
    let compromised = detections["compromised"].as_bool().unwrap_or(false);
    let risk_score = detections["risk"]
        .as_u64()
        .filter(|&n| n <= 100)
        .map(|n| n as u8);
    let confidence = match detections["confidence"].as_u64() {
        Some(75..=100) => Confidence::High,
        Some(40..=74) => Confidence::Medium,
        Some(_) => Confidence::Low,
        None => Confidence::Medium,
    };
    Ok(RiskObservation {
        proxy,
        vpn,
        hosting,
        tor,
        shared_nat_or_mobile: false,
        authorized_qa_tunnel: false,
        allowlisted: false,
        denylisted: false,
        known_abuse: compromised,
        reputation_score: risk_score,
        confidence,
        provider_available: true,
        expires_unix,
    })
}

pub struct SecurityIntelligence {
    policy: RiskPolicy,
    local_db: RwLock<LocalIpDatabase>,
    proxycheck: Option<ProxyCheckProvider>,
    decisions: [AtomicU64; 5],
}

impl fmt::Debug for SecurityIntelligence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecurityIntelligence { .. }")
    }
}

impl SecurityIntelligence {
    pub fn new(cfg: &SecurityProvidersConfig) -> io::Result<Self> {
        if !cfg.policy.valid() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid security risk policy",
            ));
        }
        let local_db = LocalIpDatabase::load(cfg.local_ip_db.as_deref())?;
        let proxycheck = ProxyCheckProvider::new(&cfg.proxycheck).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid ProxyCheck provider configuration",
            )
        })?;
        Ok(Self {
            policy: cfg.policy.clone(),
            local_db: RwLock::new(local_db),
            proxycheck,
            decisions: Default::default(),
        })
    }

    pub fn reload_local_db(&self, path: Option<&Path>) -> io::Result<()> {
        let next = LocalIpDatabase::load(path)?;
        *self.local_db.write().unwrap_or_else(|e| e.into_inner()) = next;
        Ok(())
    }

    pub fn sweep_expired(&self) {
        if let Some(ref pc) = self.proxycheck {
            pc.sweep_expired();
        }
    }

    pub async fn assess(
        &self,
        ip: IpAddr,
        failed_logins: u8,
        registration_attempt: bool,
        atypical_session: bool,
        country_change: bool,
    ) -> RiskDecision {
        let now = epoch_secs();
        let mut observation = self
            .local_db
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .classify(ip, now)
            .unwrap_or_default();

        if !observation.authorized_qa_tunnel && !observation.allowlisted && !observation.denylisted
        {
            if let Some(provider) = &self.proxycheck {
                if let Ok(remote) = provider.lookup(ip).await {
                    observation.proxy |= remote.proxy;
                    observation.vpn |= remote.vpn;
                    observation.hosting |= remote.hosting;
                    observation.tor |= remote.tor;
                    observation.known_abuse |= remote.known_abuse;
                    observation.reputation_score =
                        observation.reputation_score.max(remote.reputation_score);
                    observation.confidence = observation.confidence.max(remote.confidence);
                    observation.provider_available = true;
                    observation.expires_unix = remote.expires_unix;
                }
            }
        }

        let decision = self.policy.evaluate(RiskContext {
            observation,
            failed_logins,
            registration_attempt,
            atypical_session,
            country_change,
            local_abuse_cooldown: false,
        });
        self.decisions[decision.action as usize].fetch_add(1, Relaxed);
        decision
    }

    pub fn snapshot(&self) -> serde_json::Value {
        serde_json::json!({
            "proxycheck": self.proxycheck.as_ref().map(ProxyCheckProvider::metrics),
            "decisions": {
                "allow": self.decisions[RiskAction::Allow as usize].load(Relaxed),
                "observe": self.decisions[RiskAction::Observe as usize].load(Relaxed),
                "rate_limit": self.decisions[RiskAction::RateLimit as usize].load(Relaxed),
                "require_verification": self.decisions[RiskAction::RequireVerification as usize].load(Relaxed),
                "temporary_restriction": self.decisions[RiskAction::TemporaryRestriction as usize].load(Relaxed),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn mock_proxycheck(
        status: u16,
        body: String,
    ) -> (ProxyCheckProvider, tokio::task::JoinHandle<String>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut provider = ProxyCheckProvider::new(&ProxyCheckSettings {
            enabled: true,
            timeout_ms: 200,
            max_retries: 0,
            daily_quota: 2,
            monthly_quota: 10,
            ..Default::default()
        })
        .unwrap()
        .unwrap();
        provider.mock_addr = Some(addr);
        let handle = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req = Vec::new();
            while !req.ends_with(b"\r\n\r\n") {
                req.push(sock.read_u8().await.unwrap());
                assert!(req.len() < 2048);
            }
            if status == 0 {
                tokio::time::sleep(Duration::from_millis(350)).await;
            } else {
                let resp = format!(
                    "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
            String::from_utf8(req).unwrap()
        });
        (provider, handle)
    }

    #[test]
    fn internal_cgnat_and_private_ips_never_leave_process() {
        for internal in [
            "127.0.0.1",
            "10.8.0.1",
            "100.64.12.34",
            "169.254.169.254",
            "172.16.0.1",
            "192.168.1.1",
            "198.19.0.1",
            "203.0.113.1",
            "::1",
            "::ffff:127.0.0.1",
            "fc00::1",
            "fe80::1",
            "2001:db8::1",
        ] {
            assert!(routable_external_ip(internal.parse().unwrap()).is_none());
        }
        assert!(routable_external_ip("8.8.8.8".parse().unwrap()).is_some());
        assert!(routable_external_ip("2606:4700:4700::1111".parse().unwrap()).is_some());

        let db = LocalIpDatabase::default();
        let obs = db.classify("100.64.1.1".parse().unwrap(), 1000).unwrap();
        assert!(obs.shared_nat_or_mobile);
    }

    #[tokio::test]
    async fn proxycheck_v3_coalescing_quota_circuit_breaker_and_local_db() {
        let dir = std::env::temp_dir().join(format!("nemo-ipdb-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("ipdb.json");
        std::fs::write(
            &db_path,
            r#"[{"cidr":"10.8.0.0/24","kind":"qa_wireguard"},{"cidr":"1.1.1.0/24","kind":"university"},{"cidr":"198.51.100.99/32","kind":"denylist"}]"#,
        )
        .unwrap();
        let local_db = LocalIpDatabase::load(Some(&db_path)).unwrap();
        assert!(
            local_db
                .classify("10.8.0.5".parse().unwrap(), 10)
                .unwrap()
                .authorized_qa_tunnel
        );
        assert!(
            local_db
                .classify("198.51.100.99".parse().unwrap(), 10)
                .unwrap()
                .denylisted
        );
        std::fs::remove_dir_all(dir).unwrap();

        let payload = r#"{"status":"ok","8.8.8.8":{"detections":{"proxy":false,"vpn":true,"hosting":true,"tor":false,"compromised":false,"risk":45,"confidence":85}}}"#;
        let (mut provider, h) = mock_proxycheck(200, payload.into()).await;
        provider.api_key = Some(Zeroizing::new("secret_pc_key".into()));
        provider.cfg.daily_quota = 1;

        let ip: IpAddr = "8.8.8.8".parse().unwrap();
        let (r1, r2) = tokio::join!(provider.lookup(ip), provider.lookup(ip));
        let obs = r1.unwrap();
        assert!(obs.vpn && obs.hosting && !obs.proxy && obs.reputation_score == Some(45));
        assert_eq!(obs.confidence, Confidence::High);
        assert!(r2.is_ok());

        let raw_req = h.await.unwrap();
        assert!(raw_req.starts_with("GET /v3/8.8.8.8?key=secret_pc_key "));
        let metrics_str = provider.metrics().to_string();
        assert!(!metrics_str.contains("secret_pc_key"));
        assert_eq!(provider.metrics()["cache_hits"], 1);

        let slot = provider
            .state
            .lock()
            .unwrap()
            .entries
            .values()
            .next()
            .unwrap()
            .slot
            .clone();
        slot.lock().await.as_mut().unwrap().0 = Instant::now();
        assert_eq!(provider.lookup(ip).await, Err(ProviderError::QuotaExceeded));

        let (p429, h429) = mock_proxycheck(429, "{}".into()).await;
        assert_eq!(p429.lookup(ip).await, Err(ProviderError::RateLimited));
        assert_eq!(
            p429.lookup("1.0.0.1".parse().unwrap()).await,
            Err(ProviderError::CircuitOpen)
        );
        h429.await.unwrap();
    }
}
