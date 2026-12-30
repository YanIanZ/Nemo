use std::{fmt, io, path::PathBuf};

use hyper::StatusCode;
use rand::{distributions::Alphanumeric, Rng};
use subtle::ConstantTimeEq;
#[cfg(unix)]
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};
use zeroize::Zeroizing;

// Kelp permits 10 seconds per operation and pauses 100 ms between requests.
pub const CONTROL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(11);

pub struct LoginResult {
    pub ticket: Zeroizing<String>,
    pub refresh: Option<Zeroizing<String>>,
}

impl fmt::Debug for LoginResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LoginResult([REDACTED])")
    }
}

impl LoginResult {
    pub fn body(&self) -> String {
        serde_json::json!({
            "status": "success", "message": "Account validated.", "token": &*self.ticket,
            "url": "", "accountType": "growtopia", "accountAge": 2,
        })
        .to_string()
    }
}

pub const SESSION_COOKIE: &str = "__Host-nemo_session";

fn cookie_safe(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte))
}

pub fn saved_session(headers: &hyper::HeaderMap) -> Result<Option<&str>, StatusCode> {
    credentials(headers).map(|c| c.saved)
}

pub fn form_cookie(headers: &hyper::HeaderMap) -> Option<&str> {
    cookie(headers, "__Host-nemo_form=")
        .ok()
        .flatten()
        .filter(|s| s.len() == 48 && s.bytes().all(|b| b.is_ascii_alphanumeric()))
}

// Both names share a random suffix. A delayed deletion can therefore
// only affect the generation that sent the request. Accept legacy names
// during upgrades, but never combine generations.
#[derive(Default)]
pub struct Credentials<'a> {
    pub suffix: &'a str,
    pub saved: Option<&'a str>,
    pub handle: Option<&'a str>,
}

impl fmt::Debug for Credentials<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credentials([REDACTED])")
    }
}

pub fn credentials(headers: &hyper::HeaderMap) -> Result<Credentials<'_>, StatusCode> {
    let mut result = Credentials::default();
    for item in pairs(headers) {
        let item = item?;
        let (name, value) = item.split_once('=').unwrap_or((item, ""));
        let (suffix, slot) = if let Some(s) = name.strip_prefix(SESSION_COOKIE) {
            (s, &mut result.saved)
        } else if let Some(s) = name.strip_prefix(crate::logout::PREFIX) {
            (s, &mut result.handle)
        } else {
            continue;
        };
        if !(suffix.is_empty()
            || (suffix.len() == 25
                && suffix.starts_with('-')
                && suffix[1..].bytes().all(|b| b.is_ascii_alphanumeric())))
            || !cookie_safe(value)
            || slot.replace(value).is_some()
            || (result.saved.is_some() && result.handle.is_some() && result.suffix != suffix)
        {
            return Err(StatusCode::FORBIDDEN);
        }
        result.suffix = suffix;
    }
    Ok(result)
}

fn pairs(headers: &hyper::HeaderMap) -> impl Iterator<Item = Result<&str, StatusCode>> {
    headers.get_all(hyper::header::COOKIE).iter().flat_map(|h| {
        let raw = h.to_str().map_err(|_| StatusCode::FORBIDDEN);
        raw.unwrap_or("")
            .split(';')
            .map(move |pair| raw.map(|_| pair.trim()))
    })
}

fn cookie<'a>(headers: &'a hyper::HeaderMap, prefix: &str) -> Result<Option<&'a str>, StatusCode> {
    let mut found = None;
    for item in pairs(headers) {
        if let Some(token) = item?.strip_prefix(prefix) {
            if !cookie_safe(token) || found.replace(token).is_some() {
                return Err(StatusCode::FORBIDDEN);
            }
        }
    }
    Ok(found)
}

// Strict, non-lossy application/x-www-form-urlencoded decoder into zeroized buffer.
fn decode_form_value(raw: &[u8]) -> Result<Zeroizing<String>, StatusCode> {
    let mut buf = Zeroizing::new(raw.to_vec());
    for i in 0..buf.len() {
        if buf[i] == b'%'
            && !buf
                .get(i + 1..i + 3)
                .is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        if buf[i] == b'+' {
            buf[i] = b' ';
        }
    }
    let decoded = Zeroizing::new(percent_encoding::percent_decode(&buf).collect::<Vec<_>>());
    let text = std::str::from_utf8(&decoded).map_err(|_| StatusCode::BAD_REQUEST)?;
    if text.chars().any(char::is_control) {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(Zeroizing::new(text.to_owned()))
}

#[test]
fn ambiguous_session_is_not_expiry() {
    use hyper::header::COOKIE;
    let mut headers = hyper::HeaderMap::new();
    assert_eq!(saved_session(&headers), Ok(None));
    headers.append(COOKIE, "__Host-nemo_session=one".parse().unwrap());
    assert_eq!(saved_session(&headers), Ok(Some("one")));
    headers.append(COOKIE, "__Host-nemo_session=two".parse().unwrap());
    assert_eq!(saved_session(&headers), Err(StatusCode::FORBIDDEN));
    headers.insert(COOKIE, "__Host-nemo_session=".parse().unwrap());
    assert_eq!(saved_session(&headers), Err(StatusCode::FORBIDDEN));
}

// Classify raw dashboard lines or a URL-encoded form key. No values escape.
pub fn native_field_pair(body: &[u8]) -> bool {
    fn pair(text: &str) -> bool {
        let (mut name, mut secret) = (false, false);
        for line in text.trim_end_matches('\0').lines() {
            if let Some((key, value)) = line.split_once('|') {
                name |= key.eq_ignore_ascii_case("tankIDName") && !value.is_empty();
                secret |= key.eq_ignore_ascii_case("tankIDPass") && !value.is_empty();
            }
        }
        name && secret
    }
    std::str::from_utf8(body).is_ok_and(pair)
        || form_urlencoded::parse(body).any(|(key, _)| pair(&key))
}

#[test]
fn dashboard_field_presence_only() {
    assert!(native_field_pair(b"tankIDName|fixture\ntankIDPass|dummy\0"));
    assert!(native_field_pair(
        b"tankIDName%7Cfixture%0AtankIDPass%7Cdummy="
    ));
    assert!(!native_field_pair(b"tankIDName|fixture\ntankIDPass|\0"));
}

// Diagnostic only. Never use client-supplied fields as proof of identity.
pub fn refresh_shape(body: &[u8]) -> &'static str {
    fn pair(body: &[u8]) -> bool {
        let (mut refresh, mut data) = (false, false);
        for (key, value) in form_urlencoded::parse(body) {
            if !value.is_empty() {
                refresh |= key == "refreshToken";
                data |= key == "clientData";
            }
        }
        refresh && data
    }
    if body.is_empty() {
        return "empty";
    }
    if let Ok(serde_json::Value::Object(fields)) = serde_json::from_slice(body) {
        return if ["refreshToken", "clientData"].iter().all(|key| {
            fields
                .get(*key)
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.is_empty())
        }) {
            "json"
        } else {
            "other"
        };
    }
    if pair(body) {
        return "form";
    }
    let mut fields = form_urlencoded::parse(body);
    if let Some((key, _)) = fields.next() {
        if fields.next().is_none() && pair(key.as_bytes()) {
            return "wrapped_form";
        }
    }
    "other"
}

#[test]
fn refresh_shapes_are_fixed_labels() {
    assert_eq!(refresh_shape(b"refreshToken=a&clientData=b"), "form");
    assert_eq!(
        refresh_shape(b"refreshToken%3Da%26clientData%3Db="),
        "wrapped_form"
    );
    assert_eq!(
        refresh_shape(br#"{"refreshToken":"a","clientData":"b"}"#),
        "json"
    );
    assert_eq!(refresh_shape(b"refreshToken=a&clientData="), "other");
    assert_eq!(refresh_shape(b""), "empty");
}

pub struct Gateway {
    pub logouts: crate::logout::Logouts,
    pub attempts: crate::identity::Attempts,
    pub intel: std::sync::Arc<crate::intelligence::SecurityIntelligence>,
    pub turnstile: std::sync::Arc<crate::cloudflare::TurnstileVerifier>,
    devices: crate::device::Guard,
    socket: PathBuf,
    worker: tokio::sync::Semaphore,
    authority: String,
    redirects: std::sync::Mutex<std::collections::HashMap<[u8; 32], std::time::Instant>>,
}

impl fmt::Debug for Gateway {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Gateway")
            .field("authority", &self.authority)
            .finish_non_exhaustive()
    }
}

// Versioned op 5 is logout. Never retry native resume with a legacy frame.
const NATIVE_RESUME: u8 = 6;

// The native QA client posts newline-separated saved fields. Ignore legacy passwords.
fn native_fields(body: &[u8]) -> Option<(&str, &str)> {
    let mut name = None;
    let mut grant = None;
    let text = std::str::from_utf8(body).ok()?;
    for line in text.strip_suffix('\0').unwrap_or(text).lines() {
        let Some((key, value)) = line.split_once('|') else {
            continue;
        };
        if key.eq_ignore_ascii_case("tankIDName") && name.replace(value).is_some() {
            return None;
        }
        if key.eq_ignore_ascii_case("tankIDPass") && grant.replace(value).is_some() {
            return None;
        }
    }
    let name = name?;
    let grant = grant?.strip_prefix("K1.")?;
    ((3..=20).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_alphanumeric())
        && grant.starts_with("cf1.")
        && cookie_safe(grant))
    .then_some((name, grant))
}

impl Gateway {
    pub async fn native_resume(
        &self,
        body: &[u8],
        ip: std::net::IpAddr,
        form: Option<&str>,
    ) -> Result<Option<Zeroizing<String>>, StatusCode> {
        let Some((name, grant)) = native_fields(body) else {
            return Ok(None);
        };
        let normalized = crate::identity::Username::parse(name)?;
        let (acct, sub, _) = self.attempts.check(&normalized, ip)?;
        let key = form
            .map(str::to_owned)
            .unwrap_or_else(|| rand::random::<u128>().to_string());
        self.devices.dashboard(&key, body);
        self.devices.check(ip, &key, false)?;
        let _permit = self
            .worker
            .try_acquire()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let outcome = self
            .operation(NATIVE_RESUME, name.as_bytes(), grant.as_bytes())
            .await;
        match outcome {
            Ok(result) if cookie_safe(&result.ticket) => {
                self.attempts.finish(acct, sub, None, StatusCode::OK);
                Ok(Some(result.ticket))
            }
            Ok(_) => Err(StatusCode::BAD_GATEWAY),
            Err(StatusCode::UNAUTHORIZED) => Ok(None),
            Err(status) => Err(status),
        }
    }

    pub fn new(
        socket: PathBuf,
        authority: String,
        intel: std::sync::Arc<crate::intelligence::SecurityIntelligence>,
        turnstile: std::sync::Arc<crate::cloudflare::TurnstileVerifier>,
    ) -> Self {
        Self {
            socket,
            worker: tokio::sync::Semaphore::new(1),
            attempts: crate::identity::Attempts::new(),
            intel,
            turnstile,
            devices: crate::device::Guard::new(),
            authority,
            logouts: Default::default(),
            redirects: Default::default(),
        }
    }

    #[cfg(test)]
    pub fn for_test(socket: PathBuf, authority: String) -> Self {
        let intel = std::sync::Arc::new(
            crate::intelligence::SecurityIntelligence::new(&Default::default()).unwrap(),
        );
        let turnstile = std::sync::Arc::new(
            crate::cloudflare::TurnstileVerifier::new(&Default::default(), authority.clone())
                .unwrap(),
        );
        Self::new(socket, authority, intel, turnstile)
    }

    // A WebKit redirect can lose its entity headers or body. Bind a single
    // continuation to the existing session, never to a shared loopback IP.
    pub fn native_redirect(&self, cookie: &str, begin: bool) -> bool {
        use sha2::{Digest, Sha256};
        let key: [u8; 32] = Sha256::digest(cookie.as_bytes()).into();
        let Ok(mut pending) = self.redirects.lock() else {
            return false;
        };
        pending.retain(|_, t| t.elapsed() < std::time::Duration::from_secs(10));
        if !begin {
            return pending.remove(&key).is_some();
        }
        if pending.len() >= 64 && !pending.contains_key(&key) {
            return false;
        }
        pending.insert(key, std::time::Instant::now());
        true
    }

    pub fn accepts(&self, headers: &hyper::HeaderMap, check_origin: bool) -> bool {
        let mut hosts = headers.get_all(hyper::header::HOST).iter();
        if !hosts
            .next()
            .is_some_and(|h| h.as_bytes().eq_ignore_ascii_case(self.authority.as_bytes()))
            || hosts.next().is_some()
        {
            return false;
        }
        let mut origins = headers.get_all(hyper::header::ORIGIN).iter();
        !check_origin
            || (origins.next().is_none_or(|h| {
                h.as_bytes()
                    .eq_ignore_ascii_case(format!("https://{}", self.authority).as_bytes())
            }) && origins.next().is_none())
    }

    pub fn dashboard(
        &self,
        saved: bool,
        cookie: Option<&str>,
        body: &[u8],
    ) -> hyper::Response<http_body_util::Full<hyper::body::Bytes>> {
        let token = cookie.map(str::to_owned).unwrap_or_else(|| {
            rand::rngs::OsRng
                .sample_iter(Alphanumeric)
                .take(48)
                .map(char::from)
                .collect()
        });
        let resume = if saved {
            r#"<form class="resume" method="post" action="/player/growid/login/validate">
<input type="hidden" name="_token" value="{{FORM_TOKEN}}">
<button name="type" value="resume">Use saved login</button>
</form>"#
        } else {
            ""
        };
        self.devices.dashboard(&token, body);
        let nonce: String = rand::rngs::OsRng
            .sample_iter(Alphanumeric)
            .take(32)
            .map(char::from)
            .collect();
        let (ts_script, ts_widget, csp) = if let Some(site_key) = self.turnstile.site_key() {
            (
                format!(
                    r#"<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer nonce="{nonce}"></script>"#
                ),
                format!(r#"<div class="cf-turnstile" data-sitekey="{site_key}"></div>"#),
                format!(
                    "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; style-src 'unsafe-inline'; script-src 'nonce-{nonce}' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com"
                ),
            )
        } else {
            (
                String::new(),
                String::new(),
                format!(
                    "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; style-src 'unsafe-inline'; script-src 'nonce-{nonce}'"
                ),
            )
        };
        let page = include_str!("dashboard.html")
            .replace("{{NONCE}}", &nonce)
            .replace("{{TURNSTILE_SCRIPT}}", &ts_script)
            .replace("{{TURNSTILE_WIDGET}}", &ts_widget)
            .replace("{{SAVED_FORM}}", resume)
            .replace("{{FORM_TOKEN}}", &token);
        let mut response = super::html(StatusCode::OK, page);
        response
            .headers_mut()
            .insert(hyper::header::CONTENT_SECURITY_POLICY, csp.parse().unwrap());
        response.headers_mut().append(
            hyper::header::SET_COOKIE,
            format!("__Host-nemo_form={token}; Path=/; Secure; HttpOnly; SameSite=Strict")
                .parse()
                .unwrap(),
        );
        response
    }

    pub async fn login(
        &self,
        body: &[u8],
        saved: Option<&str>,
        cookie: Option<&str>,
        ip: std::net::IpAddr,
        country: Option<&str>,
    ) -> Result<LoginResult, StatusCode> {
        if body.is_empty() {
            return Err(StatusCode::BAD_REQUEST);
        }
        let mut form = std::collections::BTreeMap::new();
        for pair in body.split(|&b| b == b'&') {
            let pos = pair
                .iter()
                .position(|&b| b == b'=')
                .ok_or(StatusCode::BAD_REQUEST)?;
            let key = std::str::from_utf8(&pair[..pos]).map_err(|_| StatusCode::BAD_REQUEST)?;
            if !matches!(
                key,
                "_token" | "growId" | "password" | "type" | "cf-turnstile-response"
            ) || form.contains_key(key)
            {
                return Err(StatusCode::BAD_REQUEST);
            }
            form.insert(key, decode_form_value(&pair[pos + 1..])?);
        }
        let token = form.get("_token").ok_or(StatusCode::FORBIDDEN)?;
        if !bool::from(
            token
                .as_bytes()
                .ct_eq(cookie.ok_or(StatusCode::FORBIDDEN)?.as_bytes()),
        ) {
            return Err(StatusCode::FORBIDDEN);
        }
        if form
            .get("type")
            .is_some_and(|value| value.as_str() == "resume")
        {
            if form.len() != 2 {
                return Err(StatusCode::BAD_REQUEST);
            }
            self.devices.check(ip, token, false)?;
            return self.resume(saved).await;
        }
        let raw_name = form.get("growId").ok_or(StatusCode::BAD_REQUEST)?;
        let normalized = crate::identity::Username::parse(raw_name)?;
        let name = raw_name.as_bytes();
        let password = form
            .get("password")
            .ok_or(StatusCode::BAD_REQUEST)?
            .as_bytes();
        if !(12..=128).contains(&password.len()) {
            return Err(StatusCode::BAD_REQUEST);
        }
        let action = form.get("type").map(|value| value.as_str());
        if !matches!(action, Some("reg" | "log")) {
            return Err(StatusCode::BAD_REQUEST);
        }
        // Account & subnet brute-force / spray checks run before touching the Kelp Argon2id worker.
        let is_reg = action == Some("reg");
        let (account_tag, subnet_tag, prior_failures) = self.attempts.check(&normalized, ip)?;
        self.devices.check(ip, token, is_reg)?;

        // Optional local IP DB + ProxyCheck risk assessment and Turnstile verification.
        let risk = self
            .intel
            .assess(ip, prior_failures, is_reg, false, false)
            .await;
        if risk.action == crate::risk::RiskAction::TemporaryRestriction {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        if risk.action == crate::risk::RiskAction::RateLimit {
            self.devices.check(ip, token, true)?;
        }
        let cf_token = form.get("cf-turnstile-response").map(|v| v.as_str());
        match self
            .turnstile
            .verify(
                cf_token,
                ip,
                risk.action == crate::risk::RiskAction::RequireVerification,
            )
            .await
        {
            crate::cloudflare::TurnstileOutcome::NotRequired
            | crate::cloudflare::TurnstileOutcome::Verified => {}
            crate::cloudflare::TurnstileOutcome::FallbackRateLimit => {
                self.devices.check(ip, token, true)?;
            }
            crate::cloudflare::TurnstileOutcome::MissingOrInvalidToken => {
                return Err(StatusCode::FORBIDDEN);
            }
            crate::cloudflare::TurnstileOutcome::ProviderUnavailable => {
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
        }

        let _permit = self
            .worker
            .try_acquire()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let result = async {
            if is_reg {
                self.operation(1, name, password).await?;
            }
            self.operation(3, name, password).await
        }
        .await;
        let status = result.as_ref().map_or_else(|&e| e, |_| StatusCode::OK);
        let post_signals = self
            .attempts
            .finish(account_tag, subnet_tag, country, status);
        if post_signals.atypical_session || post_signals.country_change {
            let _ = self
                .intel
                .assess(
                    ip,
                    post_signals.prior_failures,
                    false,
                    post_signals.atypical_session,
                    post_signals.country_change,
                )
                .await;
        }
        result
    }

    pub async fn refresh(
        &self,
        ip: std::net::IpAddr,
        form: Option<&str>,
        body: &[u8],
        saved: Option<&str>,
    ) -> Result<LoginResult, StatusCode> {
        // Native HTTP stacks may have a different cookie jar from the dashboard.
        let key = form.or(saved).ok_or(StatusCode::UNAUTHORIZED)?;
        self.devices.dashboard(key, body);
        self.devices.check(ip, key, false)?;
        self.resume(saved).await
    }

    async fn resume(&self, token: Option<&str>) -> Result<LoginResult, StatusCode> {
        let token = token
            .filter(|value| cookie_safe(value))
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let _permit = self
            .worker
            .try_acquire()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let result = self.operation(4, &[], token.as_bytes()).await?;
        self.logouts.forget(token);
        Ok(result)
    }

    pub async fn logout(&self, token: &str) -> Result<(), StatusCode> {
        self.native_redirect(token, false);
        let _permit = self
            .worker
            .try_acquire()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let result = self.operation(5, &[], token.as_bytes()).await.map(|_| ());
        if matches!(result, Ok(()) | Err(StatusCode::UNAUTHORIZED)) {
            self.logouts.forget(token);
        }
        result
    }

    async fn operation(
        &self,
        op: u8,
        name: &[u8],
        secret: &[u8],
    ) -> Result<LoginResult, StatusCode> {
        tokio::time::timeout(CONTROL_TIMEOUT, self.control(op, name, secret))
            .await
            .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
            .ok_or(StatusCode::UNAUTHORIZED)
    }

    #[cfg(unix)]
    fn current_euid() -> u32 {
        extern "C" {
            fn geteuid() -> u32;
        }
        // SAFETY: POSIX geteuid() takes no arguments, touches no memory, and is always thread-safe and infallible.
        unsafe { geteuid() }
    }

    #[cfg(unix)]
    pub fn socket_ready(&self) -> bool {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let uid = Self::current_euid();
        self.socket
            .symlink_metadata()
            .is_ok_and(|meta| meta.file_type().is_socket() && meta.uid() == uid)
    }

    #[cfg(not(unix))]
    pub fn socket_ready(&self) -> bool {
        false
    }

    #[cfg(unix)]
    async fn control(
        &self,
        op: u8,
        name: &[u8],
        password: &[u8],
    ) -> io::Result<Option<LoginResult>> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let deny = || {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "untrusted control endpoint",
            )
        };
        let uid = Self::current_euid();
        let endpoint = self.socket.symlink_metadata()?;
        if !endpoint.file_type().is_socket()
            || endpoint.uid() != uid
            || name.len() > 20
            || password.len() > 128
        {
            return Err(deny());
        }
        let mut stream = UnixStream::connect(&self.socket).await?;
        if stream.peer_cred()?.uid() != uid {
            return Err(deny());
        }
        stream
            .write_all(&[0xff, 1, op, name.len() as u8, password.len() as u8])
            .await?;
        stream.write_all(name).await?;
        stream.write_all(password).await?;
        let length = stream.read_u8().await?;
        if length == 0 {
            return Ok(None);
        }
        if matches!(op, 1 | 5) {
            if length != 1 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid control acknowledgement",
                ));
            }
            return Ok(Some(LoginResult {
                ticket: Zeroizing::new(String::new()),
                refresh: None,
            }));
        }
        let ticket = Self::read_token(&mut stream, length).await?;
        if ticket.as_bytes() == password {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid game ticket",
            ));
        }
        let refresh = if matches!(op, 3 | 4) {
            let length = stream.read_u8().await?;
            let token = Self::read_token(&mut stream, length).await?;
            if !cookie_safe(&token) || token == ticket || token.as_bytes() == password {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid browser session",
                ));
            }
            Some(token)
        } else {
            None
        };
        Ok(Some(LoginResult { ticket, refresh }))
    }

    #[cfg(unix)]
    async fn read_token(stream: &mut UnixStream, length: u8) -> io::Result<Zeroizing<String>> {
        if !(1..=128).contains(&length) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Kelp reply",
            ));
        }
        let mut token = Zeroizing::new(vec![0; length as usize]);
        stream.read_exact(&mut token).await?;
        if !token.iter().all(|byte| (33..=126).contains(byte)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Kelp token",
            ));
        }
        let parsed = std::str::from_utf8(&token)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        Ok(Zeroizing::new(parsed.to_owned()))
    }

    #[cfg(not(unix))]
    async fn control(&self, _: u8, _: &[u8], _: &[u8]) -> io::Result<Option<LoginResult>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Unix control socket unavailable",
        ))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use tokio::net::UnixListener;

    #[test]
    fn strict_form_decoding_and_secret_debug_redaction() {
        for bad in [
            b"%".as_slice(),
            b"%0",
            b"%xz",
            b"%FF",
            b"%00",
            b"a%0Db",
            b"a%0Ab",
        ] {
            assert_eq!(decode_form_value(bad), Err(StatusCode::BAD_REQUEST));
        }
        assert_eq!(decode_form_value(b"ab+%2B%25").unwrap().as_str(), "ab +%");

        let result = LoginResult {
            ticket: Zeroizing::new("secret-ticket-123".into()),
            refresh: Some(Zeroizing::new("secret-refresh-456".into())),
        };
        let gateway = Gateway::for_test("/tmp/secret.sock".into(), "localhost".into());
        let creds = Credentials {
            suffix: "-secret",
            saved: Some("secret-session"),
            handle: Some("secret-handle"),
        };
        let debug_dump = format!("{result:?} {gateway:?} {creds:?}");
        for forbidden in [
            "secret-ticket-123",
            "secret-refresh-456",
            "secret.sock",
            "secret-session",
            "secret-handle",
        ] {
            assert!(!debug_dump.contains(forbidden));
        }
    }

    #[tokio::test]
    async fn malformed_control_responses_fail_closed() {
        // Private temporary directory, independent of any running Kelp.
        let root = std::env::temp_dir().join(format!("nemo-{}", rand::random::<u64>()));
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let socket = root.join("qa");
        let listener = UnixListener::bind(&socket).unwrap();
        let gateway = Gateway::for_test(socket.clone(), "localhost".into());
        for (op, reply) in [
            (1, &b"\x02ok"[..]),
            (5, b"\x02ok"),
            (6, b"\x03old"),
            (3, b"\x01a\x01a"),
            (3, b"\x01a\x01;"),
            (3, b"\x01a\x03x"),
            (4, b"\x03old\x03new"),
            (4, b"\x03new\x03old"),
        ] {
            let peer = async {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = [0; 8];
                stream.read_exact(&mut request).await.unwrap();
                assert_eq!(&request[..5], &[0xff, 1, op, 0, 3]);
                stream.write_all(reply).await.unwrap();
            };
            let (result, ()) = tokio::join!(gateway.control(op, b"", b"old"), peer);
            assert!(result.is_err());
        }
        let _permit = gateway.worker.try_acquire().unwrap();
        assert!(matches!(
            gateway.resume(Some("old")).await,
            Err(StatusCode::SERVICE_UNAVAILABLE)
        ));
        std::fs::remove_file(socket).unwrap();
        std::fs::remove_dir(root).unwrap();
    }
}
