//! Authentication orchestration, CSRF/Origin enforcement, account switching, recovery
//! and Kelp Control v1 gateway integration.
pub mod google;
pub mod ui;

use crate::{
    accounts::{Attempts, RefusalKind, Username},
    configuration::SessionPolicy,
    integration::{ControlReply, KelpClient, CONTROL_TIMEOUT},
    observability::RuntimeTelemetry,
    providers::{
        cloudflare::{TurnstileOutcome, TurnstileVerifier},
        risk::RiskAction,
        SecurityIntelligence,
    },
    routing::html,
    security::device,
    sessions::{cookie_safe, SessionStore},
    tickets::{LoginResult, TicketTracker},
};
use http_body_util::Full;
use hyper::{body::Bytes, header, HeaderMap, Response, StatusCode};
use rand::{distributions::Alphanumeric, Rng};
use std::{
    collections::{BTreeMap, HashMap},
    fmt,
    net::IpAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const NATIVE_RESUME: u8 = 6;

pub fn auth_budget(request_timeout: Duration) -> Duration {
    request_timeout + 2 * CONTROL_TIMEOUT + Duration::from_secs(1)
}

/// Strict, non-lossy `application/x-www-form-urlencoded` decoder into zeroized buffer.
pub fn decode_form_value(raw: &[u8]) -> Result<Zeroizing<String>, StatusCode> {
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

/// Classify raw dashboard lines or a URL-encoded form key. No values escape.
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

/// Diagnostic only. Never use client-supplied fields as proof of identity.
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

fn random_token(len: usize) -> String {
    rand::rngs::OsRng
        .sample_iter(Alphanumeric)
        .take(len)
        .map(char::from)
        .collect()
}

pub struct Gateway {
    pub google: Option<google::Google>,
    pub sessions: SessionStore,
    pub attempts: Attempts,
    pub kelp: KelpClient,
    pub tickets: Arc<TicketTracker>,
    pub intel: Arc<SecurityIntelligence>,
    pub turnstile: Arc<TurnstileVerifier>,
    pub telemetry: Arc<RuntimeTelemetry>,
    devices: device::Guard,
    pub(crate) authority: String,
    recovery_notice: Option<String>,
    redirects: Mutex<HashMap<[u8; 32], Instant>>,
}

impl fmt::Debug for Gateway {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Gateway")
            .field("authority", &self.authority)
            .finish_non_exhaustive()
    }
}

impl Gateway {
    pub fn new(
        socket: PathBuf,
        authority: String,
        policy: &SessionPolicy,
        control_limit: usize,
        intel: Arc<SecurityIntelligence>,
        turnstile: Arc<TurnstileVerifier>,
        telemetry: Arc<RuntimeTelemetry>,
    ) -> Self {
        let tickets = Arc::new(TicketTracker::default());
        Self {
            google: None,
            sessions: SessionStore::new(policy),
            attempts: Attempts::new(),
            kelp: KelpClient::new(socket, tickets.clone(), control_limit),
            tickets,
            intel,
            turnstile,
            telemetry,
            devices: device::Guard::new(),
            authority,
            recovery_notice: policy.recovery_notice.clone(),
            redirects: Mutex::default(),
        }
    }

    #[cfg(test)]
    pub fn for_test(socket: PathBuf, authority: String) -> Self {
        let intel = Arc::new(SecurityIntelligence::new(&Default::default()).unwrap());
        let turnstile =
            Arc::new(TurnstileVerifier::new(&Default::default(), authority.clone()).unwrap());
        let telemetry = Arc::new(RuntimeTelemetry::new());
        Self::new(
            socket,
            authority,
            &SessionPolicy::default(),
            1,
            intel,
            turnstile,
            telemetry,
        )
    }

    pub fn socket_ready(&self) -> bool {
        self.kelp.socket_ready()
    }

    pub fn recovery_notice(&self) -> Option<&str> {
        self.recovery_notice.as_deref()
    }

    pub fn ensure_form_token(&self, cookie: Option<&str>) -> String {
        cookie
            .map(str::to_owned)
            .unwrap_or_else(|| random_token(48))
    }

    pub fn sweep_expired(&self) {
        if let Some(google) = &self.google {
            google.sweep_expired();
        }
        self.sessions.sweep_expired();
        self.tickets.sweep_expired();
        self.attempts.sweep_expired();
        self.devices.sweep_expired();
        if let Ok(mut pending) = self.redirects.lock() {
            pending.retain(|_, t| t.elapsed() < Duration::from_secs(10));
        }
    }

    /// A WebKit redirect can lose its entity headers or body. Bind a single
    /// continuation to the existing session, never to a shared loopback IP.
    pub fn native_redirect(&self, cookie: &str, begin: bool) -> bool {
        use sha2::{Digest, Sha256};
        let key: [u8; 32] = Sha256::digest(cookie.as_bytes()).into();
        let Ok(mut pending) = self.redirects.lock() else {
            return false;
        };
        pending.retain(|_, t| t.elapsed() < Duration::from_secs(10));
        if !begin {
            return pending.remove(&key).is_some();
        }
        if pending.len() >= 64 && !pending.contains_key(&key) {
            return false;
        }
        pending.insert(key, Instant::now());
        true
    }

    pub fn accepts(&self, headers: &HeaderMap, check_origin: bool) -> bool {
        let mut hosts = headers.get_all(header::HOST).iter();
        if !hosts
            .next()
            .is_some_and(|h| h.as_bytes().eq_ignore_ascii_case(self.authority.as_bytes()))
            || hosts.next().is_some()
        {
            return false;
        }
        let mut origins = headers.get_all(header::ORIGIN).iter();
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
        notice: ui::DashboardNotice<'_>,
    ) -> Response<Full<Bytes>> {
        let token = self.ensure_form_token(cookie);
        self.devices.dashboard(&token, body);
        let nonce = random_token(32);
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
        let page = ui::render_dashboard_html(&ui::DashboardView {
            saved,
            google: self.google.is_some(),
            form_token: &token,
            nonce: &nonce,
            turnstile_script: &ts_script,
            turnstile_widget: &ts_widget,
            notice,
        });
        let csp = if self.google.is_some() {
            csp.replace(
                "form-action 'self';",
                "form-action 'self' https://accounts.google.com;",
            )
        } else {
            csp
        };
        let mut response = html(StatusCode::OK, page);
        response
            .headers_mut()
            .insert(header::CONTENT_SECURITY_POLICY, csp.parse().unwrap());
        response.headers_mut().append(
            header::SET_COOKIE,
            format!("__Host-nemo_form={token}; Path=/; Secure; HttpOnly; SameSite=Strict")
                .parse()
                .unwrap(),
        );
        response
    }

    pub async fn native_resume(
        &self,
        body: &[u8],
        ip: IpAddr,
        form: Option<&str>,
    ) -> Result<Option<Zeroizing<String>>, StatusCode> {
        let Some((name, grant)) = native_fields(body) else {
            return Ok(None);
        };
        let normalized = Username::parse(name)?;
        let (acct, sub, _) = self.attempts.check(&normalized, ip)?;
        let key = form
            .map(str::to_owned)
            .unwrap_or_else(|| rand::random::<u128>().to_string());
        self.devices.dashboard(&key, body);
        self.devices.check(ip, &key, false)?;
        let started = Instant::now();
        let outcome = self
            .kelp
            .operation(NATIVE_RESUME, name.as_bytes(), grant.as_bytes())
            .await;
        match outcome {
            Ok(result) if cookie_safe(&result.ticket) => {
                self.attempts.finish(acct, sub, None, StatusCode::OK, None);
                self.telemetry
                    .record_auth_success(false, true, started.elapsed());
                Ok(Some(result.ticket))
            }
            Ok(_) => Err(StatusCode::BAD_GATEWAY),
            Err(StatusCode::UNAUTHORIZED) => {
                self.telemetry
                    .record_auth_failure(Some(RefusalKind::Indeterminate), started.elapsed());
                Ok(None)
            }
            Err(status) => Err(status),
        }
    }

    pub async fn login(
        &self,
        body: &[u8],
        saved: Option<&str>,
        cookie: Option<&str>,
        ip: IpAddr,
        country: Option<&str>,
    ) -> Result<LoginResult, StatusCode> {
        if body.is_empty() {
            return Err(StatusCode::BAD_REQUEST);
        }
        let mut form = BTreeMap::new();
        for pair in body.split(|&b| b == b'&') {
            let pos = pair
                .iter()
                .position(|&b| b == b'=')
                .ok_or(StatusCode::BAD_REQUEST)?;
            let key = std::str::from_utf8(&pair[..pos]).map_err(|_| StatusCode::BAD_REQUEST)?;
            if !matches!(
                key,
                "_token"
                    | "growId"
                    | "password"
                    | "password_confirmation"
                    | "type"
                    | "cf-turnstile-response"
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
        let action = form.get("type").map(|value| value.as_str());
        if !matches!(action, Some("reg" | "log")) {
            return Err(StatusCode::BAD_REQUEST);
        }
        let is_reg = action == Some("reg");
        let raw_name = form.get("growId").ok_or(StatusCode::BAD_REQUEST)?;
        let normalized = Username::parse(raw_name)?;
        let name = raw_name.as_bytes();
        let password = form
            .get("password")
            .ok_or(StatusCode::BAD_REQUEST)?
            .as_bytes();
        if !(12..=128).contains(&password.len()) {
            return Err(StatusCode::BAD_REQUEST);
        }
        if let Some(confirm) = form.get("password_confirmation") {
            if !is_reg || !bool::from(confirm.as_bytes().ct_eq(password)) {
                return Err(StatusCode::BAD_REQUEST);
            }
        }

        // Account & subnet brute-force / spray checks run before touching the Kelp Argon2id worker.
        let (account_tag, subnet_tag, prior_failures) = self.attempts.check(&normalized, ip)?;
        self.devices.check(ip, token, is_reg)?;

        // Optional local IP DB + ProxyCheck risk assessment and Turnstile verification.
        let risk = self
            .intel
            .assess(ip, prior_failures, is_reg, false, false)
            .await;
        if risk.action == RiskAction::TemporaryRestriction {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        if risk.action == RiskAction::RateLimit {
            self.devices.check(ip, token, true)?;
        }
        let cf_token = form.get("cf-turnstile-response").map(|v| v.as_str());
        match self
            .turnstile
            .verify(cf_token, ip, risk.action == RiskAction::RequireVerification)
            .await
        {
            TurnstileOutcome::NotRequired | TurnstileOutcome::Verified => {}
            TurnstileOutcome::FallbackRateLimit => {
                self.devices.check(ip, token, true)?;
            }
            TurnstileOutcome::MissingOrInvalidToken => {
                return Err(StatusCode::FORBIDDEN);
            }
            TurnstileOutcome::ProviderUnavailable => {
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
        }

        let started = Instant::now();
        let reply = self.kelp.password_login(is_reg, name, password).await;
        let elapsed = started.elapsed();

        let (result, status, refusal) = match reply {
            Ok(ControlReply::Authenticated(res)) => {
                self.telemetry.record_auth_success(is_reg, false, elapsed);
                (Ok(res), StatusCode::OK, None)
            }
            Ok(ControlReply::Refused(kind)) => {
                self.telemetry.record_auth_failure(Some(kind), elapsed);
                (
                    Err(StatusCode::UNAUTHORIZED),
                    StatusCode::UNAUTHORIZED,
                    Some(kind),
                )
            }
            Err(err_status) => {
                self.telemetry.record_auth_failure(None, elapsed);
                (Err(err_status), err_status, None)
            }
        };

        let post_signals = self
            .attempts
            .finish(account_tag, subnet_tag, country, status, refusal);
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
        ip: IpAddr,
        form: Option<&str>,
        body: &[u8],
        saved: Option<&str>,
    ) -> Result<LoginResult, StatusCode> {
        let key = form.or(saved).ok_or(StatusCode::UNAUTHORIZED)?;
        self.devices.dashboard(key, body);
        self.devices.check(ip, key, false)?;
        self.resume(saved).await
    }

    async fn resume(&self, token: Option<&str>) -> Result<LoginResult, StatusCode> {
        let token = token
            .filter(|value| cookie_safe(value))
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let started = Instant::now();
        match self.kelp.operation(4, &[], token.as_bytes()).await {
            Ok(result) => {
                self.sessions.forget(token);
                self.telemetry
                    .record_auth_success(false, true, started.elapsed());
                Ok(result)
            }
            Err(err) => {
                self.telemetry.record_auth_failure(None, started.elapsed());
                Err(err)
            }
        }
    }

    pub async fn logout(&self, token: &str) -> Result<(), StatusCode> {
        self.native_redirect(token, false);
        let result = self
            .kelp
            .operation(5, &[], token.as_bytes())
            .await
            .map(|_| ());
        match result {
            Ok(()) => {
                self.sessions.forget(token);
                self.sessions.record_logout_outcome(StatusCode::NO_CONTENT);
                Ok(())
            }
            Err(StatusCode::UNAUTHORIZED) => {
                self.sessions.forget(token);
                self.sessions
                    .record_logout_outcome(StatusCode::UNAUTHORIZED);
                Err(StatusCode::UNAUTHORIZED)
            }
            Err(status) => {
                self.sessions.record_logout_outcome(status);
                Err(status)
            }
        }
    }

    pub fn submit_recovery(
        &self,
        body: &[u8],
        cookie: Option<&str>,
        ip: IpAddr,
    ) -> Result<(), StatusCode> {
        if body.is_empty() {
            return Err(StatusCode::BAD_REQUEST);
        }
        let mut form = BTreeMap::new();
        for pair in body.split(|&b| b == b'&') {
            let pos = pair
                .iter()
                .position(|&b| b == b'=')
                .ok_or(StatusCode::BAD_REQUEST)?;
            let key = std::str::from_utf8(&pair[..pos]).map_err(|_| StatusCode::BAD_REQUEST)?;
            if !matches!(key, "_token" | "growId") || form.contains_key(key) {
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
        let raw_name = form.get("growId").ok_or(StatusCode::BAD_REQUEST)?;
        let normalized = Username::parse(raw_name)?;
        self.attempts.check_recovery(&normalized, ip)?;
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::sessions::{credentials, saved_session, Credentials};

    #[test]
    fn ambiguous_session_is_not_expiry() {
        use hyper::header::COOKIE;
        let mut headers = HeaderMap::new();
        assert_eq!(saved_session(&headers), Ok(None));
        headers.append(COOKIE, "__Host-nemo_session=one".parse().unwrap());
        assert_eq!(saved_session(&headers), Ok(Some("one")));
        headers.append(COOKIE, "__Host-nemo_session=two".parse().unwrap());
        assert_eq!(saved_session(&headers), Err(StatusCode::FORBIDDEN));
        headers.insert(COOKIE, "__Host-nemo_session=".parse().unwrap());
        assert_eq!(saved_session(&headers), Err(StatusCode::FORBIDDEN));
    }

    #[test]
    fn dashboard_field_presence_and_refresh_shapes() {
        assert!(native_field_pair(b"tankIDName|fixture\ntankIDPass|dummy\0"));
        assert!(native_field_pair(
            b"tankIDName%7Cfixture%0AtankIDPass%7Cdummy="
        ));
        assert!(!native_field_pair(b"tankIDName|fixture\ntankIDPass|\0"));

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
        let mut h = HeaderMap::new();
        h.insert(
            header::COOKIE,
            "__Host-nemo_session=secret-session".parse().unwrap(),
        );
        let parsed = credentials(&h).unwrap();
        let debug_dump = format!("{result:?} {gateway:?} {creds:?} {parsed:?}");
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
}
