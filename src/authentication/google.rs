//! Optional Google OIDC for the Nemo account portal. Never issues Kelp credentials.
use super::{random_token, ui};
use crate::routing::html;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{body::Bytes, header, HeaderMap, Request, Response, StatusCode};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{net::TcpStream, sync::Semaphore, time::timeout};
use tokio_rustls::{rustls::pki_types::ServerName, TlsConnector};
use zeroize::Zeroizing;

type Page = Response<Full<Bytes>>;
const FLOW: &str = "__Host-nemo_oidc_flow";
const SESSION: &str = "__Host-nemo_google";
const HOME: &str = "/player/sso";
const CALLBACK: &str = "/player/sso/callback";

struct Flow {
    binding: String,
    verifier: String,
    nonce: String,
}
struct Identity {
    subject: String,
    email: String,
}
struct Store<T>(Mutex<HashMap<String, (Instant, T)>>);
impl<T> Store<T> {
    fn new() -> Self {
        Self(Mutex::new(HashMap::new()))
    }
    fn sweep(&self) {
        if let Ok(mut map) = self.0.lock() {
            let now = Instant::now();
            map.retain(|_, (until, _)| *until > now);
        }
    }
    fn insert(&self, key: String, value: T, ttl: u64) -> bool {
        let Ok(mut map) = self.0.lock() else {
            return false;
        };
        let now = Instant::now();
        if map.len() >= 1024 {
            map.retain(|_, (until, _)| *until > now);
        }
        if map.len() >= 1024 {
            return false;
        }
        map.insert(key, (now + Duration::from_secs(ttl), value));
        true
    }
    fn take(&self, key: &str) -> Option<T> {
        self.0
            .lock()
            .ok()?
            .remove(key)
            .filter(|(until, _)| *until > Instant::now())
            .map(|(_, v)| v)
    }
}
#[derive(Deserialize)]
struct Tokens {
    id_token: String,
}
#[derive(Deserialize)]
struct Claims {
    sub: String,
    email: String,
    email_verified: bool,
    nonce: String,
    iat: u64,
    exp: u64,
    azp: Option<String>,
    aud: String,
}
#[derive(Deserialize)]
struct Keys {
    keys: Vec<jsonwebtoken::jwk::Jwk>,
}

pub struct Google {
    id: String,
    secret: Zeroizing<String>,
    flows: Store<Flow>,
    sessions: Store<Identity>,
    keys: tokio::sync::Mutex<Option<(Instant, Keys)>>,
    slots: Semaphore,
    tls: TlsConnector,
}

fn redirect(url: &str) -> Page {
    let mut page = html(StatusCode::SEE_OTHER, "");
    page.headers_mut()
        .insert(header::LOCATION, url.parse().expect("encoded location"));
    page.headers_mut().insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("no-referrer"),
    );
    page
}
fn cookie(page: &mut Page, name: &str, value: &str, ttl: u64) {
    let policy = if name == FLOW { "Lax" } else { "Strict" };
    page.headers_mut().append(
        header::SET_COOKIE,
        format!("{name}={value}; Max-Age={ttl}; Path=/; Secure; HttpOnly; SameSite={policy}")
            .parse()
            .unwrap(),
    );
}
pub fn read_cookie(headers: &HeaderMap, flow: bool) -> Option<String> {
    let name = if flow { FLOW } else { SESSION };
    let mut found = None;
    for line in headers.get_all(header::COOKIE) {
        for field in line.to_str().ok()?.split(';') {
            if let Some((k, v)) = field.trim().split_once('=') {
                if k == name {
                    if found.is_some()
                        || v.len() != 48
                        || !v.bytes().all(|b| b.is_ascii_alphanumeric())
                    {
                        return None;
                    }
                    found = Some(v.to_owned());
                }
            }
        }
    }
    found
}
fn callback_fields(query: &str) -> Option<(String, String)> {
    let (mut state, mut code) = (None, None);
    for (key, v) in form_urlencoded::parse(query.as_bytes()) {
        match key.as_ref() {
            "state" if state.is_none() && v.len() == 48 => state = Some(v.into_owned()),
            "code" if code.is_none() && !v.is_empty() && v.len() <= 2048 => {
                code = Some(v.into_owned())
            }
            "error" | "code" | "state" => return None,
            "iss" if v != "https://accounts.google.com" => return None,
            _ => {}
        }
    }
    Some((state?, code?))
}
fn verify(raw: &str, keys: &Keys, id: &str, nonce: &str) -> Option<(Identity, u64)> {
    let h = decode_header(raw).ok()?;
    if h.alg != Algorithm::RS256 {
        return None;
    }
    let kid = h.kid?;
    let key = keys
        .keys
        .iter()
        .find(|k| k.common.key_id.as_ref() == Some(&kid))?;
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&["https://accounts.google.com", "accounts.google.com"]);
    validation.set_audience(&[id]);
    validation.leeway = 0;
    validation.validate_nbf = true;
    let c = decode::<Claims>(raw, &DecodingKey::from_jwk(key).ok()?, &validation)
        .ok()?
        .claims;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    if c.aud != id
        || c.azp.as_deref().is_some_and(|a| a != id)
        || c.nonce != nonce
        || !c.email_verified
        || c.iat > now + 30
        || c.iat.saturating_add(300) < now
        || c.exp <= now
        || c.sub.is_empty()
        || c.sub.len() > 255
        || c.email.is_empty()
        || c.email.len() > 320
        || c.email.chars().any(char::is_control)
    {
        return None;
    }
    Some((
        Identity {
            subject: c.sub,
            email: c.email,
        },
        (c.exp - now).min(900),
    ))
}
impl Google {
    pub fn sweep_expired(&self) {
        self.flows.sweep();
        self.sessions.sweep();
    }
    pub fn new(id: Option<&str>, has_control: bool) -> io::Result<Option<Self>> {
        let Some(id) = id else { return Ok(None) };
        let bad =
            || io::Error::other("Google OIDC requires a web client ID, secret and Kelp gateway");
        let secret = Zeroizing::new(std::env::var("NEMO_GOOGLE_CLIENT_SECRET").map_err(|_| bad())?);
        if !has_control
            || !id
                .strip_suffix(".apps.googleusercontent.com")
                .is_some_and(|s| {
                    !s.is_empty()
                        && s.len() <= 160
                        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
            || !(12..=512).contains(&secret.len())
            || !secret.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(bad());
        }
        let mut config =
            (*comfort_security::tls::build_secure_client_config(None).map_err(|_| bad())?).clone();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Some(Self {
            id: id.into(),
            secret,
            flows: Store::new(),
            sessions: Store::new(),
            keys: Default::default(),
            slots: Semaphore::new(4),
            tls: TlsConnector::from(Arc::new(config)),
        }))
    }
    pub fn start(&self, authority: &str) -> Page {
        let state = random_token(48);
        let flow = Flow {
            binding: random_token(48),
            verifier: random_token(64),
            nonce: random_token(48),
        };
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(flow.verifier.as_bytes()));
        let params = form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("client_id", self.id.as_str()),
                ("redirect_uri", &format!("https://{authority}{CALLBACK}")),
                ("scope", "openid email"),
                ("response_type", "code"),
                ("state", &state),
                ("nonce", &flow.nonce),
                ("code_challenge_method", "S256"),
                ("code_challenge", &challenge),
                ("prompt", "select_account"),
            ])
            .finish();
        let mut page = redirect(&format!(
            "https://accounts.google.com/o/oauth2/v2/auth?{params}"
        ));
        cookie(&mut page, FLOW, &flow.binding, 300);
        if !self.flows.insert(state, flow, 300) {
            return html(StatusCode::SERVICE_UNAVAILABLE, "Sign-in busy. Try again.");
        }
        page
    }
    async fn fetch(&self, host: &'static str, path: &str, post: Option<String>) -> Option<Bytes> {
        let addr = tokio::net::lookup_host((host, 443))
            .await
            .ok()?
            .find(|a| crate::providers::routable_external_ip(a.ip()).is_some())?;
        let tcp = TcpStream::connect(addr).await.ok()?;
        let stream = self
            .tls
            .connect(ServerName::try_from(host).ok()?, tcp)
            .await
            .ok()?;
        let (mut tx, conn) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                .await
                .ok()?;
        let task = tokio::spawn(async move {
            let _ = timeout(Duration::from_secs(6), conn).await;
        });
        let req = Request::builder()
            .uri(path)
            .method(if post.is_some() { "POST" } else { "GET" })
            .header(header::HOST, host)
            .header(header::CONNECTION, "close")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Full::new(Bytes::from(post.unwrap_or_default())))
            .ok()?;
        let resp = tx.send_request(req).await.ok()?;
        if resp.status() != StatusCode::OK {
            return None;
        }
        let data = Limited::new(resp.into_body(), 65536)
            .collect()
            .await
            .ok()?
            .to_bytes();
        task.abort();
        Some(data)
    }
    async fn exchange(&self, authority: &str, code: &str, flow: Flow) -> Option<(Identity, u64)> {
        let post = form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("client_id", self.id.as_str()),
                ("client_secret", self.secret.as_str()),
                ("code", code),
                ("redirect_uri", &format!("https://{authority}{CALLBACK}")),
                ("grant_type", "authorization_code"),
                ("code_verifier", &flow.verifier),
            ])
            .finish();
        let tokens: Tokens = serde_json::from_slice(
            &self
                .fetch("oauth2.googleapis.com", "/token", Some(post))
                .await?,
        )
        .ok()?;
        let mut cache = self.keys.lock().await;
        if cache
            .as_ref()
            .is_none_or(|(at, _)| at.elapsed() >= Duration::from_secs(300))
        {
            let keys: Keys = serde_json::from_slice(
                &self
                    .fetch("www.googleapis.com", "/oauth2/v3/certs", None)
                    .await?,
            )
            .ok()?;
            *cache = Some((Instant::now(), keys));
        }
        verify(&tokens.id_token, &cache.as_ref()?.1, &self.id, &flow.nonce)
    }
    pub async fn callback(&self, authority: &str, query: &str, binding: Option<&str>) -> Page {
        let failure = || redirect("/player/sso?failed");
        let Some((state, code)) = callback_fields(query) else {
            return failure();
        };
        let Some(binding) = binding else {
            return failure();
        };
        let Some(flow) = self.flows.take(&state) else {
            return failure();
        };
        if flow.binding != binding {
            return failure();
        }
        let Ok(_slot) = self.slots.try_acquire() else {
            return failure();
        };
        let Ok(Some((identity, ttl))) = timeout(
            Duration::from_secs(6),
            self.exchange(authority, &code, flow),
        )
        .await
        else {
            return failure();
        };
        finish(&self.sessions, identity, ttl)
    }
    pub fn email(&self, key: Option<&str>) -> Option<String> {
        key.and_then(|key| {
            let map = self.sessions.0.lock().ok()?;
            let (until, identity) = map.get(key)?;
            (*until > Instant::now() && !identity.subject.is_empty())
                .then(|| identity.email.clone())
        })
    }
    pub fn portal(&self, key: Option<&str>, failed: bool) -> Page {
        let email = self.email(key).map(|value| ui::escape_html(&value));
        let message = if failed {
            "Google sign-in could not be verified. Return to Nemo and try again."
        } else if email.is_some() {
            "Google identity verified. Use your Kelp account to enter the game."
        } else {
            "Sign in with Google from the Nemo login page."
        };
        let logout = if email.is_some() {
            r#"<form method="post" action="/player/sso/logout"><button>Sign out of Nemo SSO</button></form>"#
        } else {
            ""
        };
        let mut page = html(
            StatusCode::OK,
            format!(
                r#"<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Nemo account</title><style>{}</style><main><header><span class="realm-tag">Nemo Account</span><h1>Google sign-in</h1><strong style="overflow-wrap:anywhere">{}</strong><p class="lead">{message}</p></header><p><a class="btn-link btn-primary" href="/player/login/dashboard">Continue to Kelp</a></p>{logout}</main></html>"#,
                ui::DARK_OCEAN_CSS,
                email.unwrap_or_default()
            ),
        );
        page.headers_mut().insert(header::CONTENT_SECURITY_POLICY,header::HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"));
        page
    }
    pub fn logout(&self, key: Option<&str>) -> Page {
        if let Some(k) = key {
            self.sessions.take(k);
        }
        let mut page = redirect(HOME);
        cookie(&mut page, SESSION, "", 0);
        page
    }
}

fn finish(sessions: &Store<Identity>, identity: Identity, ttl: u64) -> Page {
    let key = random_token(48);
    if !sessions.insert(key.clone(), identity, ttl) {
        return redirect("/player/sso?failed");
    }
    // A same-site navigation after the cross-site callback restores Strict cookies.
    let mut page = html(
        StatusCode::OK,
        r#"<!doctype html><meta name="referrer" content="no-referrer"><meta http-equiv="refresh" content="0;url=/player/sso"><a href="/player/sso">Continue to Nemo</a>"#,
    );
    page.headers_mut().insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("no-referrer"),
    );
    cookie(&mut page, FLOW, "", 0);
    cookie(&mut page, SESSION, &key, ttl);
    page
}
#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{encode, EncodingKey, Header};
    use serde_json::json;
    use std::{
        io::Write,
        process::{Command, Stdio},
    };

    #[test]
    fn state_is_single_use_and_expires() {
        let store = Store::new();
        assert!(store.insert("first".into(), 1, 300));
        assert_eq!(store.take("first"), Some(1));
        assert!(store.take("first").is_none());
        assert!(store.insert("old".into(), 1, 0));
        assert!(store.take("old").is_none());
        let state = "a".repeat(48);
        assert!(callback_fields(&format!("state={state}&state={state}&code=test")).is_none());
        assert!(callback_fields(&format!(
            "state={state}&code=test&iss=https://invalid.example"
        ))
        .is_none());
    }

    #[test]
    fn signed_google_identity_checks_issuer_client_time_and_nonce() {
        // Disposable RSA fixture stays in child pipes, never on disk.
        let pair = Command::new("openssl")
            .args(["genrsa", "2048"])
            .output()
            .unwrap();
        assert!(pair.status.success());
        let convert = |args: &[&str]| {
            let mut child = Command::new("openssl")
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(&pair.stdout).unwrap();
            let output = child.wait_with_output().unwrap();
            assert!(output.status.success());
            output.stdout
        };
        let version = Command::new("openssl").arg("version").output().unwrap();
        let mut args = vec!["rsa", "-outform", "DER"];
        if version.stdout.starts_with(b"OpenSSL 3") || version.stdout.starts_with(b"OpenSSL 4") {
            args.push("-traditional");
        }
        let der = convert(&args);
        let modulus = String::from_utf8(convert(&["rsa", "-noout", "-modulus"])).unwrap();
        let hex = modulus.trim().strip_prefix("Modulus=").unwrap();
        let n: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let keys:Keys=serde_json::from_value(json!({"keys":[{"kid":"fixture","kty":"RSA","alg":"RS256","use":"sig","e":"AQAB","n":URL_SAFE_NO_PAD.encode(n)}]})).unwrap();
        let mut h = Header::new(Algorithm::RS256);
        h.kid = Some("fixture".into());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let claims = json!({"iss":"https://accounts.google.com","sub":"qa","email":"qa@example.invalid","email_verified":true,"nonce":"expected","iat":now,"exp":now+3600,"aud":"web"});
        let sign =
            |data: &serde_json::Value| encode(&h, data, &EncodingKey::from_rsa_der(&der)).unwrap();
        let token = sign(&claims);
        let (identity, ttl) = verify(&token, &keys, "web", "expected").unwrap();
        assert_eq!(identity.subject, "qa");
        assert_eq!(ttl, 900);
        let sessions = Store::new();
        let page = finish(&sessions, identity, ttl);
        let mut cookies = HeaderMap::new();
        for h in page.headers().get_all(header::SET_COOKIE) {
            let value = h.to_str().unwrap();
            assert!(!value.contains("qa@example.invalid"));
            assert!(!value.contains("nemo_session") && !value.contains("nemo_logout"));
            if value.starts_with(SESSION) {
                assert!(value.contains("Secure; HttpOnly; SameSite=Strict"));
                cookies.insert(
                    header::COOKIE,
                    value.split(';').next().unwrap().parse().unwrap(),
                );
            }
        }
        let key = read_cookie(&cookies, false).unwrap();
        assert_eq!(sessions.take(&key).unwrap().subject, "qa");
        assert!(sessions.take(&key).is_none());
        assert!(verify(&token, &keys, "other", "expected").is_none());
        assert!(verify(&token, &keys, "web", "wrong").is_none());
        for (field, value) in [
            ("iss", json!("https://invalid.example")),
            ("exp", json!(now - 5)),
            ("azp", json!("another")),
            ("email_verified", json!(false)),
        ] {
            let mut bad = claims.clone();
            bad[field] = value;
            assert!(verify(&sign(&bad), &keys, "web", "expected").is_none());
        }
    }
}
