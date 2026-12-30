mod admission;
mod auth;
mod cache;
mod cloudflare;
mod config;
mod device;
mod discovery;
mod identity;
mod intelligence;
mod logout;
mod origin;
mod pulse;
mod risk;
mod stream;
mod tls;

use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    body::{Bytes, Incoming},
    header,
    server::conn::{http1, http2},
    service::service_fn,
    Method, Request, Response, StatusCode,
};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use std::{
    convert::Infallible,
    io,
    path::Path,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{net::TcpListener, task::JoinSet, time::timeout};

fn reply(status: StatusCode, body: Bytes) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(body));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("text/plain"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        header::HeaderValue::from_static("nosniff"),
    );
    response
}

fn html(status: StatusCode, body: impl Into<Bytes>) -> Response<Full<Bytes>> {
    let mut response = reply(status, body.into());
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(
        header::X_FRAME_OPTIONS,
        header::HeaderValue::from_static("DENY"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("no-referrer"),
    );
    response
}

fn health_response(ok: bool, head: bool) -> Response<Full<Bytes>> {
    if !ok {
        return reply(StatusCode::SERVICE_UNAVAILABLE, Bytes::new());
    }
    let body = if head {
        Bytes::new()
    } else {
        Bytes::from_static(b"ready")
    };
    let mut response = reply(StatusCode::OK, body);
    response.headers_mut().insert(
        header::CONTENT_LENGTH,
        header::HeaderValue::from_static("5"),
    );
    response
}

fn session_cookie(suffix: &str, value: Option<&str>) -> header::HeaderValue {
    let (token, max_age) = value.map_or(("", 0), |token| (token, 900));
    header::HeaderValue::from_str(&format!(
        "{}{suffix}={token}; Path=/; Max-Age={max_age}; Secure; HttpOnly; SameSite=Strict",
        auth::SESSION_COOKIE
    ))
    .expect("validated cookie token")
}

fn issued_session(headers: &hyper::HeaderMap) -> bool {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter_map(|s| s.split(';').next())
        .filter_map(|s| s.split_once('='))
        .any(|(name, value)| name.starts_with(auth::SESSION_COOKIE) && !value.is_empty())
}

#[test]
fn trace_distinguishes_form_and_session_cookies() {
    let mut headers = hyper::HeaderMap::new();
    headers.append(header::SET_COOKIE, "__Host-nemo_form=test".parse().unwrap());
    headers.append(header::SET_COOKIE, session_cookie("", None));
    assert!(!issued_session(&headers));
    headers.append(header::SET_COOKIE, session_cookie("", Some("token")));
    assert!(issued_session(&headers));
}

fn rotate(gateway: &auth::Gateway, token: &str, old: Option<&str>, headers: &mut hyper::HeaderMap) {
    if let Some(suffix) = old {
        headers.append(header::SET_COOKIE, session_cookie(suffix, None));
        logout::clear(suffix, headers);
    }
    gateway.logouts.issue(token, headers);
}

fn authenticated(
    gateway: &auth::Gateway,
    result: auth::LoginResult,
    old: Option<&str>,
) -> Response<Full<Bytes>> {
    let mut response = html(StatusCode::OK, result.body());
    if let Some(token) = result.refresh {
        rotate(gateway, &token, old, response.headers_mut());
    }
    response
}

fn clear_saved_session(suffix: &str, mut response: Response<Full<Bytes>>) -> Response<Full<Bytes>> {
    response
        .headers_mut()
        .append(header::SET_COOKIE, session_cookie(suffix, None));
    response
}

// A validation URL is consumed as a ticket by the native WebView.
// Navigate to a fresh GET instead of rendering an error document there.
fn native_sign_in(suffix: &str) -> Response<Full<Bytes>> {
    let mut response = reply(StatusCode::SEE_OTHER, Bytes::new());
    response.headers_mut().insert(
        header::LOCATION,
        header::HeaderValue::from_static("/player/login/dashboard"),
    );
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    clear_saved_session(suffix, response)
}

fn auth_budget(request_timeout: Duration) -> Duration {
    // Body read, registration, login and a small response margin.
    request_timeout + 2 * auth::CONTROL_TIMEOUT + Duration::from_secs(1)
}

fn refresh_form(body: &[u8]) -> bool {
    if refresh_fields(body) {
        return true;
    }
    // Legacy WebKit sometimes encodes the whole form as one key.
    let mut fields = form_urlencoded::parse(body);
    let Some((key, value)) = fields.next() else {
        return false;
    };
    value.is_empty() && fields.next().is_none() && refresh_fields(key.as_bytes())
}

fn refresh_fields(body: &[u8]) -> bool {
    let mut token = false;
    let mut client = false;
    for (key, value) in form_urlencoded::parse(body) {
        if value.is_empty() {
            return false;
        }
        match key.as_ref() {
            "refreshToken" if !token => token = true,
            "clientData" if !client => client = true,
            _ => return false,
        }
    }
    token && client
}

fn is_auth_post(request: &Request<Incoming>) -> bool {
    request.method() == Method::POST
        && matches!(
            request.uri().path(),
            "/player/growid/login/validate"
                | "/player/growid/validate/checktoken"
                | "/player/logout"
                | "/player/login/dashboard"
        )
}

impl Edge {
    async fn route(
        &self,
        request: Request<Incoming>,
        ip: std::net::IpAddr,
        trace: &mut Option<AuthTrace>,
    ) -> Result<Response<Full<Bytes>>, Infallible> {
        use hyper::body::Body;
        let timer = pulse::start(request.uri().path());
        let response = self.inner_route(request, ip, trace).await?;
        let planned_bytes = response
            .extensions()
            .get::<stream::FileRange>()
            .map_or_else(
                || response.body().size_hint().exact().unwrap_or(0),
                |f| f.length,
            );
        timer.finish(response.status(), planned_bytes);
        Ok(response)
    }

    async fn inner_route(
        &self,
        request: Request<Incoming>,
        ip: std::net::IpAddr,
        trace: &mut Option<AuthTrace>,
    ) -> Result<Response<Full<Bytes>>, Infallible> {
        let discovery = &self.discovery;
        let gateway = self.gateway.clone();
        let gate = &self.gate;
        let cache = self.cache.read().unwrap_or_else(|e| e.into_inner()).clone();
        let limits = self.limits;
        let local_peer = ip.is_loopback();
        let Some(peer_id) = gate.resolve_peer(ip, request.headers()) else {
            gate.record_strike(ip);
            gate.metrics.inc_http_rejected();
            return Ok(reply(StatusCode::BAD_REQUEST, Bytes::new()));
        };
        let ip = peer_id.client_ip;
        let country = peer_id.country_str();
        if let Err(status) = gate.validate_hygiene(&request) {
            gate.record_strike(ip);
            gate.metrics.inc_http_rejected();
            let mut response = reply(status, Bytes::new());
            response.headers_mut().insert(
                header::CONNECTION,
                header::HeaderValue::from_static("close"),
            );
            return Ok(response);
        }
        let login = is_auth_post(&request);
        let class = admission::RouteClass::classify(request.method(), request.uri().path());
        if let Err(error) = gate.request(ip, class) {
            gate.metrics.record_error(error.kind());
            gate.metrics.inc_http_rejected();
            let mut response = reply(
                StatusCode::from_u16(error.kind().http_status())
                    .unwrap_or(StatusCode::SERVICE_UNAVAILABLE),
                Bytes::new(),
            );
            response.headers_mut().insert(
                header::CONNECTION,
                header::HeaderValue::from_static("close"),
            );
            return Ok(response);
        }
        if matches!(*request.method(), Method::GET | Method::HEAD) {
            let head = request.method() == Method::HEAD;
            if request.uri().path() == "/healthz" {
                return Ok(health_response(gate.metrics.is_ready(), head));
            }
            if request.uri().path() == "/readyz" {
                let ready =
                    gate.metrics.is_ready() && gateway.as_ref().is_none_or(|g| g.socket_ready());
                return Ok(health_response(ready, head));
            }
            if let Some(key) = request.uri().path().strip_prefix("/cache/") {
                if !head && request.extensions().get::<stream::Busy>().is_some() {
                    gate.metrics.inc_http_rejected();
                    let mut busy = reply(StatusCode::SERVICE_UNAVAILABLE, Bytes::new());
                    busy.headers_mut()
                        .insert(header::RETRY_AFTER, header::HeaderValue::from_static("1"));
                    busy.headers_mut().insert(
                        header::CONNECTION,
                        header::HeaderValue::from_static("close"),
                    );
                    return Ok(busy);
                }
                return Ok(cache.serve(key, request.headers(), head).await);
            }
        }
        let dashboard = request.uri().path() == "/player/login/dashboard";
        let native_origin = request.headers().get_all(header::ORIGIN).iter().count() == 1
            && request
                .headers()
                .get(header::ORIGIN)
                .is_some_and(|value| value == "null")
            && request
                .headers()
                .get("sec-fetch-site")
                .is_none_or(|v| v == "none" || v == "same-origin");
        // WebKit may serialize the origin as null on the native POST redirect.
        // Never apply this exception to password or registration forms.
        let no_type = !request.headers().contains_key(header::CONTENT_TYPE);
        let local_webview = local_peer
            && ip.is_loopback()
            && request
                .headers()
                .get("sec-fetch-site")
                .is_some_and(|v| v == "none")
            && request
                .headers()
                .get_all(header::CONTENT_TYPE)
                .iter()
                .count()
                <= 1
            && native_origin
            && request.method() == Method::POST
            && request.headers().get_all("sec-fetch-site").iter().count() <= 1
            && !request.headers().contains_key(header::REFERER);
        let native_post = cfg!(feature = "qa-native-refresh") && local_webview;
        let has_origin = request.headers().contains_key(header::ORIGIN);
        let native_refresh =
            native_post && request.uri().path() == "/player/growid/validate/checktoken";
        let native_start = native_post && request.uri().path() == "/player/growid/checktoken";
        let native_allowed = native_origin
            || gateway
                .as_ref()
                .is_some_and(|g| g.accepts(request.headers(), true));
        if request.uri().path().starts_with("/player/")
            && gateway.as_ref().is_some_and(|g| {
                !g.accepts(
                    request.headers(),
                    login && !(dashboard && native_origin) && !native_refresh,
                )
            })
        {
            return Ok(reply(StatusCode::FORBIDDEN, Bytes::new()));
        }
        let form_cookie = auth::form_cookie(request.headers()).map(str::to_owned);
        let discovery_reply = (request.method() == Method::POST
            && request.uri().path() == "/growtopia/server_data.php")
            .then(|| discovery.response(request.headers()));
        let credentials = match auth::credentials(request.headers()) {
            Ok(c) => c,
            Err(status) if login || native_start => return Ok(reply(status, Bytes::new())),
            Err(_) => Default::default(),
        };
        let suffix = credentials.suffix.to_owned();
        let saved = credentials.saved.map(str::to_owned);
        let logout_handle = credentials.handle.map(str::to_owned);
        let old = (saved.is_some() || logout_handle.is_some()).then_some(suffix.as_str());
        let method = request.method().clone();
        let path = request.uri().path().to_owned();
        let content_type_ok = request
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .is_some_and(|value| {
                value
                    .trim()
                    .eq_ignore_ascii_case("application/x-www-form-urlencoded")
            });
        let request_timeout = Duration::from_millis(limits.request_timeout_ms);
        let body = if method == Method::POST {
            let Ok(collected) = timeout(
                request_timeout,
                Limited::new(request.into_body(), limits.max_post_bytes).collect(),
            )
            .await
            else {
                return Ok(reply(StatusCode::REQUEST_TIMEOUT, Bytes::new()));
            };
            match collected {
                Ok(body) => body.to_bytes(),
                Err(error) if error.is::<http_body_util::LengthLimitError>() => {
                    return Ok(reply(StatusCode::PAYLOAD_TOO_LARGE, Bytes::new()));
                }
                Err(_) => return Ok(reply(StatusCode::BAD_REQUEST, Bytes::new())),
            }
        } else {
            Bytes::new()
        };
        if let Some(trace) = trace {
            if method == Method::POST && trace.endpoint == "dashboard" {
                trace.native_fields = Some(auth::native_field_pair(&body));
            }
            if method == Method::POST && matches!(trace.endpoint, "checktoken" | "refresh") {
                trace.refresh_shape = Some(auth::refresh_shape(&body));
            }
        }
        if let Some(response) = discovery_reply {
            return Ok(response);
        }
        let valid_form =
            (native_start || native_refresh) && (no_type || content_type_ok) && refresh_form(&body);
        let pending = |begin| {
            gateway
                .as_ref()
                .zip(saved.as_deref())
                .is_some_and(|(g, cookie)| g.native_redirect(cookie, begin))
        };
        if native_start && saved.is_none() {
            return Ok(native_sign_in(&suffix));
        }
        if native_start && valid_form && saved.is_some() && !pending(true) {
            return Ok(html(
                StatusCode::SERVICE_UNAVAILABLE,
                r#"{"status":"error","message":"Please retry."}"#,
            ));
        }
        if native_refresh
            && !((valid_form || (body.is_empty() && (no_type || content_type_ok)))
                && pending(false))
        {
            if saved.is_none() {
                return Ok(native_sign_in(&suffix));
            }
            return Ok(reply(StatusCode::FORBIDDEN, Bytes::new()));
        }
        let response = match (&method, path.as_str()) {
            (_, "/growtopia/server_data.php") => {
                let mut response = reply(StatusCode::METHOD_NOT_ALLOWED, Bytes::new());
                response
                    .headers_mut()
                    .insert(header::ALLOW, header::HeaderValue::from_static("POST"));
                response
            }
            (&Method::POST, "/player/logout") => {
                use subtle::ConstantTimeEq;
                let forbidden = || reply(StatusCode::FORBIDDEN, Bytes::new());
                let (Some(gateway), Some(form)) = (gateway, form_cookie) else {
                    return Ok(forbidden());
                };
                let Some((submitted, id)) = std::str::from_utf8(&body)
                    .ok()
                    .and_then(|s| s.strip_prefix("_token="))
                    .and_then(|s| s.split_once("&_login="))
                else {
                    return Ok(forbidden());
                };
                if !has_origin
                    || !content_type_ok
                    || !bool::from(submitted.as_bytes().ct_eq(form.as_bytes()))
                    || id.len() != 48
                    || !id.bytes().all(|b| b.is_ascii_alphanumeric())
                {
                    return Ok(forbidden());
                }
                let Some(handle) = logout_handle else {
                    // An already cleared jar has nothing left to revoke.
                    return Ok(if saved.is_none() {
                        reply(StatusCode::NO_CONTENT, Bytes::new())
                    } else {
                        forbidden()
                    });
                };
                let Some((expected, target)) =
                    gateway.logouts.lookup(&suffix, &handle, saved.as_deref())
                else {
                    return Ok(forbidden());
                };
                if !bool::from(id.as_bytes().ct_eq(expected.as_bytes())) {
                    return Ok(forbidden());
                }
                // Both control replies are definitive. EOF or a timeout leaves
                // the same login available for an explicit retry.
                let status = match gateway.logout(&target).await {
                    Ok(()) => StatusCode::NO_CONTENT,
                    Err(StatusCode::UNAUTHORIZED) => StatusCode::UNAUTHORIZED,
                    Err(status) => return Ok(reply(status, Bytes::new())),
                };
                let mut response = clear_saved_session(&suffix, reply(status, Bytes::new()));
                logout::clear(&suffix, response.headers_mut());
                response
            }
            (&Method::GET | &Method::POST, "/player/login/dashboard") => match gateway {
                // Logout on macOS is local. The next Play posts a dashboard
                // without a native grant instead of the normal checktoken flow.
                Some(g) if native_post && no_type && !auth::native_field_pair(&body) => {
                    let target = match logout_handle {
                        Some(handle) => {
                            let entry = g.logouts.lookup(&suffix, &handle, saved.as_deref());
                            if saved.is_some() && entry.is_none() {
                                return Ok(reply(StatusCode::FORBIDDEN, Bytes::new()));
                            }
                            entry.map(|(_, token)| token)
                        }
                        None => saved,
                    };
                    if let Some(session) = target.as_deref() {
                        match g.logout(session).await {
                            Ok(()) | Err(StatusCode::UNAUTHORIZED) => (),
                            Err(status) => return Ok(html(status, "Session service unavailable.")),
                        }
                    }
                    let mut page = clear_saved_session(
                        &suffix,
                        g.dashboard(false, form_cookie.as_deref(), &body),
                    );
                    logout::clear(&suffix, page.headers_mut());
                    page
                }
                Some(g)
                    if method == Method::POST
                        && saved.is_none()
                        && native_allowed
                        && content_type_ok =>
                {
                    match g.native_resume(&body, ip, form_cookie.as_deref()).await {
                        Ok(Some(browser)) => {
                            let mut page = g.dashboard(true, form_cookie.as_deref(), &body);
                            rotate(&g, &browser, old, page.headers_mut());
                            page
                        }
                        Ok(None) => g.dashboard(false, form_cookie.as_deref(), &body),
                        Err(status) => html(status, "Login unavailable."),
                    }
                }
                Some(g) => {
                    let mut page = g.dashboard(
                        saved.is_some() && method == Method::GET,
                        form_cookie.as_deref(),
                        &body,
                    );
                    if method == Method::GET {
                        if let Some((id, _)) = logout_handle
                            .as_deref()
                            .and_then(|h| g.logouts.lookup(&suffix, h, saved.as_deref()))
                        {
                            page.headers_mut()
                                .insert("nemo-logout-id", id.parse().unwrap());
                        }
                    }
                    page
                }
                None => html(StatusCode::SERVICE_UNAVAILABLE, "Login unavailable."),
            },
            (&Method::POST, "/player/growid/login/validate") => match gateway {
                Some(gateway) if content_type_ok => {
                    if form_urlencoded::parse(&body).any(|(k, v)| k == "type" && v == "reg") {
                        if let Err(status) = gate.check_registration(ip) {
                            gate.metrics.inc_http_rejected();
                            return Ok(html(status, "Too many attempts. Please try again later."));
                        }
                    }
                    match gateway
                        .login(&body, saved.as_deref(), form_cookie.as_deref(), ip, country)
                        .await
                    {
                        Ok(result) => authenticated(&gateway, result, old),
                        Err(StatusCode::UNAUTHORIZED)
                            if form_urlencoded::parse(&body)
                                .any(|(key, value)| key == "type" && value == "resume") =>
                        {
                            clear_saved_session(
                                &suffix,
                                gateway.dashboard(false, form_cookie.as_deref(), &[]),
                            )
                        }
                        Err(StatusCode::TOO_MANY_REQUESTS) => {
                            gate.metrics.inc_http_rejected();
                            html(
                                StatusCode::TOO_MANY_REQUESTS,
                                "Too many attempts. Please try again later.",
                            )
                        }
                        Err(status) => {
                            html(status, r#"{"status":"error","message":"Login rejected."}"#)
                        }
                    }
                }
                Some(_) => html(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "Unsupported form encoding.",
                ),
                None => html(StatusCode::SERVICE_UNAVAILABLE, "Login unavailable."),
            },
            (&Method::GET | &Method::POST, "/player/growid/checktoken") => {
                let mut response = reply(StatusCode::TEMPORARY_REDIRECT, Bytes::new());
                response.headers_mut().insert(
                    header::LOCATION,
                    header::HeaderValue::from_static("/player/growid/validate/checktoken"),
                );
                response
            }
            (&Method::GET, "/player/growid/validate/checktoken") => html(
                StatusCode::OK,
                r#"{"status":"error","message":"Sign in again."}"#,
            ),
            (&Method::POST, "/player/growid/validate/checktoken") => match gateway {
                Some(gateway) if saved.is_some() => match gateway
                    .refresh(ip, form_cookie.as_deref(), &body, saved.as_deref())
                    .await
                {
                    Ok(result) => authenticated(&gateway, result, old),
                    Err(StatusCode::UNAUTHORIZED) if native_refresh => native_sign_in(&suffix),
                    Err(StatusCode::UNAUTHORIZED) => clear_saved_session(
                        &suffix,
                        html(
                            StatusCode::OK,
                            r#"{"status":"error","message":"Sign in again."}"#,
                        ),
                    ),
                    Err(status) => html(
                        status,
                        r#"{"status":"error","message":"Login service unavailable."}"#,
                    ),
                },
                _ => html(
                    StatusCode::OK,
                    r#"{"status":"error","message":"Sign in again."}"#,
                ),
            },
            (&Method::GET, "/player/validate/close") => {
                html(StatusCode::OK, "<script>window.close();</script>")
            }
            _ => reply(StatusCode::NOT_FOUND, Bytes::new()),
        };
        let mut response = response;
        if path.starts_with("/player/") {
            let out = response.headers_mut();
            out.insert(
                header::CACHE_CONTROL,
                header::HeaderValue::from_static("no-store, private"),
            );
            out.insert(
                "cdn-cache-control",
                header::HeaderValue::from_static("no-store"),
            );
        }
        Ok(response)
    }
}

struct AuthTrace {
    endpoint: &'static str,
    method: &'static str,
    has_cookie: bool,
    native_fields: Option<bool>,
    refresh_shape: Option<&'static str>,
}

impl AuthTrace {
    fn reserve(request: &Request<Incoming>, budget: &AtomicUsize) -> Option<Self> {
        let endpoint = match request.uri().path() {
            "/player/login/dashboard" => "dashboard",
            "/player/logout" => "logout",
            "/player/growid/login/validate" => "login",
            "/player/growid/checktoken" => "checktoken",
            "/player/growid/validate/checktoken" => "refresh",
            _ => return None,
        };
        budget
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .ok()?;
        let method = match *request.method() {
            Method::GET => "GET",
            Method::POST => "POST",
            _ => "other",
        };
        Some(Self {
            endpoint,
            method,
            native_fields: None,
            refresh_shape: None,
            has_cookie: matches!(auth::saved_session(request.headers()), Ok(Some(_))),
        })
    }

    fn finish(self, response: &Response<Full<Bytes>>, elapsed: Duration) {
        eprintln!(
            "{}",
            serde_json::json!({
                "event":"qa_auth", "endpoint":self.endpoint, "method":self.method,
                "status":response.status().as_u16(), "elapsed_ms":elapsed.as_millis(),
                "has_session_cookie":self.has_cookie, "refresh_shape":self.refresh_shape,
                "native_fields":self.native_fields,
                "issued_session_cookie":issued_session(response.headers()),
            })
        );
    }
}

#[cfg(unix)]
fn signal(kind: tokio::signal::unix::SignalKind) -> io::Result<tokio::signal::unix::Signal> {
    tokio::signal::unix::signal(kind)
}

fn load_cache(
    cfg: &config::Config,
) -> Result<Arc<cache::Cache>, Box<dyn std::error::Error + Send + Sync>> {
    let mut cache = cache::Cache::load_with_large(
        &cfg.cache,
        &cfg.large_assets,
        cfg.cache_origin.as_ref(),
        cfg.items_dat.as_deref(),
        cfg.deployment_mode == config::DeploymentMode::Local,
    )?;
    if let Some(source) = &cfg.registry {
        cache.add_release(source.delivery(cfg.registry_delta.as_ref())?)?;
    } else if cfg.registry_delta.is_some() {
        return Err("registry_delta requires registry".into());
    }
    Ok(Arc::new(cache))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let (path, check) = match args.as_slice() {
        [path] => (path, false),
        [flag, path] if flag == "--check-config" => (path, true),
        _ => return Err("usage: nemo [--check-config] CONFIG.json".into()),
    };
    let config_path = Path::new(path).to_path_buf();
    let cfg = config::Config::load(&config_path)?;
    let cache = Arc::new(std::sync::RwLock::new(load_cache(&cfg)?));
    let cfg = Arc::new(cfg);
    let loaded_tls = tls::load(&cfg)?;
    let mut acceptor = loaded_tls.acceptor;
    let mut tls_generation = 1u64;
    let intel = Arc::new(intelligence::SecurityIntelligence::new(&cfg.security)?);
    let turnstile = Arc::new(cloudflare::TurnstileVerifier::new(
        &cfg.turnstile,
        cfg.login_host.clone(),
    )?);
    let gate = Arc::new(admission::Admission::new(
        cfg.deployment_mode,
        &cfg.login_budget,
        &cfg.trusted_proxies,
        cfg.limits,
    )?);
    if check {
        cfg.discovery.build(cfg.game, &cfg.login_host)?;
        println!(
            "{}",
            serde_json::json!({
                "event":"config_valid",
                "mode":cfg.deployment_mode.as_str(),
                "sni":cfg.sni.len(),
                "tls_remaining_secs":loaded_tls.remaining_secs,
                "tls_status":tls::status_label(loaded_tls.status),
                "mtls":loaded_tls.mtls,
                "turnstile":turnstile.enabled(),
            })
        );
        return Ok(());
    }

    gate.metrics
        .set_tls_expiry_remaining_secs(loaded_tls.remaining_secs);
    let mut reload = JoinSet::new();
    #[cfg(unix)]
    let mut hup = signal(tokio::signal::unix::SignalKind::hangup())?;
    #[cfg(unix)]
    let mut term = signal(tokio::signal::unix::SignalKind::terminate())?;
    #[cfg(unix)]
    let mut stats = signal(tokio::signal::unix::SignalKind::user_defined1())?;
    let (stop, _) = tokio::sync::watch::channel(false);
    let listener = TcpListener::bind(cfg.listen).await?;
    let local = listener.local_addr()?;
    let authority = cfg.authority(local.port());
    let discovery = cfg.discovery.build(cfg.game, &authority)?;
    println!(
        "{}",
        serde_json::json!({
            "event":"ready",
            "listen":local.to_string(),
            "mode":cfg.deployment_mode.as_str(),
            "version":env!("CARGO_PKG_VERSION"),
        })
    );
    let gateway = cfg
        .control_socket
        .clone()
        .map(|socket| auth::Gateway::new(socket, authority, intel.clone(), turnstile.clone()))
        .map(Arc::new);
    let trace_budget = Arc::new(AtomicUsize::new(if cfg.trace_auth { 100 } else { 0 }));
    gate.metrics.set_ready(true);
    {
        let initial_cache = cache.read().unwrap_or_else(|e| e.into_inner()).clone();
        tokio::spawn(async move {
            initial_cache.warm_origin().await;
        });
    }
    let mut tasks = JoinSet::new();
    let shutdown = async {
        #[cfg(unix)]
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            _ = term.recv() => Ok(()),
        }
        #[cfg(not(unix))]
        tokio::signal::ctrl_c().await
    };
    tokio::pin!(shutdown);
    let mut accepted = 0u64;
    let limits = cfg.limits;
    let global_downloads = stream::GlobalPool::new(
        limits.max_concurrent_downloads,
        limits.max_downloads_per_connection,
    );
    let handshake_timeout = Duration::from_millis(limits.handshake_timeout_ms);
    loop {
        tokio::select! {
            signal = &mut shutdown => { signal?; break; }
            _ = async {
                #[cfg(unix)]
                stats.recv().await;
                #[cfg(not(unix))]
                std::future::pending::<()>().await;
            } => {
                gate.report(Some(serde_json::json!({
                    "attempts": gateway.as_ref().map(|g| g.attempts.snapshot()),
                    "providers": intel.snapshot(),
                    "turnstile": turnstile.snapshot(),
                })));
                pulse::report();
            },
            _ = async {
                #[cfg(unix)]
                hup.recv().await;
                #[cfg(not(unix))]
                std::future::pending::<()>().await;
            }, if reload.is_empty() => {
                let cfg = cfg.clone();
                let config_path = config_path.clone();
                reload.spawn_blocking(move || {
                    let tls_res = tls::load(&cfg);
                    let cache_res = config::Config::load(&config_path)
                        .ok()
                        .and_then(|next_cfg| load_cache(&next_cfg).ok());
                    (tls_res, cache_res)
                });
            }
            Some(result) = reload.join_next() => {
                let mut cache_reloaded = false;
                let ok = match result {
                    Ok((tls_res, cache_res)) => {
                        if let Some(next_cache) = cache_res {
                            *cache.write().unwrap_or_else(|e| e.into_inner()) = next_cache;
                            cache_reloaded = true;
                        }
                        if let Ok(next) = tls_res {
                            acceptor = next.acceptor;
                            tls_generation = tls_generation.saturating_add(1);
                            gate.metrics.set_tls_expiry_remaining_secs(next.remaining_secs);
                            true
                        } else {
                            gate.metrics.record_error(comfort_core::ErrorKind::Tls);
                            false
                        }
                    }
                    Err(_) => {
                        gate.metrics.record_error(comfort_core::ErrorKind::Tls);
                        false
                    }
                };
                println!(
                    "{}",
                    serde_json::json!({
                        "event":"tls_reload",
                        "ok":ok,
                        "tls_generation":tls_generation,
                        "zy_cache_reloaded":cache_reloaded,
                    })
                );
            }
            Some(result) = tasks.join_next() => {
                if result.is_err() { gate.metrics.record_error(comfort_core::ErrorKind::Internal); }
                gate.metrics.set_active_connections(tasks.len() as u64);
            }
            incoming = listener.accept(), if tasks.len() < limits.max_connections => {
                let (tcp, peer) = incoming?;
                let Some(conn_lease) = gate.connect(peer.ip(), tasks.len()) else { continue; };
                gate.metrics.set_active_connections(tasks.len() as u64 + 1);
                let gate = gate.clone();
                let mut stopping = stop.subscribe();
                accepted = accepted.saturating_add(1);
                let acceptor = acceptor.clone();
                let cache = cache.clone();
                let discovery = discovery.clone();
                let gateway = gateway.clone();
                let trace_budget = trace_budget.clone();
                let downloads = global_downloads.clone();
                tasks.spawn(async move {
                    let _conn_lease = conn_lease;
                    let tls = tokio::select! {
                        _ = stopping.changed() => return,
                        result = timeout(handshake_timeout, acceptor.accept(tcp)) => match result {
                            Ok(Ok(tls)) => tls,
                            _ => { gate.metrics.record_error(comfort_core::ErrorKind::Tls); return; }
                        }
                    };
                    let edge = Edge { discovery, gateway, trace_budget, gate, cache, limits, downloads };
                    edge.serve(tls, peer.ip(), stopping).await;
                });
            }
        }
    }
    gate.metrics.set_ready(false);
    drop(listener);
    stop.send_replace(true);
    while tasks.join_next().await.is_some() {}
    gate.metrics.set_active_connections(0);
    gate.report(Some(serde_json::json!({
        "attempts": gateway.as_ref().map(|g| g.attempts.snapshot()),
        "providers": intel.snapshot(),
        "turnstile": turnstile.snapshot(),
    })));
    println!(
        "{}",
        serde_json::json!({"event":"shutdown","accepted":accepted})
    );
    Ok(())
}

#[derive(Clone)]
struct Edge {
    discovery: discovery::Discovery,
    gateway: Option<Arc<auth::Gateway>>,
    trace_budget: Arc<AtomicUsize>,
    gate: Arc<admission::Admission>,
    cache: Arc<std::sync::RwLock<Arc<cache::Cache>>>,
    limits: config::RuntimeLimits,
    downloads: stream::GlobalPool,
}

impl Edge {
    async fn serve(
        self,
        tls: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
        ip: std::net::IpAddr,
        mut stopping: tokio::sync::watch::Receiver<bool>,
    ) {
        let limits = self.limits;
        let request_timeout = Duration::from_millis(limits.request_timeout_ms);
        let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
        let metrics = self.gate.clone();
        let mut http = http1::Builder::new();
        http.timer(TokioTimer::new())
            .header_read_timeout(request_timeout)
            .max_buf_size(limits.max_header_bytes.max(8192))
            .keep_alive(true);
        let count = AtomicUsize::new(0);
        let downloads = self.downloads.connection();
        let max_req = limits.http1_max_requests.saturating_sub(1);
        let edge = Arc::new(self);
        let service = service_fn(move |mut request: Request<Incoming>| {
            let started = std::time::Instant::now();
            let edge = edge.clone();
            let last = count.fetch_add(1, Ordering::Relaxed) >= max_req;
            let budget = if is_auth_post(&request) {
                auth_budget(request_timeout)
            } else {
                request_timeout
            };
            let mut trace = AuthTrace::reserve(&request, &edge.trace_budget);
            let valid = normalize_authority(&mut request);
            let asset =
                request.method() == Method::GET && request.uri().path().starts_with("/cache/");
            let lease = if valid && asset {
                downloads.reserve()
            } else {
                None
            };
            if asset && lease.is_none() {
                request.extensions_mut().insert(stream::Busy);
            }
            async move {
                let mut response = if !valid {
                    reply(StatusCode::BAD_REQUEST, Bytes::new())
                } else {
                    timeout(budget, edge.route(request, ip, &mut trace))
                        .await
                        .unwrap_or_else(|_| Ok(reply(StatusCode::REQUEST_TIMEOUT, Bytes::new())))?
                };
                let elapsed = started.elapsed();
                edge.gate.observe(elapsed);
                if let Some(trace) = trace {
                    trace.finish(&response, elapsed);
                }
                if h2 {
                    response.headers_mut().remove(header::CONNECTION);
                } else if last || response.status() == StatusCode::REQUEST_TIMEOUT {
                    response.headers_mut().insert(
                        header::CONNECTION,
                        header::HeaderValue::from_static("close"),
                    );
                }
                stream::Body::wrap(response, lease).await
            }
        });
        let idle = Duration::from_secs(limits.connection_idle_secs);
        let drain_budget = auth_budget(request_timeout);
        macro_rules! drain {
            ($connection:expr) => {{
                let connection = $connection;
                tokio::pin!(connection);
                let result = tokio::select! {
                    result = &mut connection => Some(result),
                    _ = stopping.changed() => None,
                    _ = tokio::time::sleep(idle) => None,
                };
                if let Some(result) = result {
                    if result.is_err() {
                        metrics
                            .metrics
                            .record_error(comfort_core::ErrorKind::Transport);
                    }
                } else {
                    connection.as_mut().graceful_shutdown();
                    let _ = timeout(drain_budget, connection).await;
                }
            }};
        }
        let io = TokioIo::new(tls);
        if h2 {
            let mut builder = http2::Builder::new(TokioExecutor::new());
            builder
                .max_concurrent_streams(limits.http2_max_streams)
                .max_header_list_size(limits.max_header_bytes as u32)
                .initial_stream_window_size(8192)
                .max_send_buf_size(65536)
                .max_pending_accept_reset_streams(16)
                .max_local_error_reset_streams(16);
            drain!(builder.serve_connection(io, service));
        } else {
            drain!(http.serve_connection(io, service));
        }
    }
}

fn normalize_authority<B>(request: &mut Request<B>) -> bool {
    if request.version() != hyper::Version::HTTP_2 {
        return request.uri().authority().is_none();
    }
    let Some(authority) = request.uri().authority() else {
        return false;
    };
    if request.uri().scheme_str() != Some("https") || authority.as_str().contains('@') {
        return false;
    }
    let Ok(value) = header::HeaderValue::from_str(authority.as_str()) else {
        return false;
    };
    if request
        .headers()
        .get_all(header::HOST)
        .iter()
        .any(|host| !host.as_bytes().eq_ignore_ascii_case(value.as_bytes()))
    {
        return false;
    }
    request.headers_mut().insert(header::HOST, value);
    true
}

#[test]
fn h2_authority_cannot_override_login_host() {
    let mut request = Request::builder()
        .version(hyper::Version::HTTP_2)
        .uri("https://localhost:8443/player/login/dashboard")
        .body(())
        .unwrap();
    assert!(normalize_authority(&mut request));
    assert_eq!(request.headers()[header::HOST], "localhost:8443");
    request
        .headers_mut()
        .append(header::HOST, header::HeaderValue::from_static("other.test"));
    assert!(!normalize_authority(&mut request));
}
