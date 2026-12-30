//! HTTP/1.1 & HTTP/2 connection serving, authority normalization, route dispatch,
//! maintenance enforcement and redacted QA tracing.
use crate::{
    authentication::{self, auth_budget, ui, Gateway},
    cache::Cache,
    configuration::{CatalogPolicy, RuntimeLimits, StatusPageConfig},
    content::{
        catalog::CatalogReport,
        discovery::Discovery,
        stream::{self, FileRange, GlobalPool},
    },
    maintenance::MaintenanceController,
    observability::{
        pulse,
        status::{StatusCache, StatusInput},
        RuntimeTelemetry,
    },
    security::{Admission, RouteClass},
    sessions::{self, clear_logout, issued_session, saved_session, session_cookie},
    tickets::LoginResult,
};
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
    net::IpAddr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, RwLock,
    },
    time::{Duration, Instant},
};
use tokio::time::timeout;

pub fn reply(status: StatusCode, body: Bytes) -> Response<Full<Bytes>> {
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

pub fn html(status: StatusCode, body: impl Into<Bytes>) -> Response<Full<Bytes>> {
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
    // Preserve same-origin Referrer-Policy (commit 071e2e8) so WebView logins keep their origin.
    headers.insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("same-origin"),
    );
    response
}

pub fn health_response(ok: bool, head: bool) -> Response<Full<Bytes>> {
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

fn authenticated(
    gateway: &Gateway,
    result: LoginResult,
    old: Option<&str>,
) -> Response<Full<Bytes>> {
    let mut response = html(StatusCode::OK, result.body());
    if let Some(token) = result.refresh {
        gateway.sessions.rotate(&token, old, response.headers_mut());
    }
    response
}

fn clear_saved_session(
    suffix: &str,
    ttl_secs: u64,
    mut response: Response<Full<Bytes>>,
) -> Response<Full<Bytes>> {
    response
        .headers_mut()
        .append(header::SET_COOKIE, session_cookie(suffix, None, ttl_secs));
    response
}

fn native_sign_in(suffix: &str, ttl_secs: u64) -> Response<Full<Bytes>> {
    let mut response = reply(StatusCode::SEE_OTHER, Bytes::new());
    response.headers_mut().insert(
        header::LOCATION,
        header::HeaderValue::from_static("/player/login/dashboard"),
    );
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    clear_saved_session(suffix, ttl_secs, response)
}

fn refresh_form(body: &[u8]) -> bool {
    if refresh_fields(body) {
        return true;
    }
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

pub fn is_auth_post(request: &Request<Incoming>) -> bool {
    request.method() == Method::POST
        && matches!(
            request.uri().path(),
            "/player/sso/google"
                | "/player/sso/logout"
                | "/player/growid/login/validate"
                | "/player/growid/validate/checktoken"
                | "/player/logout"
                | "/player/login/dashboard"
                | "/player/account/switch"
                | "/player/recover"
        )
}

pub fn normalize_authority<B>(request: &mut Request<B>) -> bool {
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

#[derive(Clone)]
pub struct Edge {
    pub discovery: Discovery,
    pub gateway: Option<Arc<Gateway>>,
    pub trace_budget: Arc<AtomicUsize>,
    pub gate: Arc<Admission>,
    pub cache: Arc<RwLock<Arc<Cache>>>,
    pub catalog: Arc<RwLock<CatalogReport>>,
    pub catalog_policy: CatalogPolicy,
    pub maintenance: Arc<MaintenanceController>,
    pub status_cfg: Arc<StatusPageConfig>,
    pub status_cache: Arc<StatusCache>,
    pub telemetry: Arc<RuntimeTelemetry>,
    pub limits: RuntimeLimits,
    pub downloads: GlobalPool,
}

impl Edge {
    pub async fn serve(
        self,
        tls: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
        ip: IpAddr,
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
            let started = Instant::now();
            let edge = edge.clone();
            let last = count.fetch_add(1, Ordering::Relaxed) >= max_req;
            let budget = if is_auth_post(&request) || request.uri().path() == "/player/sso/callback"
            {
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
                if response.status().is_server_error() {
                    edge.telemetry.record_5xx();
                }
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

    async fn route(
        &self,
        request: Request<Incoming>,
        ip: IpAddr,
        trace: &mut Option<AuthTrace>,
    ) -> Result<Response<Full<Bytes>>, Infallible> {
        use hyper::body::Body;
        let timer = pulse::start(request.uri().path());
        let response = self.inner_route(request, ip, trace).await?;
        let planned_bytes = response.extensions().get::<FileRange>().map_or_else(
            || response.body().size_hint().exact().unwrap_or(0),
            |f| f.length,
        );
        timer.finish(response.status(), planned_bytes);
        Ok(response)
    }

    async fn inner_route(
        &self,
        request: Request<Incoming>,
        ip: IpAddr,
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
        let class = RouteClass::classify(request.method(), request.uri().path());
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

        let maint = self.maintenance.snapshot();

        if matches!(*request.method(), Method::GET | Method::HEAD) {
            let head = request.method() == Method::HEAD;
            let req_path = request.uri().path();
            if req_path == "/healthz" {
                return Ok(health_response(gate.metrics.is_ready(), head));
            }
            if req_path == "/readyz" {
                let catalog_ok = !self.catalog_policy.require_compatible_for_ready
                    || self
                        .catalog
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .status
                        .is_healthy_for_ready();
                let ready = gate.metrics.is_ready()
                    && gateway.as_ref().is_none_or(|g| g.socket_ready())
                    && catalog_ok;
                return Ok(health_response(ready, head));
            }
            if self.status_cfg.enabled && matches!(req_path, "/" | "/index.html" | "/api/status") {
                let cat_snap = self
                    .catalog
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                let status_in = StatusInput {
                    cfg: &self.status_cfg,
                    gateway_ready: gate.metrics.is_ready(),
                    kelp_ready: gateway.as_ref().is_none_or(|g| g.socket_ready()),
                    maintenance: &maint,
                    catalog_status: cat_snap.status,
                    catalog_distribution: cat_snap.distribution,
                    active_connections: self.telemetry.active_tasks(),
                    total_requests: gate.total_requests(),
                    uptime_secs: self.telemetry.uptime_secs(),
                };
                return Ok(if req_path == "/api/status" {
                    self.status_cache.json_response(&status_in, head)
                } else {
                    self.status_cache.html_response(&status_in, head)
                });
            }
            if let Some(key) = req_path.strip_prefix("/cache/") {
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
                let ttfb_start = Instant::now();
                let resp = cache.serve(key, request.headers(), head).await;
                self.telemetry.record_cache_ttfb(ttfb_start.elapsed());
                return Ok(resp);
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
        let form_cookie = sessions::form_cookie(request.headers()).map(str::to_owned);
        let live_maint_msg = maint.active.then_some(maint.message.as_str());
        let discovery_reply = (request.method() == Method::POST
            && request.uri().path() == "/growtopia/server_data.php")
            .then(|| discovery.response(request.headers(), live_maint_msg));
        let credentials = match sessions::credentials(request.headers()) {
            Ok(c) => c,
            Err(status) if login || native_start => return Ok(reply(status, Bytes::new())),
            Err(_) => Default::default(),
        };
        let suffix = credentials.suffix.to_owned();
        let saved = credentials.saved.map(str::to_owned);
        let logout_handle = credentials.handle.map(str::to_owned);
        let old = (saved.is_some() || logout_handle.is_some()).then_some(suffix.as_str());
        let session_ttl = gateway
            .as_ref()
            .map_or(900, |g| g.sessions.session_ttl_secs());
        let method = request.method().clone();
        let path = request.uri().path().to_owned();
        let query = request.uri().query().unwrap_or("").to_owned();
        let sso_cookie = if path.starts_with("/player/sso") || path == "/player/account" {
            authentication::google::read_cookie(request.headers(), path == "/player/sso/callback")
        } else {
            None
        };
        let wants_html = request
            .headers()
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|accept| {
                accept
                    .split(',')
                    .any(|mime| mime.trim().eq_ignore_ascii_case("text/html"))
            });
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
                trace.native_fields = Some(authentication::native_field_pair(&body));
            }
            if method == Method::POST && matches!(trace.endpoint, "checktoken" | "refresh") {
                trace.refresh_shape = Some(authentication::refresh_shape(&body));
            }
        }
        if let Some(response) = discovery_reply {
            return Ok(response);
        }

        // Enforce maintenance.block_auth on login, token validation & recovery while keeping
        // logout and session inspection available!
        if maint.block_auth
            && matches!(
                path.as_str(),
                "/player/sso/google"
                    | "/player/sso/callback"
                    | "/player/login/dashboard"
                    | "/player/growid/login/validate"
                    | "/player/growid/checktoken"
                    | "/player/growid/validate/checktoken"
                    | "/player/recover"
            )
        {
            let mut resp = if matches!(
                path.as_str(),
                "/player/growid/login/validate" | "/player/growid/validate/checktoken"
            ) {
                let mut r = html(
                    StatusCode::SERVICE_UNAVAILABLE,
                    r#"{"status":"error","message":"Maintenance in progress."}"#,
                );
                r.headers_mut().insert(
                    header::RETRY_AFTER,
                    header::HeaderValue::from(maint.retry_after_secs),
                );
                r
            } else {
                ui::render_maintenance_page(&maint.message, maint.retry_after_secs)
            };
            let out = resp.headers_mut();
            out.insert(
                header::CACHE_CONTROL,
                header::HeaderValue::from_static("no-store, private"),
            );
            out.insert(
                "cdn-cache-control",
                header::HeaderValue::from_static("no-store"),
            );
            return Ok(resp);
        }

        if path == "/player/sso" || path.starts_with("/player/sso/") {
            let Some(g) = gateway.as_ref() else {
                return Ok(html(StatusCode::NOT_FOUND, ""));
            };
            let Some(google) = g.google.as_ref() else {
                return Ok(html(StatusCode::NOT_FOUND, ""));
            };
            let cookie = sso_cookie.as_deref();
            return Ok(match (&method, path.as_str()) {
                (&Method::GET, "/player/sso") => google.portal(cookie, query == "failed"),
                (&Method::GET, "/player/sso/callback") => {
                    google.callback(&g.authority, &query, cookie).await
                }
                (&Method::POST, "/player/sso/logout") if has_origin && content_type_ok => {
                    google.logout(cookie)
                }
                (&Method::POST, "/player/sso/google")
                    if has_origin
                        && content_type_ok
                        && form_cookie
                            .as_ref()
                            .is_some_and(|t| body.as_ref() == format!("_token={t}").as_bytes()) =>
                {
                    google.start(&g.authority)
                }
                _ => html(StatusCode::FORBIDDEN, "Sign-in request rejected."),
            });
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
            return Ok(native_sign_in(&suffix, session_ttl));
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
                return Ok(native_sign_in(&suffix, session_ttl));
            }
            return Ok(reply(StatusCode::FORBIDDEN, Bytes::new()));
        }

        let dashboard_notice = if maint.active {
            ui::DashboardNotice::Maintenance(&maint.message)
        } else if query == "notice=expired" {
            ui::DashboardNotice::SessionExpired
        } else if query == "notice=switched" {
            ui::DashboardNotice::AccountSwitched
        } else {
            ui::DashboardNotice::None
        };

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
                    return Ok(if saved.is_none() {
                        reply(StatusCode::NO_CONTENT, Bytes::new())
                    } else {
                        forbidden()
                    });
                };
                let Some((expected, target)) =
                    gateway.sessions.lookup(&suffix, &handle, saved.as_deref())
                else {
                    return Ok(forbidden());
                };
                if !bool::from(id.as_bytes().ct_eq(expected.as_bytes())) {
                    return Ok(forbidden());
                }
                let status = match gateway.logout(&target).await {
                    Ok(()) => StatusCode::NO_CONTENT,
                    Err(StatusCode::UNAUTHORIZED) => StatusCode::UNAUTHORIZED,
                    Err(status) => return Ok(reply(status, Bytes::new())),
                };
                let mut response =
                    clear_saved_session(&suffix, session_ttl, reply(status, Bytes::new()));
                clear_logout(&suffix, response.headers_mut());
                response
            }
            (&Method::GET, "/player/account") => match gateway {
                Some(g) => {
                    let token = g.ensure_form_token(form_cookie.as_deref());
                    ui::render_account_page(
                        saved.is_some(),
                        logout_handle.is_some(),
                        g.socket_ready(),
                        g.google
                            .as_ref()
                            .and_then(|s| s.email(sso_cookie.as_deref())),
                        &token,
                    )
                }
                None => ui::render_service_unavailable_page("Account service is not configured."),
            },
            (&Method::POST, "/player/account/switch") => {
                use subtle::ConstantTimeEq;
                let forbidden = || reply(StatusCode::FORBIDDEN, Bytes::new());
                let (Some(g), Some(form)) = (gateway, form_cookie) else {
                    return Ok(forbidden());
                };
                let Some(submitted) = std::str::from_utf8(&body)
                    .ok()
                    .and_then(|s| s.strip_prefix("_token="))
                else {
                    return Ok(forbidden());
                };
                if !has_origin
                    || !content_type_ok
                    || !bool::from(submitted.as_bytes().ct_eq(form.as_bytes()))
                {
                    return Ok(forbidden());
                }
                let target = match logout_handle {
                    Some(ref h) => g
                        .sessions
                        .lookup(&suffix, h, saved.as_deref())
                        .map(|(_, tok)| tok),
                    None => saved.clone(),
                };
                if let Some(tok) = target.as_deref() {
                    match g.logout(tok).await {
                        Ok(()) | Err(StatusCode::UNAUTHORIZED) => {}
                        Err(status) => {
                            return Ok(ui::render_service_unavailable_page(
                                if status == StatusCode::GATEWAY_TIMEOUT {
                                    "Timed out while closing your previous session. Please retry."
                                } else {
                                    "Session service is temporarily unavailable."
                                },
                            ));
                        }
                    }
                }
                let mut redirect = reply(StatusCode::SEE_OTHER, Bytes::new());
                redirect.headers_mut().insert(
                    header::LOCATION,
                    header::HeaderValue::from_static("/player/login/dashboard?notice=switched"),
                );
                let mut cleared = clear_saved_session(&suffix, session_ttl, redirect);
                clear_logout(&suffix, cleared.headers_mut());
                cleared
            }
            (&Method::GET, "/player/recover") => match gateway {
                Some(g) => {
                    let token = g.ensure_form_token(form_cookie.as_deref());
                    ui::render_recovery_page(
                        &token,
                        ui::RecoveryBanner::Form,
                        g.recovery_notice(),
                        StatusCode::OK,
                    )
                }
                None => ui::render_service_unavailable_page("Recovery service is not configured."),
            },
            (&Method::POST, "/player/recover") => match gateway {
                Some(g) if content_type_ok && has_origin => {
                    let token = g.ensure_form_token(form_cookie.as_deref());
                    match g.submit_recovery(&body, form_cookie.as_deref(), ip) {
                        Ok(()) => ui::render_recovery_page(
                            &token,
                            ui::RecoveryBanner::Submitted,
                            g.recovery_notice(),
                            StatusCode::OK,
                        ),
                        Err(StatusCode::FORBIDDEN) => reply(StatusCode::FORBIDDEN, Bytes::new()),
                        Err(StatusCode::TOO_MANY_REQUESTS) => {
                            gate.metrics.inc_http_rejected();
                            ui::render_recovery_page(
                                &token,
                                ui::RecoveryBanner::RateLimited,
                                g.recovery_notice(),
                                StatusCode::TOO_MANY_REQUESTS,
                            )
                        }
                        Err(_) => ui::render_recovery_page(
                            &token,
                            ui::RecoveryBanner::InvalidGrowId,
                            g.recovery_notice(),
                            StatusCode::BAD_REQUEST,
                        ),
                    }
                }
                Some(_) => reply(StatusCode::FORBIDDEN, Bytes::new()),
                None => ui::render_service_unavailable_page("Recovery service is not configured."),
            },
            (&Method::GET | &Method::POST, "/player/login/dashboard") => match gateway {
                Some(g) if native_post && no_type && !authentication::native_field_pair(&body) => {
                    let target = match logout_handle {
                        Some(handle) => {
                            let entry = g.sessions.lookup(&suffix, &handle, saved.as_deref());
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
                        session_ttl,
                        g.dashboard(
                            false,
                            form_cookie.as_deref(),
                            &body,
                            ui::DashboardNotice::None,
                        ),
                    );
                    clear_logout(&suffix, page.headers_mut());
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
                            let mut page =
                                g.dashboard(true, form_cookie.as_deref(), &body, dashboard_notice);
                            g.sessions.rotate(&browser, old, page.headers_mut());
                            page
                        }
                        Ok(None) => {
                            g.dashboard(false, form_cookie.as_deref(), &body, dashboard_notice)
                        }
                        Err(status) => html(status, "Login unavailable."),
                    }
                }
                Some(g) => {
                    let mut page = g.dashboard(
                        saved.is_some() && method == Method::GET,
                        form_cookie.as_deref(),
                        &body,
                        dashboard_notice,
                    );
                    if method == Method::GET {
                        if let Some((id, _)) = logout_handle
                            .as_deref()
                            .and_then(|h| g.sessions.lookup(&suffix, h, saved.as_deref()))
                        {
                            page.headers_mut()
                                .insert("nemo-logout-id", id.parse().unwrap());
                        }
                    }
                    page
                }
                None => ui::render_service_unavailable_page("Login service unavailable."),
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
                                session_ttl,
                                gateway.dashboard(
                                    false,
                                    form_cookie.as_deref(),
                                    &[],
                                    ui::DashboardNotice::SessionExpired,
                                ),
                            )
                        }
                        Err(StatusCode::TOO_MANY_REQUESTS) => {
                            gate.metrics.inc_http_rejected();
                            html(
                                StatusCode::TOO_MANY_REQUESTS,
                                "Too many attempts. Please try again later.",
                            )
                        }
                        Err(StatusCode::UNAUTHORIZED) if wants_html => {
                            let mut page = gateway.dashboard(
                                false,
                                form_cookie.as_deref(),
                                &[],
                                ui::DashboardNotice::LoginRejected,
                            );
                            *page.status_mut() = StatusCode::UNAUTHORIZED;
                            page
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
                    Err(StatusCode::UNAUTHORIZED) if native_refresh => {
                        native_sign_in(&suffix, session_ttl)
                    }
                    Err(StatusCode::UNAUTHORIZED) => clear_saved_session(
                        &suffix,
                        session_ttl,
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

pub struct AuthTrace {
    endpoint: &'static str,
    method: &'static str,
    has_cookie: bool,
    native_fields: Option<bool>,
    refresh_shape: Option<&'static str>,
}

impl AuthTrace {
    pub fn reserve(request: &Request<Incoming>, budget: &AtomicUsize) -> Option<Self> {
        let endpoint = match request.uri().path() {
            "/player/login/dashboard" => "dashboard",
            "/player/logout" => "logout",
            "/player/growid/login/validate" => "login",
            "/player/growid/checktoken" => "checktoken",
            "/player/growid/validate/checktoken" => "refresh",
            "/player/account/switch" => "switch",
            "/player/recover" => "recover",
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
            has_cookie: matches!(saved_session(request.headers()), Ok(Some(_))),
        })
    }

    pub fn finish(self, response: &Response<Full<Bytes>>, elapsed: Duration) {
        eprintln!(
            "{}",
            serde_json::json!({
                "event":"qa_auth",
                "endpoint":self.endpoint,
                "method":self.method,
                "status":response.status().as_u16(),
                "elapsed_ms":elapsed.as_millis(),
                "has_session_cookie":self.has_cookie,
                "refresh_shape":self.refresh_shape,
                "native_fields":self.native_fields,
                "issued_session_cookie":issued_session(response.headers()),
            })
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h2_authority_cannot_override_login_host_and_html_keeps_same_origin_referrer() {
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

        let doc = html(StatusCode::OK, "ok");
        assert_eq!(doc.headers()[header::REFERRER_POLICY], "same-origin");
    }
}
