mod config;

use comfort_security::tls::{AcmeChallengeStore, TlsCertManager};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    body::{Bytes, Incoming},
    header,
    server::conn::http1,
    service::service_fn,
    Method, Request, Response, StatusCode,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{
    convert::Infallible,
    io::{self, Read},
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio::{net::TcpListener, task::JoinSet, time::timeout};
use tokio_rustls::TlsAcceptor;

const CONNECTIONS: usize = 64;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

fn reply(status: StatusCode, body: Bytes) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(body));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("text/plain"),
    );
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

async fn route(
    request: Request<Incoming>,
    discovery: Bytes,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let status = match (request.method(), request.uri().path()) {
        (&Method::POST, "/growtopia/server_data.php") => {
            match Limited::new(request.into_body(), 4096).collect().await {
                Ok(_) => return Ok(reply(StatusCode::OK, discovery)),
                Err(error) if error.is::<http_body_util::LengthLimitError>() => {
                    StatusCode::PAYLOAD_TOO_LARGE
                }
                Err(_) => StatusCode::BAD_REQUEST,
            }
        }
        (_, "/growtopia/server_data.php") => StatusCode::METHOD_NOT_ALLOWED,
        _ => StatusCode::NOT_FOUND,
    };
    Ok(reply(status, Bytes::new()))
}

fn read_pem(path: &Path, private: bool) -> io::Result<Vec<u8>> {
    let file = std::fs::File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "PEM must be a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if private && metadata.permissions().mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "TLS key must be private",
            ));
        }
    }
    let limit = if private { 64 * 1024 } else { 1024 * 1024 };
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "PEM size exceeds limit",
        ));
    }
    Ok(bytes)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args_os()
        .nth(1)
        .ok_or("usage: nemo CONFIG.json")?;
    let cfg = config::Config::load(Path::new(&path))?;
    let certificates = TlsCertManager::from_pem_bytes(
        &read_pem(&cfg.certificate, false)?,
        &read_pem(&cfg.private_key, true)?,
        Arc::new(AcmeChallengeStore::new()),
    )?;
    for (name, material) in &cfg.sni {
        certificates.set_domain_certificate(
            name,
            &read_pem(&material.certificate, false)?,
            &read_pem(&material.private_key, true)?,
        )?;
    }
    let mut tls = (*certificates.build_server_config(true)?).clone();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind(cfg.listen).await?;
    let local = listener.local_addr()?;
    let authority = if local.port() == 443 {
        cfg.login_host
    } else {
        format!("{}:{}", cfg.login_host, local.port())
    };
    let discovery = Bytes::from(format!(
        "server|{}\nport|{}\ntype|1\nloginurl|{}\nmeta|-\nRTENDMARKERBS1001",
        cfg.game.ip(),
        cfg.game.port(),
        authority
    ));
    println!(
        "{}",
        serde_json::json!({"event":"ready","listen":local.to_string()})
    );
    let mut tasks = JoinSet::new();
    let shutdown = tokio::signal::ctrl_c();
    tokio::pin!(shutdown);
    let mut accepted = 0u64;
    loop {
        tokio::select! {
            signal = &mut shutdown => { signal?; break; }
            Some(_) = tasks.join_next() => {}
            incoming = listener.accept(), if tasks.len() < CONNECTIONS => {
                let (tcp, _) = incoming?;
                accepted = accepted.saturating_add(1);
                let acceptor = acceptor.clone();
                let discovery = discovery.clone();
                tasks.spawn(async move {
                    if let Ok(Ok(tls)) = timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                        let mut http = http1::Builder::new();
                        http.timer(TokioTimer::new()).header_read_timeout(REQUEST_TIMEOUT)
                            .max_buf_size(8192).keep_alive(false);
                        let connection = http.serve_connection(
                            TokioIo::new(tls), service_fn(move |request| route(request, discovery.clone())),
                        );
                        let _ = timeout(REQUEST_TIMEOUT, connection).await;
                    }
                });
            }
        }
    }
    drop(listener);
    while tasks.join_next().await.is_some() {}
    println!(
        "{}",
        serde_json::json!({"event":"shutdown","accepted":accepted})
    );
    Ok(())
}
