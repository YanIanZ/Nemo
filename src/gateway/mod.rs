//! HTTPS listener lifecycle, startup preflight, atomic SIGHUP reload, 30s background
//! expiry sweeper, SIGUSR1 structured telemetry and graceful connection draining.
pub mod tls;

use crate::{
    authentication::Gateway,
    cache::Cache,
    configuration::{Config, DeploymentMode},
    content::{catalog::CatalogReport, stream::GlobalPool},
    maintenance::MaintenanceController,
    observability::{pulse, status::StatusCache, RuntimeTelemetry},
    providers::{cloudflare::TurnstileVerifier, SecurityIntelligence},
    routing::Edge,
    security::Admission,
};
use std::{
    io,
    path::Path,
    sync::{atomic::AtomicUsize, Arc, RwLock},
    time::{Duration, Instant},
};
use tokio::{net::TcpListener, task::JoinSet, time::timeout};

#[cfg(unix)]
fn signal(kind: tokio::signal::unix::SignalKind) -> io::Result<tokio::signal::unix::Signal> {
    tokio::signal::unix::signal(kind)
}

fn load_cache(
    cfg: &Config,
    report: &CatalogReport,
) -> Result<Arc<Cache>, Box<dyn std::error::Error + Send + Sync>> {
    #[allow(unused_mut)]
    let mut cache = Cache::load_with_large(
        &cfg.cache,
        &cfg.large_assets,
        cfg.cache_origin.as_ref(),
        cfg.items_dat
            .as_deref()
            .filter(|_| {
                cfg.catalog.distribution
                    == crate::configuration::CatalogDistribution::AuthorizedLocal
                    && report.status == crate::content::catalog::CatalogStatus::Available
            })
            .map(|path| (path, report.sha256.as_deref())),
        cfg.deployment_mode == DeploymentMode::Local,
    )?;
    #[cfg(feature = "custom-items")]
    if let Some(source) = &cfg.registry {
        cache.add_release(source.delivery(cfg.registry_delta.as_ref())?)?;
    } else if cfg.registry_delta.is_some() {
        return Err("registry_delta requires registry".into());
    }
    Ok(Arc::new(cache))
}

struct TelemetrySources<'a> {
    gateway: Option<&'a Arc<Gateway>>,
    intel: &'a SecurityIntelligence,
    turnstile: &'a TurnstileVerifier,
    cache: &'a RwLock<Arc<Cache>>,
    catalog: &'a RwLock<CatalogReport>,
    maintenance: &'a MaintenanceController,
    telemetry: &'a RuntimeTelemetry,
    rate_limited: u64,
}

fn build_telemetry_bundle(src: TelemetrySources<'_>) -> serde_json::Value {
    let cache_snap = src
        .cache
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .snapshot();
    let catalog_snap = src
        .catalog
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let maint_snap = src.maintenance.snapshot();
    serde_json::json!({
        "attempts": src.gateway.map(|g| g.attempts.snapshot()),
        "sessions": src.gateway.map(|g| g.sessions.snapshot()),
        "tickets": src.gateway.map(|g| g.tickets.snapshot()),
        "kelp_ipc": src.gateway.map(|g| g.kelp.snapshot()),
        "providers": src.intel.snapshot(),
        "turnstile": src.turnstile.snapshot(),
        "cache": cache_snap,
        "catalog": catalog_snap,
        "maintenance": {
            "active": maint_snap.active,
            "block_auth": maint_snap.block_auth,
        },
        "runtime": src.telemetry.snapshot(src.rate_limited),
    })
}

pub async fn run() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let (path, check) = match args.as_slice() {
        [path] => (path, false),
        [flag, path] if flag == "--check-config" => (path, true),
        _ => return Err("usage: nemo [--check-config] CONFIG.json".into()),
    };
    let config_path = Path::new(path).to_path_buf();
    let cfg = Config::load(&config_path)?;
    let catalog_report = CatalogReport::evaluate(cfg.items_dat.as_deref(), &cfg.catalog);
    let cache = Arc::new(RwLock::new(load_cache(&cfg, &catalog_report)?));
    let cfg = Arc::new(cfg);
    let loaded_tls = tls::load(&cfg)?;
    let mut acceptor = loaded_tls.acceptor;
    let mut tls_generation = 1u64;
    let intel = Arc::new(SecurityIntelligence::new(&cfg.security)?);
    let turnstile = Arc::new(TurnstileVerifier::new(
        &cfg.turnstile,
        cfg.login_host.clone(),
    )?);
    let google = crate::authentication::google::Google::new(
        cfg.google_client_id.as_deref(),
        cfg.control_socket.is_some(),
    )?;
    let gate = Arc::new(Admission::new(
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
                "maintenance":cfg.maintenance.enabled,
                "catalog_status":catalog_report.status.as_str(),
                "catalog_distribution":catalog_report.distribution,
            })
        );
        return Ok(());
    }

    let telemetry = Arc::new(RuntimeTelemetry::new());
    let catalog = Arc::new(RwLock::new(catalog_report));
    let maintenance = Arc::new(MaintenanceController::new(
        &cfg.maintenance,
        cfg.discovery.maintenance.as_deref(),
    ));
    let status_cfg = Arc::new(cfg.status_page.clone());
    let status_cache = Arc::new(StatusCache::default());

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
        .map(|socket| {
            let mut gateway = Gateway::new(
                socket,
                authority,
                &cfg.sessions,
                cfg.limits.max_control_requests,
                intel.clone(),
                turnstile.clone(),
                telemetry.clone(),
            );
            gateway.google = google;
            gateway
        })
        .map(Arc::new);
    let trace_budget = Arc::new(AtomicUsize::new(if cfg.trace_auth { 100 } else { 0 }));
    gate.metrics.set_ready(true);

    // Warm configured upstream origin keys without blocking listener readiness.
    {
        let initial_cache = cache.read().unwrap_or_else(|e| e.into_inner()).clone();
        tokio::spawn(async move {
            initial_cache.warm_origin().await;
        });
    }

    // Bounded 30s incremental background cleanup loop; terminates deterministically via `stop`.
    let sweeper = {
        let mut sweep_stop = stop.subscribe();
        let sweep_gateway = gateway.clone();
        let sweep_gate = gate.clone();
        let sweep_intel = intel.clone();
        let sweep_turnstile = turnstile.clone();
        let sweep_cache = cache.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(30));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = sweep_stop.changed() => break,
                    _ = ticker.tick() => {
                        if let Some(ref g) = sweep_gateway {
                            g.sweep_expired();
                        }
                        sweep_gate.sweep_expired();
                        sweep_intel.sweep_expired();
                        sweep_turnstile.sweep_expired();
                        let current_cache = sweep_cache.read().unwrap_or_else(|e| e.into_inner()).clone();
                        current_cache.sweep_expired();
                    }
                }
            }
        })
    };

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
    let global_downloads = GlobalPool::new(
        limits.max_concurrent_downloads,
        limits.max_downloads_per_connection,
    );
    let handshake_timeout = Duration::from_millis(limits.handshake_timeout_ms);
    let catalog_policy = cfg.catalog.clone();

    loop {
        tokio::select! {
            signal = &mut shutdown => { signal?; break; }
            _ = async {
                #[cfg(unix)]
                stats.recv().await;
                #[cfg(not(unix))]
                std::future::pending::<()>().await;
            } => {
                telemetry.set_active_tasks(tasks.len());
                gate.report(Some(build_telemetry_bundle(TelemetrySources {
                    gateway: gateway.as_ref(),
                    intel: &intel,
                    turnstile: &turnstile,
                    cache: &cache,
                    catalog: &catalog,
                    maintenance: &maintenance,
                    telemetry: &telemetry,
                    rate_limited: gate.rate_limited_total(),
                })));
                pulse::report();
            },
            _ = async {
                #[cfg(unix)]
                hup.recv().await;
                #[cfg(not(unix))]
                std::future::pending::<()>().await;
            }, if reload.is_empty() => {
                let config_path = config_path.clone();
                reload.spawn_blocking(move || {
                    let next_cfg = Config::load(&config_path).ok();
                    let c = next_cfg?;
                    let tls = tls::load(&c).ok()?;
                    let report = CatalogReport::evaluate(c.items_dat.as_deref(), &c.catalog);
                    let cache = load_cache(&c, &report).ok()?;
                    Some((tls,cache,report,c))
                });
            }
            Some(result) = reload.join_next() => {
                let mut cache_reloaded = false;
                let mut cat_status = catalog.read().unwrap_or_else(|e| e.into_inner()).status.as_str();
                let ok = match result {
                    Ok(Some((next,next_cache,next_cat,c))) => {
                        *cache.write().unwrap_or_else(|e| e.into_inner()) = next_cache;
                        cache_reloaded = true;
                        cat_status = next_cat.status.as_str();
                        *catalog.write().unwrap_or_else(|e| e.into_inner()) = next_cat;
                        maintenance.reload(&c.maintenance, c.discovery.maintenance.as_deref());
                        let _ = intel.reload_local_db(c.security.local_ip_db.as_deref());
                        acceptor = next.acceptor;
                        tls_generation = tls_generation.saturating_add(1);
                        gate.metrics.set_tls_expiry_remaining_secs(next.remaining_secs);
                        true
                    }
                    _ => {
                        gate.metrics.record_error(comfort_core::ErrorKind::Tls);
                        false
                    }
                };
                // Keep extra keys alphabetically after "ok" so `"event":"tls_reload","ok":true`
                // matches tests/https.sh cleanly!
                println!(
                    "{}",
                    serde_json::json!({
                        "event":"tls_reload",
                        "ok":ok,
                        "tls_generation":tls_generation,
                        "zy_cache_reloaded":cache_reloaded,
                        "zy_catalog_status":cat_status,
                    })
                );
            }
            Some(result) = tasks.join_next() => {
                if result.is_err() { gate.metrics.record_error(comfort_core::ErrorKind::Internal); }
                gate.metrics.set_active_connections(tasks.len() as u64);
                telemetry.set_active_tasks(tasks.len());
            }
            incoming = listener.accept(), if tasks.len() < limits.max_connections => {
                let (tcp, peer) = incoming?;
                let Some(conn_lease) = gate.connect(peer.ip(), tasks.len()) else { continue; };
                gate.metrics.set_active_connections(tasks.len() as u64 + 1);
                telemetry.set_active_tasks(tasks.len() + 1);
                let gate = gate.clone();
                let mut stopping = stop.subscribe();
                accepted = accepted.saturating_add(1);
                let acceptor = acceptor.clone();
                let cache = cache.clone();
                let catalog = catalog.clone();
                let catalog_policy = catalog_policy.clone();
                let maintenance = maintenance.clone();
                let status_cfg = status_cfg.clone();
                let status_cache = status_cache.clone();
                let telemetry = telemetry.clone();
                let discovery = discovery.clone();
                let gateway = gateway.clone();
                let trace_budget = trace_budget.clone();
                let downloads = global_downloads.clone();
                tasks.spawn(async move {
                    let _conn_lease = conn_lease;
                    let hs_start = Instant::now();
                    let tls = tokio::select! {
                        _ = stopping.changed() => return,
                        result = timeout(handshake_timeout, acceptor.accept(tcp)) => match result {
                            Ok(Ok(tls)) => {
                                telemetry.record_tls_handshake(true, hs_start.elapsed());
                                tls
                            }
                            _ => {
                                telemetry.record_tls_handshake(false, hs_start.elapsed());
                                gate.metrics.record_error(comfort_core::ErrorKind::Tls);
                                return;
                            }
                        }
                    };
                    let edge = Edge {
                        discovery,
                        gateway,
                        trace_budget,
                        gate,
                        cache,
                        catalog,
                        catalog_policy,
                        maintenance,
                        status_cfg,
                        status_cache,
                        telemetry,
                        limits,
                        downloads,
                    };
                    edge.serve(tls, peer.ip(), stopping).await;
                });
            }
        }
    }
    gate.metrics.set_ready(false);
    drop(listener);
    stop.send_replace(true);
    let _ = sweeper.await;
    while tasks.join_next().await.is_some() {}
    gate.metrics.set_active_connections(0);
    telemetry.set_active_tasks(0);
    gate.report(Some(build_telemetry_bundle(TelemetrySources {
        gateway: gateway.as_ref(),
        intel: &intel,
        turnstile: &turnstile,
        cache: &cache,
        catalog: &catalog,
        maintenance: &maintenance,
        telemetry: &telemetry,
        rate_limited: gate.rate_limited_total(),
    })));
    println!(
        "{}",
        serde_json::json!({"event":"shutdown","accepted":accepted})
    );
    Ok(())
}
