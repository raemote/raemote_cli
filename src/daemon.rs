//! The `raemoted` daemon: assembles the endpoint, protocol handlers, discovery
//! engine, and IPC server, then runs until shutdown.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use iroh::Endpoint;
use iroh::endpoint::presets;
use iroh::protocol::Router;
use tokio::sync::{Notify, mpsc};
use tracing_subscriber::EnvFilter;

use crate::auth::{AuthState, scope_from_ports};
use crate::bind::{BIND_ALPN, BindHandler};
use crate::catalog::{Catalog, ExposedApp};
use crate::config::{self, Config};
use crate::discovery::model::Origin;
use crate::discovery::{self, DiscoveryEngine};
use crate::http::{AppState, DiscoveryHandle, SERVE_ALPN, ServeHandler};
use crate::ipc::unix::IpcHandler;
use crate::ipc::{
    self, AppInfoResponse, DiscoverReportResponse, ReloadResponse, Request, Response,
    StatusResponse, TokenResponse,
};
use crate::push::{NotifyRequest, PushService};
use crate::qr::print_binding;
use crate::ssh::{SSH_ALPN, SshHandler};
use crate::watchdog::{EndpointHandle, HealRequest, RelayActorSignal, RelayActorWedgeLayer};

/// How long `DiscoverNow` waits for a scan to complete.
const DISCOVER_NOW_TIMEOUT: Duration = Duration::from_secs(3);

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn is_valid_catalog_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

/// Daemon state shared with the IPC handler.
#[derive(Clone)]
struct DaemonState {
    config: Arc<RwLock<Config>>,
    config_generation: Arc<AtomicU64>,
    catalog: Arc<RwLock<Catalog>>,
    discovery: DiscoveryHandle,
    auth: Arc<AuthState>,
    /// The live endpoint (replaced in place by the watchdog), shared so status
    /// always reports the running node.
    endpoints: EndpointHandle,
    active_connections: Arc<AtomicUsize>,
    /// Per-node rate/concurrency limiters, shared with the serve handler so a
    /// revoked device's entry can be dropped (a client that merely
    /// disconnects and reconnects keeps its limiter — that is intended).
    limiters: crate::http::LimiterRegistry,
    started_at: Instant,
    config_path: std::path::PathBuf,
    shutdown: Arc<Notify>,
    /// Why the last discovery scan skipped each listening socket.
    last_scan: Arc<RwLock<Vec<discovery::listener::Skipped>>>,
    /// Push registration and relay orchestration.
    push: Arc<PushService>,
    /// Runtime-only apps added with `raemote expose`.
    exposed: Arc<RwLock<Vec<ExposedApp>>>,
}

impl DaemonState {
    fn apps_snapshot(&self) -> Vec<AppInfoResponse> {
        let catalog = self.catalog.read().expect("catalog poisoned");
        catalog
            .apps()
            .iter()
            .map(|app| AppInfoResponse {
                name: app.name.clone(),
                host: app.origin.host.clone(),
                port: app.origin.port,
                scheme: app.origin.scheme.as_str().to_string(),
                source: app.source.as_str().to_string(),
                title: app.title.clone(),
                icon: app.icon.clone(),
                process: app.process.clone(),
            })
            .collect()
    }
}

impl IpcHandler for DaemonState {
    async fn handle(&self, req: Request, _ipc_token: &str) -> Response {
        match req {
            Request::Hello { .. } => Response::Ok, // already handled by server
            Request::Status => {
                let token_info = self.auth.current_token_info();
                let discovered_count = self
                    .catalog
                    .read()
                    .expect("catalog poisoned")
                    .discovered_count();
                let (server_name, sshd_enabled, sshd_port, webhook_enabled, webhook_bind) = {
                    let cfg = self.config.read().expect("config poisoned");
                    (
                        config::server_name(&cfg),
                        cfg.sshd.enabled,
                        cfg.sshd.port,
                        cfg.webhook.enabled,
                        cfg.webhook.bind.clone(),
                    )
                };
                let push_status = self.push.status();
                Response::Status(Box::new(StatusResponse {
                    version: env!("CARGO_PKG_VERSION").to_string(),
                    name: server_name,
                    node_id: self.endpoints.id().to_string(),
                    uptime_secs: self.started_at.elapsed().as_secs(),
                    config_path: self.config_path.display().to_string(),
                    authorized_count: self.auth.authorized_count(),
                    discovered_count,
                    token_expires_at_unix: token_info.as_ref().map(|t| t.expires_at_unix),
                    token_ttl_secs: token_info.as_ref().map(|t| t.ttl.as_secs()),
                    active_connections: self.active_connections.load(Ordering::Relaxed),
                    cached_limiters: self.limiters.len(),
                    relay_urls: {
                        let endpoint = self.endpoints.endpoint();
                        endpoint
                            .addr()
                            .addrs
                            .iter()
                            .filter_map(|a| match a {
                                iroh::TransportAddr::Relay(url) => Some(url.to_string()),
                                _ => None,
                            })
                            .collect()
                    },
                    bound_sockets: self
                        .endpoints
                        .endpoint()
                        .bound_sockets()
                        .iter()
                        .map(|a| a.to_string())
                        .collect(),
                    relay_connected: crate::watchdog::relay_connected(&self.endpoints.endpoint()),
                    endpoint_uptime_secs: self.endpoints.uptime().as_secs(),
                    endpoint_restarts: self.endpoints.restarts(),
                    endpoint_last_restart: self.endpoints.last_restart().map(|r| {
                        ipc::EndpointRestart {
                            reason: r.reason,
                            at_unix: r.at_unix,
                        }
                    }),
                    sshd_enabled,
                    sshd_port,
                    push_enabled: push_status.enabled,
                    push_relay_url: push_status.relay_url,
                    push_token_set: push_status.token_set,
                    push_registered_count: push_status.registered_devices,
                    push_last_error: push_status.last_error,
                    push_server_id: push_status.server_id,
                    push_entitlement: push_status.entitlement,
                    push_entitlement_error: push_status.entitlement_error,
                    webhook_enabled,
                    webhook_bind,
                }))
            }
            Request::GetToken => match self.auth.current_token_info() {
                Some(info) => {
                    let uri = info.uri(self.endpoints.id());
                    Response::Token(TokenResponse {
                        uri,
                        expires_at_unix: info.expires_at_unix,
                        scope: info.scope,
                        ssh: info.ssh,
                    })
                }
                None => Response::Error("no active token".into()),
            },
            Request::RefreshToken {
                ttl_secs,
                allow_ports,
                full_access,
                allow_ssh,
            } => {
                let (default_ttl, fixed, config_scope, scope) = {
                    let cfg = self.config.read().expect("config poisoned");
                    (
                        cfg.bind.token_ttl_secs,
                        cfg.bind.token.clone(),
                        cfg.bind.default_scope(),
                        cfg.bind.link_scope(allow_ports, full_access),
                    )
                };
                let ssh = allow_ssh.unwrap_or(matches!(scope, crate::auth::Scope::All));
                let ttl = Duration::from_secs(ttl_secs.unwrap_or(default_ttl));
                // A pinned link has the same value after a restart, so the
                // config scope (applied at startup) is what will actually
                // survive: warn when an ad-hoc restriction would be lost.
                if fixed.is_some() && scope != config_scope {
                    tracing::warn!(
                        scope = %crate::auth::scope_json(&scope),
                        restart_scope = %crate::auth::scope_json(&config_scope),
                        "bind.token is pinned: this link's restriction differs from \
                         bind.allow_ports and will be reset to it on restart"
                    );
                }
                let info = self
                    .auth
                    .mint_token_with_ssh(ttl, fixed.as_deref(), scope, ssh);
                let uri = info.uri(self.endpoints.id());
                Response::Token(TokenResponse {
                    uri,
                    expires_at_unix: info.expires_at_unix,
                    scope: info.scope,
                    ssh: info.ssh,
                })
            }
            Request::SetDeviceAccess {
                node_id,
                allow_ports,
                full_access,
                allow_ssh,
            } => match node_id.parse::<iroh::EndpointId>() {
                Ok(id) => {
                    let mut result = Ok(());
                    if allow_ports.is_some() || full_access {
                        let scope = if full_access {
                            crate::auth::Scope::All
                        } else {
                            scope_from_ports(allow_ports)
                        };
                        result = self.auth.set_scope(id, scope);
                    }
                    if result.is_ok()
                        && let Some(ssh) = allow_ssh
                    {
                        result = self.auth.set_ssh_grant(id, ssh);
                    }
                    match result {
                        Ok(()) => Response::Ok,
                        Err(e) => Response::Error(e.to_string()),
                    }
                }
                Err(_) => Response::Error(format!("invalid node id: {node_id}")),
            },
            Request::Notify {
                device_id,
                title,
                content,
                target,
                ttl_secs,
                collapse,
                private,
                dry_run,
                message_id,
            } => match crate::push::resolve_device(&self.auth, &device_id) {
                Ok(node) => match self
                    .push
                    .notify(
                        &self.auth,
                        NotifyRequest {
                            node,
                            title,
                            content,
                            target,
                            ttl_secs,
                            collapse,
                            private,
                            dry_run,
                            message_id,
                        },
                    )
                    .await
                {
                    Ok(outcome) => Response::Notify(outcome),
                    Err(err) => Response::Error(err.to_string()),
                },
                Err(err) => Response::Error(err.to_string()),
            },
            Request::NotifyAll {
                title,
                content,
                target,
                ttl_secs,
                collapse,
                private,
                dry_run,
            } => {
                let outcome = self
                    .push
                    .notify_all(
                        &self.auth,
                        crate::push::NotifyAllRequest {
                            title,
                            content,
                            target,
                            ttl_secs,
                            collapse,
                            private,
                            dry_run,
                        },
                    )
                    .await;
                if outcome.results.is_empty() {
                    Response::Error("no authorized device has a push registration".into())
                } else {
                    Response::NotifyAll(outcome)
                }
            }
            Request::PushStatus => Response::PushStatus(self.push.status()),
            Request::Reload => match config::reload(&self.config_path) {
                Ok(new_cfg) => {
                    if let Err(e) = config::validate(&new_cfg) {
                        return Response::Error(format!("config validation failed: {e}"));
                    }
                    // Report fields whose change only applies after a restart.
                    let restart_required: Vec<String> = {
                        let cfg = self.config.read().expect("config poisoned");
                        cfg.restart_required_fields(&new_cfg)
                            .into_iter()
                            .map(str::to_string)
                            .collect()
                    };
                    // Apply hot-reloadable fields.
                    {
                        let mut cfg = self.config.write().expect("config poisoned");
                        *cfg = new_cfg;
                    }
                    self.auth.set_max_attempts(
                        self.config
                            .read()
                            .expect("config poisoned")
                            .bind
                            .max_failed_attempts,
                    );
                    self.config_generation.fetch_add(1, Ordering::Relaxed);
                    // Rebuild catalog + rescan so manual/discovery changes apply.
                    self.discovery.trigger.notify_one();
                    // The entitlement refresh loop may be sleeping on the old
                    // interval (or push may have just been enabled). Refresh
                    // in the background so `reload` stays fast even when the
                    // relay is unreachable.
                    let push = self.push.clone();
                    tokio::spawn(async move {
                        if let Err(err) = push.refresh_entitlement().await {
                            tracing::warn!("push entitlement refresh after reload failed: {err:#}");
                        }
                    });
                    tracing::info!("config reloaded from {}", self.config_path.display());
                    Response::Reload(ReloadResponse {
                        applied: true,
                        restart_required,
                    })
                }
                Err(e) => Response::Error(format!("reload failed: {e}")),
            },
            Request::ListAuthorized => {
                let devices = self
                    .auth
                    .device_infos()
                    .into_iter()
                    .map(|d| ipc::DeviceInfo {
                        node_id: d.node_id.to_string(),
                        name: d.name,
                        access: self.auth.scope_for(d.node_id),
                        ssh: self.auth.ssh_allowed(d.node_id),
                        push_registered: self.push.is_registered(d.node_id),
                    })
                    .collect();
                Response::Devices(devices)
            }
            Request::RevokeAuthorized { node_id } => match node_id.parse::<iroh::EndpointId>() {
                Ok(id) => {
                    if self.auth.revoke(id) {
                        // The device's per-node limiter belongs to an identity
                        // that will never be authorized again: drop it now
                        // rather than hold it for the daemon's lifetime.
                        self.limiters.forget(id);
                        match self.push.unregister(id).await {
                            Ok(outcome) if outcome.warning.is_some() => tracing::warn!(
                                node = %id.fmt_short(),
                                warning = ?outcome.warning,
                                "removed local push registration; relay cleanup failed"
                            ),
                            Ok(_) => {}
                            Err(err) => tracing::warn!(
                                node = %id.fmt_short(),
                                "failed to remove push registration: {err:#}"
                            ),
                        }
                        // A pinned pairing token cannot have its value
                        // rotated by the daemon: the owner must unset it or
                        // re-mint deliberately.
                        if self
                            .config
                            .read()
                            .expect("config poisoned")
                            .bind
                            .token
                            .is_some()
                        {
                            tracing::warn!(
                                "device {node_id} revoked; note: bind.token is pinned, so the token value stays valid until the config changes"
                            );
                        }
                        Response::Ok
                    } else {
                        Response::Error(format!("device {node_id} is not authorized"))
                    }
                }
                Err(_) => Response::Error(format!("invalid node id: {node_id}")),
            },
            Request::RenameAuthorized { node_id, name } => {
                match node_id.parse::<iroh::EndpointId>() {
                    Ok(id) => match self.auth.set_device_name(id, &name) {
                        Ok(()) => Response::Ok,
                        Err(e) => Response::Error(e.to_string()),
                    },
                    Err(_) => Response::Error(format!("invalid node id: {node_id}")),
                }
            }
            Request::ListApps => Response::Apps(self.apps_snapshot()),
            Request::Expose {
                name,
                url,
                insecure,
                ttl_secs,
                title,
                icon,
            } => {
                if !is_valid_catalog_name(&name) {
                    return Response::Error(format!(
                        "invalid app name '{name}' (use lowercase letters, digits, '-' or '_')"
                    ));
                }
                if matches!(ttl_secs, Some(0)) {
                    return Response::Error("ttl_secs must be > 0".into());
                }
                if self
                    .config
                    .read()
                    .expect("config poisoned")
                    .apps
                    .iter()
                    .any(|a| a.name == name)
                {
                    return Response::Error(format!(
                        "app '{name}' is configured in config; remove it with `raemote apps remove {name}` first"
                    ));
                }
                let origin = match Origin::parse_url(&url, insecure) {
                    Ok(origin) => origin,
                    Err(err) => return Response::Error(err.to_string()),
                };
                let app = ExposedApp {
                    name: name.clone(),
                    origin,
                    title,
                    icon,
                    expires_at_unix: None,
                };
                {
                    let mut store = self.exposed.write().expect("exposed poisoned");
                    if let Some(existing) = store.iter_mut().find(|a| a.name == name) {
                        *existing = app;
                    } else {
                        store.push(app);
                    }
                }
                self.discovery.rebuild(DISCOVER_NOW_TIMEOUT).await;
                // Start the TTL after the catalog is updated so a slow scan
                // cannot eat a short --ttl before the entry becomes visible.
                if let Some(secs) = ttl_secs {
                    let expires_at_unix = unix_now().saturating_add(secs);
                    let mut store = self.exposed.write().expect("exposed poisoned");
                    if let Some(existing) = store.iter_mut().find(|a| a.name == name) {
                        existing.expires_at_unix = Some(expires_at_unix);
                    }
                    drop(store);
                    self.discovery.wake();
                }
                Response::Ok
            }
            Request::Unexpose { name } => {
                let removed = {
                    let mut store = self.exposed.write().expect("exposed poisoned");
                    let before = store.len();
                    store.retain(|a| a.name != name);
                    store.len() != before
                };
                if !removed {
                    let configured = self
                        .config
                        .read()
                        .expect("config poisoned")
                        .apps
                        .iter()
                        .any(|a| a.name == name);
                    return Response::Error(if configured {
                        format!(
                            "app '{name}' is configured in config; remove it with `raemote apps remove {name}`"
                        )
                    } else {
                        format!("no exposed app named '{name}'")
                    });
                }
                self.discovery.rebuild(DISCOVER_NOW_TIMEOUT).await;
                Response::Ok
            }
            Request::DiscoverReport => {
                // Same scan-and-wait as DiscoverNow, plus the skip report.
                self.discovery.refresh(DISCOVER_NOW_TIMEOUT).await;
                Response::DiscoverReport(DiscoverReportResponse {
                    apps: self.apps_snapshot(),
                    skipped: self.last_scan.read().expect("last_scan poisoned").clone(),
                })
            }
            Request::DiscoverNow => {
                self.discovery.refresh(DISCOVER_NOW_TIMEOUT).await;
                Response::Apps(self.apps_snapshot())
            }
            Request::Shutdown => {
                tracing::info!("IPC shutdown requested");
                // Several background tasks (discovery, alerts, push refresh,
                // watchdog, webhook) wait on this same Notify. notify_one can
                // wake any one of them and leave the daemon running, so wake
                // every current waiter and leave a permit for the main task if
                // it has not polled yet.
                self.shutdown.notify_waiters();
                self.shutdown.notify_one();
                Response::Ok
            }
        }
    }
}

/// How long retiring a replaced endpoint may take before it is abandoned.
const RETIRE_TIMEOUT: Duration = Duration::from_secs(5);

/// A bound endpoint and the router serving it. Kept together so a rebuild
/// swaps both at once.
struct RunningNode {
    endpoint: Endpoint,
    router: Router,
}

/// Bind a fresh endpoint from `cfg`, sharing this server's key.
///
/// Called at startup and again by the watchdog: the same secret key means the
/// same node id, so paired devices keep working across a rebuild.
async fn bind_endpoint(cfg: &Config, secret_key: &iroh::SecretKey) -> Result<Endpoint> {
    let advertised_ports = crate::mdns::AdvertisedPorts::new();
    let mut builder = Endpoint::builder(presets::N0)
        .min_relay_protocol_version(cfg.network.min_relay_protocol_version.into())
        .address_lookup(advertised_ports.lookup());
    // A configured private relay replaces N0's default relay map; the preset
    // otherwise pins endpoint relay discovery to the default N0 set.
    if let Some(relay) = &cfg.network.relay_url {
        let url: iroh::RelayUrl = relay
            .parse()
            .with_context(|| format!("invalid network.relay_url: {relay}"))?;
        tracing::info!("using configured relay {url}");
        builder = builder.relay_mode(iroh::RelayMode::Custom(iroh::RelayMap::from(url)));
    }
    if let Some(proxy) = crate::proxy::resolve(cfg.network.proxy.as_deref())? {
        tracing::info!(
            "using outbound proxy {} for iroh relay/discovery",
            crate::proxy::redacted(&proxy)
        );
        builder = builder.proxy_url(proxy);
    }
    let endpoint = builder.secret_key(secret_key.clone()).bind().await?;
    advertised_ports.update(&endpoint);

    tracing::info!("node id: {}", endpoint.id());
    tracing::info!("addr: {:?}", endpoint.addr());
    tracing::info!("sockets: {:?}", endpoint.bound_sockets());
    Ok(endpoint)
}

/// Shared handler state, passed together so the router builder stays readable
/// and the watchdog rebuild registers exactly the same handlers.
#[derive(Clone)]
struct RouterInputs {
    auth: Arc<AuthState>,
    bind_concurrency: usize,
    state: Arc<AppState>,
    config: Arc<RwLock<Config>>,
    config_generation: Arc<AtomicU64>,
    active_connections: Arc<AtomicUsize>,
    limiters: crate::http::LimiterRegistry,
}

/// Spawn the protocol router (bind, serve and SSH ALPNs) on `endpoint`.
fn spawn_router(endpoint: &Endpoint, inputs: RouterInputs) -> Router {
    let RouterInputs {
        auth,
        bind_concurrency,
        state,
        config,
        config_generation,
        active_connections,
        limiters,
    } = inputs;
    Router::builder(endpoint.clone())
        .accept(BIND_ALPN, BindHandler::new(auth.clone(), bind_concurrency))
        .accept(
            SERVE_ALPN,
            ServeHandler::new(
                state,
                auth.clone(),
                config_generation,
                active_connections.clone(),
                limiters,
            ),
        )
        .accept(SSH_ALPN, SshHandler::new(auth, config, active_connections))
        .spawn()
}

/// Run the daemon until shutdown.
pub async fn run() -> Result<()> {
    let log_dir = crate::identity::ensure_data_dir()?;
    // Peek at the config's log level before tracing is initialised: `RUST_LOG`
    // still wins below, but the `[log] level` knob needs to reach EnvFilter. A
    // missing/broken config falls back to the `info` default (validated again
    // below where config load can fail loudly).
    let config_log_level = config::load(&config::config_path(None)?)
        .ok()
        .and_then(|c| c.log.level.clone());
    let relay_signal = Arc::new(RelayActorSignal::default());
    let _log_guard = init_tracing(&log_dir, config_log_level.as_deref(), relay_signal.clone())?;

    // Single-instance guard: refuse to start a second daemon against the same
    // state directory (the OS releases this lock if we exit or crash).
    let _instance_lock = match crate::lock::acquire()? {
        Some(lock) => lock,
        None => {
            let pid = crate::lock::owner_pid()
                .map(|p| format!(" (pid {p})"))
                .unwrap_or_default();
            anyhow::bail!("raemoted is already running{pid}; refusing to start a second instance");
        }
    };

    let config_path = config::config_path(None)?;
    let cfg = config::load(&config_path)?;
    config::validate(&cfg)?;

    tracing::info!("loaded config from {}", config_path.display());

    let secret_key = crate::identity::load_or_create_secret_key()?;
    let endpoint = bind_endpoint(&cfg, &secret_key).await?;
    let endpoints = EndpointHandle::new(endpoint.clone());

    // Pin down the bind-level values before `cfg` is moved into the shared
    // config (the bind handler cannot change mid-run; reload reports the
    // fields as restart-required).
    let bind_concurrency = cfg.bind.max_concurrent_connections;

    let auth = Arc::new(AuthState::load(cfg.bind.max_failed_attempts)?);
    let ttl = Duration::from_secs(cfg.bind.token_ttl_secs);
    // `bind.allow_ports` is the default scope for every link this daemon
    // mints (pinned or not); an explicit `raemote pair --ports`/`--all`
    // overrides it per link.
    let token = auth.mint_token_with(ttl, cfg.bind.token.as_deref(), cfg.bind.default_scope());

    let config = Arc::new(RwLock::new(cfg));
    let config_generation = Arc::new(AtomicU64::new(0));

    let exposed = Arc::new(RwLock::new(Vec::<ExposedApp>::new()));
    let initial_catalog = {
        let cfg = config.read().expect("config poisoned");
        Catalog::rebuild(&cfg.apps, &[])
    };
    let catalog = Arc::new(RwLock::new(initial_catalog));
    let discovery = DiscoveryHandle {
        trigger: Arc::new(Notify::new()),
        rebuild_trigger: Arc::new(Notify::new()),
        generation: Arc::new(AtomicU64::new(0)),
    };
    let active_connections = Arc::new(AtomicUsize::new(0));
    // Shared with the serve handler: one limiter per device identity, dropped
    // when that device is revoked.
    let limiters = crate::http::LimiterRegistry::new();

    let push = Arc::new(PushService::new(
        config.clone(),
        catalog.clone(),
        secret_key.clone(),
        endpoint.id(),
    )?);

    let state = Arc::new(
        AppState::with_discovery(
            config.clone(),
            catalog.clone(),
            endpoint.id(),
            Some(discovery.clone()),
        )
        .with_push(push.clone())
        .with_config_path(config_path.clone()),
    );

    // The knob is applied at handler construction (it cannot change during a
    // run; reload reports it as restart-required instead of silently relying
    // on the default). Same for the endpoint: a rebuild re-uses this closure so
    // the new node accepts the same three ALPNs with the same handlers.
    let make_router = {
        let inputs = RouterInputs {
            auth: auth.clone(),
            bind_concurrency,
            state: state.clone(),
            config: config.clone(),
            config_generation: config_generation.clone(),
            active_connections: active_connections.clone(),
            limiters: limiters.clone(),
        };
        move |endpoint: &Endpoint| spawn_router(endpoint, inputs.clone())
    };
    let node = Arc::new(tokio::sync::Mutex::new(RunningNode {
        endpoint: endpoint.clone(),
        router: make_router(&endpoint),
    }));

    print_binding(&endpoint, &token);

    let shutdown = Arc::new(Notify::new());
    let push_refresh = push.clone();
    let push_shutdown = shutdown.clone();
    let push_refresh_handle = tokio::spawn(async move {
        push_refresh
            .refresh_entitlement_until_shutdown(push_shutdown)
            .await;
    });

    let webhook_handle = {
        let cfg = config.read().expect("config poisoned");
        if cfg.webhook.enabled {
            match cfg.webhook.bind.parse::<std::net::SocketAddr>() {
                Ok(bind) => {
                    let webhook_config = config.clone();
                    let webhook_auth = auth.clone();
                    let webhook_push = push.clone();
                    let webhook_shutdown = shutdown.clone();
                    Some(tokio::spawn(async move {
                        if let Err(err) = crate::webhook::serve(
                            bind,
                            webhook_config,
                            webhook_auth,
                            webhook_push,
                            webhook_shutdown,
                        )
                        .await
                        {
                            tracing::error!("webhook listener failed: {err:#}");
                        }
                    }))
                }
                Err(err) => {
                    tracing::error!("invalid webhook.bind in config: {err}");
                    None
                }
            }
        } else {
            None
        }
    };

    let alerts_handle = tokio::spawn(crate::alerts::run_until_shutdown(
        config.clone(),
        auth.clone(),
        push.clone(),
        shutdown.clone(),
    ));

    // Endpoint self-healing: when iroh's relay task wedges (or the relay has
    // been unreachable for a long time), bind a fresh endpoint with the same
    // key, swap the router onto it, and retire the old one. Identity, token,
    // paired devices and the catalog all live outside the endpoint, so nothing
    // else changes; a rebuild waits for connected devices to leave.
    let (heal_tx, mut heal_rx) = mpsc::channel::<HealRequest>(1);
    let heal_handle = tokio::spawn({
        let config = config.clone();
        let endpoints = endpoints.clone();
        let make_router = make_router.clone();
        async move {
            while let Some(request) = heal_rx.recv().await {
                let cfg = {
                    let cfg = config.read().expect("config poisoned");
                    cfg.clone()
                };
                let new_endpoint = match bind_endpoint(&cfg, &secret_key).await {
                    Ok(endpoint) => endpoint,
                    Err(e) => {
                        tracing::error!(
                            reason = %request.reason,
                            "endpoint watchdog: rebuild failed, keeping the current endpoint: {e:#}"
                        );
                        continue;
                    }
                };
                let new_router = make_router(&new_endpoint);
                let previous = {
                    let mut node = node.lock().await;
                    std::mem::replace(
                        &mut *node,
                        RunningNode {
                            endpoint: new_endpoint.clone(),
                            router: new_router,
                        },
                    )
                };
                endpoints.replace(new_endpoint.clone(), request.reason.as_str());
                tracing::warn!(
                    reason = %request.reason,
                    node_id = %new_endpoint.id(),
                    sockets = ?new_endpoint.bound_sockets(),
                    "endpoint watchdog: endpoint rebuilt; new sockets and relay connection are live"
                );
                // Retire the old node in the background so a slow close cannot
                // delay a later heal. No device is attached at this point (the
                // watchdog only heals while `active_connections` is zero).
                let RunningNode {
                    endpoint: old_endpoint,
                    router: old_router,
                } = previous;
                tokio::spawn(async move {
                    let _ = tokio::time::timeout(RETIRE_TIMEOUT, old_router.shutdown()).await;
                    let _ = tokio::time::timeout(RETIRE_TIMEOUT, old_endpoint.close()).await;
                });
            }
        }
    });
    let watchdog_handle = tokio::spawn(
        crate::watchdog::Watchdog::new(
            config.clone(),
            relay_signal,
            endpoints.clone(),
            active_connections.clone(),
            heal_tx,
        )
        .run(shutdown.clone()),
    );

    let last_scan = Arc::new(RwLock::new(Vec::new()));
    let discovery_engine = DiscoveryEngine::new(
        config.clone(),
        catalog.clone(),
        discovery.trigger.clone(),
        discovery.rebuild_trigger.clone(),
        shutdown.clone(),
        discovery.generation.clone(),
        last_scan.clone(),
        exposed.clone(),
    );
    let discovery_handle = tokio::spawn(discovery_engine.run());

    // Generate IPC token and write daemon.json
    let ipc_token: String = (0..32)
        .map(|_| format!("{:02x}", rand::random::<u8>()))
        .collect();
    let daemon_info = ipc::DaemonInfo {
        pid: std::process::id(),
        started_at_unix: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        socket_path: ipc::socket_path()?,
        ipc_token: ipc_token.clone(),
        version: env!("CARGO_PKG_VERSION").to_string(),
    };
    let daemon_json = ipc::daemon_json_path()?;
    ipc::write_daemon_json(&daemon_json, &daemon_info)?;

    let daemon_state = DaemonState {
        config,
        config_generation,
        catalog,
        discovery,
        auth,
        endpoints,
        active_connections,
        limiters,
        started_at: Instant::now(),
        config_path,
        shutdown: shutdown.clone(),
        last_scan,
        push,
        exposed,
    };

    // Spawn IPC server
    let socket = ipc::socket_path()?;
    let socket_cleanup = socket.clone();
    let ipc_token_clone = ipc_token.clone();
    let ipc_handle = tokio::spawn(async move {
        if let Err(e) = ipc::unix::serve(&socket, daemon_state, ipc_token_clone).await {
            tracing::error!("IPC server error: {e:#}");
        }
    });

    // Wait for shutdown signal
    shutdown.notified().await;
    tracing::info!("shutting down...");

    // Cleanup
    ipc_handle.abort();
    discovery_handle.abort();
    watchdog_handle.abort();
    push_refresh_handle.abort();
    if let Some(handle) = webhook_handle {
        handle.abort();
    }
    alerts_handle.abort();
    heal_handle.abort();
    let _ = std::fs::remove_file(&socket_cleanup);
    ipc::remove_daemon_json(&daemon_json);

    Ok(())
}

/// Initialise logging to both stderr and a rotating file under `log_dir`.
///
/// The returned guard must be kept alive for the process lifetime so buffered
/// records are flushed on shutdown. Log files live in `~/.raemote` (mode
/// `0700`), so their contents stay user-only.
///
/// The watchdog's [`RelayActorWedgeLayer`] is installed *before* the level
/// filter: the stall warning is the only signal that iroh's relay task wedged,
/// and the watchdog must see it even when the user has raised the level (or
/// `RUST_LOG=error`). The `iroh::socket::transports::relay` target is also kept
/// at `warn` so the line still reaches the log file and a human can see why the
/// endpoint was rebuilt.
fn init_tracing(
    log_dir: &std::path::Path,
    config_level: Option<&str>,
    relay_signal: Arc<RelayActorSignal>,
) -> Result<tracing_appender::non_blocking::WorkerGuard> {
    use tracing_subscriber::prelude::*;

    let appender = tracing_appender::rolling::Builder::new()
        .rotation(tracing_appender::rolling::Rotation::DAILY)
        .filename_prefix("raemoted")
        .filename_suffix("log")
        .max_log_files(5)
        .build(log_dir)
        .context("failed to create the log file appender")?;
    let (file_writer, guard) = tracing_appender::non_blocking(appender);

    // `RUST_LOG` wins; otherwise the `[log] level` config knob applies; when
    // neither is set the default is `info` so the log file is useful out of the
    // box.
    let mut filter = EnvFilter::try_from_default_env()
        .or_else(|_| {
            config_level
                .and_then(|level| EnvFilter::try_new(level).ok())
                .ok_or(())
        })
        .unwrap_or_else(|_| EnvFilter::new("info"));
    if let Ok(directive) = "iroh::socket::transports::relay=warn".parse() {
        filter = filter.add_directive(directive);
    }

    tracing_subscriber::registry()
        .with(RelayActorWedgeLayer::new(relay_signal))
        .with(filter)
        .with(tracing_subscriber::fmt::layer().with_writer(std::io::stderr))
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(file_writer)
                .with_ansi(false),
        )
        .init();

    Ok(guard)
}
