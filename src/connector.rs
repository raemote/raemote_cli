//! The local reverse-proxy web client behind `raemote connect`.
//!
//! [`run`] pairs this machine's CLI identity with a remote `raemoted` (when a
//! `raemote://bind?…` URI is given), then serves a tiny embedded web UI that
//! lists the server's apps and proxies every request to them over the same
//! iroh connection the iOS app uses. The index is only the launcher: **each app
//! gets its own stable loopback port** (allocated from
//! `APP_PORT_FIRST..=APP_PORT_LAST` and persisted in `connector.json`) whose
//! whole origin maps to the app's root, so relative *and* root-absolute URLs,
//! cookies and site data behave exactly as they do on the server — the same
//! scheme the iOS app uses. It is deliberately minimal: one iroh endpoint, one
//! QUIC connection reused across requests, a hand-rolled HTTP/1.1 pump for app
//! traffic (no extra dependencies, bodies and WebSockets stream through
//! untouched), and a single embedded HTML template with no JavaScript.
//!
//! Every local listener speaks HTTPS under the shared, publicly trusted
//! loopback wildcard certificate (`crate::origin`), with its own hostname
//! `<app-slug>-<node8>.r.pulsealkaid.com:<port>` (and `apps-<node8>…` for the
//! index). Each listener answers only its own origin host (or `127.0.0.1` on
//! its port) — a foreign `Host` is a DNS-rebinding page and is refused. The
//! listener holds no secrets of its own: access control is the server's device
//! authorization, keyed by this machine's `~/.raemote/client.key` identity.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use iroh::endpoint::presets;
use iroh::endpoint::{RecvStream, SendStream};
use iroh::{Endpoint, EndpointId, SecretKey};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use crate::iroh_stream::IrohStream;
use crate::origin;

const SERVE_ALPN: &[u8] = b"raemote/0";
const BIND_ALPN: &[u8] = b"raemote/bind/0";

/// Default port for the local web UI (`--port` overrides it).
pub const DEFAULT_PORT: u16 = 7788;

/// Inclusive range each app's own loopback port is allocated from. The index
/// keeps `--port`; an app's port is stable (persisted, keyed `node/app`) so its
/// origin — and with it cookies and site data — survives reconnects.
const APP_PORT_FIRST: u16 = 7790;
const APP_PORT_LAST: u16 = 7999;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HEAD_TIMEOUT: Duration = Duration::from_secs(15);
const FIRST_BYTE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_HEAD: usize = 32 * 1024;

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

/// Pair (optionally) with a server and serve its apps on `127.0.0.1:<port>`.
///
/// `target` is a `raemote://bind?…` pairing URI (binds first), the node id of
/// an already-paired server, or `None` to reuse the server remembered in
/// `~/.raemote/connector.json`. Runs until the process is interrupted.
pub async fn run(target: Option<&str>, port: u16, open: bool) -> Result<()> {
    let (node, token) = resolve_target(target)?;
    let endpoint = build_endpoint().await?;
    println!("device node id: {}", endpoint.id());

    if let Some(token) = token {
        bind(&endpoint, node, &token).await?;
        println!("paired with {}", node.fmt_short());
    }

    let remote = Arc::new(Remote {
        endpoint,
        node,
        conn: tokio::sync::Mutex::new(None),
    });

    let info = fetch_info(&remote).await.with_context(|| {
        format!(
            "could not reach server {} — is raemoted running? If this device \
             is not paired yet, pass the link printed by `raemote pair`",
            node.fmt_short()
        )
    })?;
    if let Err(err) = remember_server(node, Some(&info.name)) {
        eprintln!("warning: could not remember this server: {err:#}");
    }
    let ports = Arc::new(AppPorts::new(node, port, state_path()?));

    // Every loopback listener speaks HTTPS under the shared loopback wildcard
    // certificate; it is cached locally and refreshed from the published bundle.
    let cert = origin::load_cert().await?;
    let acceptor = origin::tls_acceptor(&cert)?;

    let url = origin::index_url(&node.to_string(), port);
    println!("Raemote Connector — {}", info.name);
    println!("  web UI: {url}");
    println!("Press Ctrl-C to stop.");
    if open {
        open_browser(&url);
    }

    serve(remote, ports, port, acceptor).await
}

/// `raemote://bind?node=<id>&token=<hex>&exp=<unix>` → `(node id, token)`.
///
/// Shared with the dev client example so both accept the same link shape.
pub fn parse_bind_uri(uri: &str) -> Result<(EndpointId, String)> {
    let query = uri
        .strip_prefix("raemote://bind?")
        .context("not a raemote bind URI")?;
    let mut node = None;
    let mut token = None;
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').context("malformed bind URI")?;
        match key {
            "node" => node = Some(parse_node(value)?),
            "token" => token = Some(value.to_string()),
            _ => {}
        }
    }
    Ok((
        node.context("bind URI is missing the node id")?,
        token.context("bind URI is missing the token")?,
    ))
}

fn parse_node(s: &str) -> Result<EndpointId> {
    EndpointId::from_str(s).context("invalid node id")
}

fn resolve_target(target: Option<&str>) -> Result<(EndpointId, Option<String>)> {
    match target {
        Some(uri) if uri.starts_with("raemote://") => {
            let (node, token) = parse_bind_uri(uri)?;
            Ok((node, Some(token)))
        }
        Some(s) => Ok((resolve_server(s)?, None)),
        None => {
            let node = load_last().context(
                "no server remembered — pass a raemote://bind?… URI (from \
                 `raemote pair`) or a node id",
            )?;
            Ok((node, None))
        }
    }
}

// ---------------------------------------------------------------------------
// Known server state
// ---------------------------------------------------------------------------

/// The connector's persistent state: the last server opened by `connect`, the
/// app-port assignments, and every server successfully reached by `connect` or
/// `ssh`. The history lets both commands accept a nickname or a unique node-id
/// prefix instead of the full 64-character node id.
#[derive(Default, Serialize, Deserialize)]
struct ClientState {
    #[serde(default)]
    node: String,
    #[serde(default)]
    name: Option<String>,
    /// Stable per-app loopback ports, keyed `"<node-id>/<app-name>"` so two
    /// servers running the same app name never share an origin.
    #[serde(default)]
    ports: HashMap<String, u16>,
    /// Stable per-app hostname slugs, keyed like `ports`. Allocated once from
    /// the app name and kept across renames so the browser origin (and its
    /// site data) survives.
    #[serde(default)]
    slugs: HashMap<String, String>,
    /// Known servers keyed by their full node id. `connect` records the
    /// server's display name; `ssh` records the node alone. A nickname is an
    /// explicit local override set with `raemote servers rename`.
    #[serde(default)]
    servers: BTreeMap<String, KnownServer>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct KnownServer {
    /// Explicit local nickname; unlike `name`, this is never overwritten by a
    /// server's advertised display name.
    #[serde(default)]
    nickname: Option<String>,
    /// The display name last advertised by the server.
    #[serde(default)]
    name: Option<String>,
    /// Unix seconds of the last successful `connect`/`ssh` reach.
    #[serde(default)]
    last_used: u64,
}

/// A known server as shown by `raemote servers list`.
#[derive(Debug, Clone, Serialize)]
pub struct ServerSummary {
    /// Full server node id.
    pub node: String,
    /// Explicit local nickname, if one was set.
    pub nickname: Option<String>,
    /// The display name last advertised by the server.
    pub server_name: Option<String>,
    /// Unix seconds of the last successful reach; `0` means unknown.
    pub last_used: u64,
}

fn state_path() -> Result<PathBuf> {
    Ok(crate::identity::data_dir()?.join("connector.json"))
}

fn load_last() -> Option<EndpointId> {
    load_last_from(&state_path().ok()?)
}

fn read_state(path: &Path) -> Option<ClientState> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut state: ClientState = serde_json::from_str(&text).ok()?;
    // Older state files only had the top-level last server. Fold it into the
    // history so a nickname/prefix works immediately after upgrading.
    if let Ok(node) = EndpointId::from_str(&state.node) {
        let entry = state.servers.entry(node.to_string()).or_default();
        if entry.name.is_none() {
            entry.name = state.name.clone();
        }
    }
    Some(state)
}

fn write_state(path: &Path, state: &ClientState) -> Result<()> {
    let json = serde_json::to_string_pretty(state)?;
    // A running `connect` and another `ssh` can update this file at the same
    // time: publish atomically so a reader never sees a half-written file.
    let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
    std::fs::write(&tmp, json).with_context(|| format!("failed to write {}", tmp.display()))?;
    if let Err(err) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("failed to replace {}", path.display()));
    }
    Ok(())
}

fn load_last_from(path: &Path) -> Option<EndpointId> {
    EndpointId::from_str(&read_state(path)?.node).ok()
}

pub(crate) fn remember_server(node: EndpointId, name: Option<&str>) -> Result<()> {
    let path = state_path()?;
    crate::identity::ensure_data_dir()?;
    save_server_to(&path, node, name)
}

/// Record an SSH success in the shared history without changing which server a
/// bare `raemote connect` reopens.
pub(crate) fn remember_ssh_server(node: EndpointId) -> Result<()> {
    let path = state_path()?;
    crate::identity::ensure_data_dir()?;
    update_server(&path, node, None, false)
}

/// Remember a successfully reached server, preserving its nickname and any
/// per-app port assignments already on disk (they are keyed by node, so another
/// server's map round-trips too). `name` updates the server-advertised display
/// name; SSH has no info request, so it passes `None` and only records use.
fn save_server_to(path: &Path, node: EndpointId, name: Option<&str>) -> Result<()> {
    update_server(path, node, name, true)
}

fn update_server(
    path: &Path,
    node: EndpointId,
    name: Option<&str>,
    update_last: bool,
) -> Result<()> {
    let mut state = read_state(path).unwrap_or_default();
    let key = node.to_string();
    if update_last && state.node != key {
        state.node = key.clone();
        state.name = None;
    }

    let name = name.map(str::trim).filter(|name| !name.is_empty());
    let entry = state.servers.entry(key).or_default();
    if let Some(name) = name {
        if update_last {
            state.name = Some(name.to_string());
        }
        entry.name = Some(name.to_string());
    }
    entry.last_used = unix_now();
    write_state(path, &state)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

/// Resolve a full node id, a nickname, or a unique prefix of either a nickname
/// or node id from the local history. Exact nicknames (then server display
/// names) win over prefixes; an ambiguous prefix is an error, never a guess.
pub(crate) fn resolve_server(target: &str) -> Result<EndpointId> {
    let target = target.trim();
    if target.is_empty() {
        anyhow::bail!("no server nickname or node-id prefix given");
    }
    // A complete id works even before it has ever been remembered and is
    // never shadowed by a nickname.
    if let Ok(node) = EndpointId::from_str(target) {
        return Ok(node);
    }
    let state = read_state(&state_path()?).unwrap_or_default();
    resolve_known(&state, target)
}

fn resolve_known(state: &ClientState, target: &str) -> Result<EndpointId> {
    let wanted = target.to_ascii_lowercase();
    let candidates: Vec<(&str, EndpointId, &KnownServer)> = state
        .servers
        .iter()
        .filter_map(|(id, entry)| {
            EndpointId::from_str(id)
                .ok()
                .map(|node| (id.as_str(), node, entry))
        })
        .collect();

    if candidates.is_empty() {
        anyhow::bail!(
            "no server remembered yet — pass a full node id, or reach one once \
             with `raemote connect` / `raemote ssh`"
        );
    }

    // An explicit nickname is a deliberate local choice, so it wins over a
    // display name another server happens to advertise.
    let exact_nickname: Vec<_> = candidates
        .iter()
        .filter(|(_, _, entry)| {
            entry
                .nickname
                .as_deref()
                .is_some_and(|nickname| nickname.eq_ignore_ascii_case(target))
        })
        .collect();
    if !exact_nickname.is_empty() {
        return one_candidate(target, exact_nickname);
    }

    let exact_name: Vec<_> = candidates
        .iter()
        .filter(|(_, _, entry)| {
            entry
                .name
                .as_deref()
                .is_some_and(|name| name.eq_ignore_ascii_case(target))
        })
        .collect();
    if !exact_name.is_empty() {
        return one_candidate(target, exact_name);
    }

    // A node-id prefix is the least ambiguous short handle, so try it before
    // nickname/display-name prefixes. A name that happens to start with the
    // same characters must not create a false ambiguity.
    let mut node_matches: BTreeMap<&str, (&str, EndpointId, &KnownServer)> = BTreeMap::new();
    for candidate in &candidates {
        let (id, _, _) = *candidate;
        if id.to_ascii_lowercase().starts_with(&wanted) {
            node_matches.insert(id, *candidate);
        }
    }
    match node_matches.len() {
        0 => {}
        1 => return Ok(node_matches.into_values().next().expect("one match").1),
        _ => return Err(ambiguous(target, node_matches.into_values().collect())),
    }

    let mut name_matches: BTreeMap<&str, (&str, EndpointId, &KnownServer)> = BTreeMap::new();
    for candidate in &candidates {
        let (id, _, entry) = *candidate;
        let nickname_prefix = entry
            .nickname
            .as_deref()
            .is_some_and(|nickname| nickname.to_ascii_lowercase().starts_with(&wanted));
        let name_prefix = entry
            .name
            .as_deref()
            .is_some_and(|name| name.to_ascii_lowercase().starts_with(&wanted));
        if nickname_prefix || name_prefix {
            name_matches.insert(id, *candidate);
        }
    }

    match name_matches.len() {
        0 => anyhow::bail!(
            "no known server matches {target:?}. Use a full node id, or run \
             `raemote servers list` to see remembered names and prefixes."
        ),
        1 => Ok(name_matches.into_values().next().expect("one match").1),
        _ => Err(ambiguous(target, name_matches.into_values().collect())),
    }
}

fn one_candidate(
    target: &str,
    matches: Vec<&(&str, EndpointId, &KnownServer)>,
) -> Result<EndpointId> {
    match matches.as_slice() {
        [(_, node, _)] => Ok(*node),
        _ => Err(ambiguous(target, matches.into_iter().copied().collect())),
    }
}

fn ambiguous(target: &str, matches: Vec<(&str, EndpointId, &KnownServer)>) -> anyhow::Error {
    let mut message = format!("{target:?} matches multiple servers:\n");
    for (id, _, entry) in matches {
        message.push_str(&format!("  {:<24} {}\n", server_label(id, entry), id));
    }
    message.push_str(
        "Use a longer node-id prefix or give one a unique nickname (see `raemote servers list`).",
    );
    anyhow::anyhow!(message)
}

fn server_label<'a>(id: &'a str, entry: &'a KnownServer) -> &'a str {
    entry
        .nickname
        .as_deref()
        .or(entry.name.as_deref())
        .unwrap_or(id)
}

/// List remembered servers, most recently used first. Read-only and safe when
/// no server has been used yet.
pub fn known_servers() -> Result<Vec<ServerSummary>> {
    let state = read_state(&state_path()?).unwrap_or_default();
    let mut servers: Vec<_> = state
        .servers
        .into_iter()
        .map(|(node, entry)| ServerSummary {
            node,
            nickname: entry.nickname,
            server_name: entry.name,
            last_used: entry.last_used,
        })
        .collect();
    servers.sort_by(|a, b| {
        b.last_used
            .cmp(&a.last_used)
            .then_with(|| a.node.cmp(&b.node))
    });
    Ok(servers)
}

/// Set (or clear, with an empty nickname) the local nickname for a remembered
/// server. The target can itself be a full id, a known name, or a unique
/// prefix. Explicit nicknames must be unique (case-insensitively).
pub fn rename_server(target: &str, nickname: &str) -> Result<ServerSummary> {
    let path = state_path()?;
    crate::identity::ensure_data_dir()?;
    rename_server_in(&path, target, nickname)
}

fn rename_server_in(path: &Path, target: &str, nickname: &str) -> Result<ServerSummary> {
    let target = target.trim();
    if target.is_empty() {
        anyhow::bail!("no server nickname or node-id prefix given");
    }
    let mut state = read_state(path).unwrap_or_default();
    let node = match EndpointId::from_str(target) {
        Ok(node) => node,
        Err(_) => resolve_known(&state, target)?,
    };
    let key = node.to_string();
    let nickname = nickname.trim();
    if !nickname.is_empty()
        && let Some((other, _)) = state.servers.iter().find(|(id, entry)| {
            id.as_str() != key
                && entry
                    .nickname
                    .as_deref()
                    .is_some_and(|name| name.eq_ignore_ascii_case(nickname))
        })
    {
        anyhow::bail!("nickname {nickname:?} is already used by {other}; nicknames must be unique");
    }

    let entry = state.servers.entry(key.clone()).or_default();
    entry.nickname = (!nickname.is_empty()).then(|| nickname.to_string());
    let summary = ServerSummary {
        node: key,
        nickname: entry.nickname.clone(),
        server_name: entry.name.clone(),
        last_used: entry.last_used,
    };
    write_state(path, &state)?;
    Ok(summary)
}

// ---------------------------------------------------------------------------
// Endpoint + identity
// ---------------------------------------------------------------------------

pub(crate) async fn build_endpoint() -> Result<Endpoint> {
    let secret = load_or_create_client_key()?;
    let mut builder = Endpoint::builder(presets::N0)
        // The CLI is a client: discover servers, but don't announce this
        // machine's endpoint on every LAN it joins.
        .address_lookup(iroh_mdns_address_lookup::MdnsAddressLookup::builder().advertise(false))
        .secret_key(secret);

    // Mirror the daemon's outbound-proxy and relay settings so a server that
    // is only reachable through a private relay (or a configured proxy) still
    // dials from the CLI. Config problems warn instead of aborting: the
    // connector must stay usable with no config file at all.
    let cfg = match crate::config::load(&crate::config::config_path(None)?) {
        Ok(cfg) => Some(cfg),
        Err(err) => {
            eprintln!("warning: ignoring config ({err:#}); using environment only");
            None
        }
    };
    builder = builder.min_relay_protocol_version(
        cfg.as_ref()
            .map(|c| c.network.min_relay_protocol_version)
            .unwrap_or_default()
            .into(),
    );
    let explicit = cfg.as_ref().and_then(|c| c.network.proxy.clone());
    if let Some(url) = crate::proxy::resolve(explicit.as_deref())? {
        builder = builder.proxy_url(url);
    }
    if let Some(relay) = cfg.as_ref().and_then(|c| c.network.relay_url.clone()) {
        let url: iroh::RelayUrl = relay
            .parse()
            .with_context(|| format!("invalid network.relay_url: {relay}"))?;
        builder = builder.relay_mode(iroh::RelayMode::Custom(iroh::RelayMap::from(url)));
    }

    Ok(builder.bind().await?)
}

/// Load this machine's connector identity (`~/.raemote/client.key`), creating
/// it on first run. Shared with the dev client example: one machine, one
/// device entry on the server.
pub(crate) fn load_or_create_client_key() -> Result<SecretKey> {
    let path = client_key_path()?;
    if path.exists() {
        let bytes =
            std::fs::read(&path).with_context(|| format!("failed to read {}", path.display()))?;
        let bytes: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("client key must be 32 bytes"))?;
        Ok(SecretKey::from_bytes(&bytes))
    } else {
        let key = SecretKey::generate();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
            crate::identity::restrict(parent, 0o700);
        }
        write_private(&path, &key.to_bytes())
            .with_context(|| format!("failed to write {}", path.display()))?;
        Ok(key)
    }
}

/// Write secret key material 0600 regardless of the ambient umask.
#[cfg(unix)]
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, bytes)
}

fn client_key_path() -> Result<PathBuf> {
    Ok(crate::identity::data_dir()?.join("client.key"))
}

// ---------------------------------------------------------------------------
// Pairing (bind ALPN)
// ---------------------------------------------------------------------------

async fn bind(endpoint: &Endpoint, node: EndpointId, token: &str) -> Result<()> {
    let connection = tokio::time::timeout(CONNECT_TIMEOUT, endpoint.connect(node, BIND_ALPN))
        .await
        .context("timed out connecting for pairing")?
        .context("failed to reach the server for pairing")?;
    let (mut send, mut recv) = connection.open_bi().await?;
    send.write_all(format!("{token}\n").as_bytes())
        .await
        .context("failed to send token")?;
    send.finish()?;

    let reply = tokio::time::timeout(CONNECT_TIMEOUT, recv.read_to_end(1024))
        .await
        .context("timed out waiting for the pairing reply")?
        .context("failed to read the pairing reply")?;
    let reply = String::from_utf8_lossy(&reply);
    let reply = reply.trim();
    if reply == "OK" {
        Ok(())
    } else {
        anyhow::bail!("pairing failed: {reply}")
    }
}

// ---------------------------------------------------------------------------
// Remote: one cached QUIC connection to the server
// ---------------------------------------------------------------------------

struct Remote {
    endpoint: Endpoint,
    node: EndpointId,
    conn: tokio::sync::Mutex<Option<iroh::endpoint::Connection>>,
}

impl Remote {
    async fn connection(&self) -> Result<iroh::endpoint::Connection> {
        if let Some(conn) = self.conn.lock().await.clone() {
            return Ok(conn);
        }
        let conn = tokio::time::timeout(
            CONNECT_TIMEOUT,
            self.endpoint.connect(self.node, SERVE_ALPN),
        )
        .await
        .context("timed out connecting to the server")?
        .context("failed to reach the server — is raemoted running, and this device paired?")?;
        *self.conn.lock().await = Some(conn.clone());
        Ok(conn)
    }

    async fn invalidate(&self) {
        *self.conn.lock().await = None;
    }

    /// Open a bidirectional stream on the cached connection, redialing once if
    /// the cached connection has gone stale (a server restart leaves the old
    /// QUIC connection *looking* alive until its own idle timeout).
    async fn open_bi(&self) -> Result<(SendStream, RecvStream)> {
        let cached = self.conn.lock().await.is_some();
        let conn = self.connection().await?;
        match conn.open_bi().await {
            Ok(bi) => Ok(bi),
            Err(err) if cached => {
                self.invalidate().await;
                let conn = self.connection().await?;
                conn.open_bi()
                    .await
                    .map_err(|err| anyhow::anyhow!("the server closed the connection: {err}"))
                    .with_context(|| format!("{err} (redial failed)"))
            }
            Err(err) => Err(err).context("failed to open a stream to the server"),
        }
    }

    /// Issue one buffered HTTP request over the serve ALPN and collect the
    /// response body (used for the small JSON routes only; app traffic is
    /// pumped raw by [`forward`]).
    async fn fetch(&self, method: &str, path: &str) -> Result<(StatusCode, Bytes)> {
        let (send, recv) = self.open_bi().await?;
        let io = TokioIo::new(IrohStream::new(send, recv));
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .context("HTTP handshake failed")?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender.ready().await.context("connection not ready")?;
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header("Host", "raemote")
            .header("Connection", "close")
            .body(Empty::<Bytes>::new())
            .expect("static request is valid");
        let resp = sender
            .send_request(req)
            .await
            .context("request failed (was this device revoked?)")?;
        let status = resp.status();
        let body = resp.into_body().collect().await?.to_bytes();
        Ok((status, body))
    }
}

async fn fetch_ok(remote: &Remote, method: &str, path: &str, what: &str) -> Result<Bytes> {
    let (status, body) = remote.fetch(method, path).await?;
    match status {
        StatusCode::OK => Ok(body),
        StatusCode::UNAUTHORIZED => anyhow::bail!(
            "{what}: this device is no longer authorized — run `raemote pair` \
             on the server and pair again"
        ),
        other => anyhow::bail!("{what} failed with HTTP {other}"),
    }
}

#[derive(Deserialize)]
struct ServerInfo {
    name: String,
    #[serde(default)]
    version: Option<String>,
}

async fn fetch_info(remote: &Remote) -> Result<ServerInfo> {
    let body = fetch_ok(remote, "GET", "/_hub/info", "server info").await?;
    serde_json::from_slice(&body).context("the server sent malformed info")
}

// ---------------------------------------------------------------------------
// Per-app loopback ports
// ---------------------------------------------------------------------------

/// Stable loopback ports for the apps themselves.
///
/// The index lives on `--port`; every app gets its own port whose entire
/// origin maps to the app's root (`/x` on this port is forwarded as
/// `/app/<name>/x`), exactly like the iOS app's per-app proxy ports. That is
/// what makes both relative and root-absolute URLs inside a page resolve to
/// the right app, and — together with a unique hostname per app — it keeps two
/// apps' cookies and site data from sharing one origin. Assignments are
/// persisted in `connector.json` under the key `<node-id>/<app-name>` so they
/// are stable across runs and never collide across servers.
struct AppPorts {
    node: EndpointId,
    index_port: u16,
    state_path: PathBuf,
    first: u16,
    last: u16,
    inner: Mutex<PortsInner>,
}

#[derive(Default)]
struct PortsInner {
    /// Persisted assignments (all nodes' entries are preserved; only ours are
    /// added or replaced). This is the single source of truth for a key's
    /// port; a live listener is one that is also in `live`.
    stored: HashMap<String, u16>,
    /// Persisted hostname slugs, keyed like `stored`.
    slugs: HashMap<String, String>,
    /// Keys that have a live listener this run.
    live: HashSet<String>,
}

impl PortsInner {
    /// Whether one of our live listeners already holds `port`.
    fn is_bound(&self, port: u16) -> bool {
        self.live
            .iter()
            .any(|key| self.stored.get(key) == Some(&port))
    }

    /// Whether `port` belongs to a stored assignment for another key.
    fn is_stored_for_other(&self, key: &str, port: u16) -> bool {
        self.stored
            .iter()
            .any(|(other, &assigned)| other != key && assigned == port)
    }

    fn live_port(&self, key: &str) -> Option<u16> {
        self.live
            .contains(key)
            .then(|| self.stored.get(key).copied())
            .flatten()
    }
}

/// A live app origin on the loopback listener: its port and hostname slug.
#[derive(Clone, Debug, PartialEq, Eq)]
struct AppLink {
    port: u16,
    slug: String,
    /// Full loopback host (`<slug>-<node8>.r.pulsealkaid.com`).
    host: String,
}

/// A freshly bound app listener awaiting its accept loop.
struct PendingListener {
    name: String,
    port: u16,
    host: String,
    listener: std::net::TcpListener,
}

impl AppPorts {
    fn new(node: EndpointId, index_port: u16, state_path: PathBuf) -> Self {
        let state = read_state(&state_path);
        let (stored, slugs) = match state {
            Some(state) => (state.ports, state.slugs),
            None => (HashMap::new(), HashMap::new()),
        };
        Self {
            node,
            index_port,
            state_path,
            first: APP_PORT_FIRST,
            last: APP_PORT_LAST,
            inner: Mutex::new(PortsInner {
                stored,
                slugs,
                ..PortsInner::default()
            }),
        }
    }

    fn key(&self, app: &str) -> String {
        format!("{}/{}", self.node, app)
    }

    /// The origin an app of *this* server is being served on right now.
    fn live_link(&self, app: &str) -> Option<AppLink> {
        let inner = self.inner.lock().expect("ports poisoned");
        let key = self.key(app);
        inner.live_port(&key).map(|port| {
            let slug = inner
                .slugs
                .get(&key)
                .cloned()
                .unwrap_or_else(|| origin::app_slug(app));
            let host = origin::app_host(&self.node.to_string(), &slug);
            AppLink { port, slug, host }
        })
    }

    /// Give every app in `apps` a listener (allocating and persisting ports and
    /// hostname slugs as needed) and return the name → origin map the index
    /// renders links from. An app with no free port is simply absent — its link
    /// falls back to the path-form `/app/<name>` on the index port.
    fn ensure(
        &self,
        remote: &Arc<Remote>,
        apps: &[CatalogEntry],
        acceptor: &TlsAcceptor,
    ) -> HashMap<String, AppLink> {
        let (map, pending) = self.assign_all(apps);
        for pending in pending {
            let listener = match tokio::net::TcpListener::from_std(pending.listener) {
                Ok(listener) => listener,
                Err(err) => {
                    eprintln!("warning: could not serve app {}: {err}", pending.name);
                    continue;
                }
            };
            let remote = remote.clone();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                loop {
                    let Ok((sock, _)) = listener.accept().await else {
                        return;
                    };
                    let acceptor = acceptor.clone();
                    let remote = remote.clone();
                    let name = pending.name.clone();
                    let host = pending.host.clone();
                    let port = pending.port;
                    tokio::spawn(async move {
                        match acceptor.accept(sock).await {
                            Ok(tls) => {
                                let (rd, wr) = tokio::io::split(tls);
                                handle_conn(
                                    rd,
                                    wr,
                                    remote,
                                    port,
                                    Route::App {
                                        name,
                                        expected_host: host,
                                    },
                                )
                                .await;
                            }
                            Err(err) => {
                                tracing::debug!(?err, "loopback TLS handshake failed");
                            }
                        }
                    });
                }
            });
        }
        map
    }

    /// The allocation half of [`ensure`](Self::ensure): bind a port and assign
    /// a hostname slug for every app that doesn't have them yet, persist any
    /// changes, and return the name → origin map plus the listeners still to
    /// be spawned (split out so the logic is unit-testable without an iroh
    /// endpoint or TLS).
    fn assign_all(
        &self,
        apps: &[CatalogEntry],
    ) -> (HashMap<String, AppLink>, Vec<PendingListener>) {
        let mut pending = Vec::new();
        let mut changed = false;
        let node = self.node.to_string();
        let (map, stored) = {
            let mut inner = self.inner.lock().expect("ports poisoned");
            let node_prefix = format!("{node}/");
            for app in apps {
                let key = self.key(&app.name);
                let missing_slug = !inner.slugs.contains_key(&key);
                if missing_slug {
                    let base = origin::app_slug(&app.name);
                    let slugs = &inner.slugs;
                    let slug = origin::unique_slug(&base, |candidate| {
                        slugs.iter().any(|(other, slug)| {
                            other.starts_with(&node_prefix) && other != &key && slug == candidate
                        })
                    });
                    inner.slugs.insert(key.clone(), slug);
                    changed = true;
                }
                if inner.live.contains(&key) {
                    continue;
                }
                let before = inner.stored.get(&key).copied();
                let Some((port, listener)) = self.assign(&mut inner, &key) else {
                    continue;
                };
                if before != Some(port) {
                    changed = true;
                }
                let slug = inner
                    .slugs
                    .get(&key)
                    .cloned()
                    .unwrap_or_else(|| app.name.clone());
                let host = origin::app_host(&node, &slug);
                pending.push(PendingListener {
                    name: app.name.clone(),
                    port,
                    host,
                    listener,
                });
            }
            let map = apps
                .iter()
                .filter_map(|app| {
                    let key = self.key(&app.name);
                    inner.live_port(&key).map(|port| {
                        let slug = inner
                            .slugs
                            .get(&key)
                            .cloned()
                            .unwrap_or_else(|| app.name.clone());
                        let host = origin::app_host(&node, &slug);
                        (app.name.clone(), AppLink { port, slug, host })
                    })
                })
                .collect();
            let stored = changed.then(|| (inner.stored.clone(), inner.slugs.clone()));
            (map, stored)
        };
        if let Some((ports, slugs)) = stored {
            let mut state = read_state(&self.state_path).unwrap_or_default();
            state.ports = ports;
            state.slugs = slugs;
            if let Err(err) = write_state(&self.state_path, &state) {
                eprintln!("warning: could not remember app ports: {err:#}");
            }
        }
        (map, pending)
    }

    /// Pick a port for `key` and bind it, recording the assignment. The stored
    /// (previous) port is tried first for origin stability; otherwise the
    /// first free port in the range that collides with neither our listeners,
    /// the index, nor any other stored assignment is used.
    fn assign(&self, inner: &mut PortsInner, key: &str) -> Option<(u16, std::net::TcpListener)> {
        let usable = |inner: &PortsInner, port: u16| {
            port != self.index_port
                && !inner.is_bound(port)
                // A port stored for another key is reserved so two servers'
                // apps can never end up sharing a loopback origin.
                && !inner.is_stored_for_other(key, port)
        };

        let mut candidates: Vec<u16> = inner.stored.get(key).copied().into_iter().collect();
        candidates.extend((self.first..=self.last).filter(|&port| {
            // The key's own stored port was already added above; the range
            // scan skips every stored assignment.
            !inner.stored.values().any(|&assigned| assigned == port) && usable(inner, port)
        }));

        for port in candidates {
            if !usable(inner, port) {
                continue;
            }
            let Ok(listener) = std::net::TcpListener::bind(("127.0.0.1", port)) else {
                continue;
            };
            if listener.set_nonblocking(true).is_err() {
                continue;
            }
            inner.stored.insert(key.to_string(), port);
            inner.live.insert(key.to_string());
            return Some((port, listener));
        }
        None
    }
}

// ---------------------------------------------------------------------------
// Local server
// ---------------------------------------------------------------------------

async fn serve(
    remote: Arc<Remote>,
    ports: Arc<AppPorts>,
    port: u16,
    acceptor: TlsAcceptor,
) -> Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", port))
        .await
        .with_context(|| {
            format!("cannot listen on 127.0.0.1:{port} — already in use? try --port")
        })?;
    loop {
        let (sock, _) = listener.accept().await?;
        let remote = remote.clone();
        let ports = ports.clone();
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            match acceptor.accept(sock).await {
                Ok(tls) => {
                    let (rd, wr) = tokio::io::split(tls);
                    handle_conn(rd, wr, remote, port, Route::Index { ports, acceptor }).await;
                }
                Err(err) => tracing::debug!(?err, "loopback TLS handshake failed"),
            }
        });
    }
}

/// What a local listener serves: the index (and legacy `/app/…` links) on
/// `--port`, or one app's whole origin on its own port.
enum Route {
    Index {
        ports: Arc<AppPorts>,
        acceptor: TlsAcceptor,
    },
    /// An app's own port: every path is forwarded under `/app/<name>/…`.
    App { name: String, expected_host: String },
}

/// The origin-form target a request on an app's own port is forwarded as: the
/// app's whole origin maps to `/app/<name>/`, so relative *and* root-absolute
/// URLs inside the page reach the right app (`/` → `/app/<name>/`, matching
/// what the server proxies as the origin root).
fn app_target(name: &str, path: &str, query: &str) -> String {
    let mut target = if path == "/" {
        format!("/app/{name}/")
    } else {
        format!("/app/{name}{path}")
    };
    if !query.is_empty() {
        target.push('?');
        target.push_str(query);
    }
    target
}

async fn handle_conn<R, W>(mut rd: R, wr: W, remote: Arc<Remote>, port: u16, route: Route)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut wr = wr;
    let buf = match read_head(&mut rd).await {
        Some(buf) => buf,
        None => return,
    };
    let head_end = match find_head_end(&buf) {
        Some(pos) => pos,
        None => return,
    };
    let raw = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let leftover = buf[head_end + 4..].to_vec();

    let Some(mut head) = parse_head(&raw) else {
        let _ = write_error(&mut wr, "400 Bad Request", "malformed request").await;
        return;
    };
    let expected_host = match &route {
        Route::Index { ports, .. } => origin::index_host(&ports.node.to_string()),
        Route::App { expected_host, .. } => expected_host.clone(),
    };
    if !host_allowed(&head, &expected_host, port) {
        let _ = write_error(
            &mut wr,
            "403 Forbidden",
            "this service only answers on its own loopback origin",
        )
        .await;
        return;
    }

    let (path, query) = split_query(&head.target);
    match route {
        Route::App { name, .. } => {
            head.set_target(&app_target(&name, path, query));
            forward(rd, &mut wr, &remote, head, leftover).await;
        }
        Route::Index { ports, acceptor } => {
            if path == "/" {
                let refresh = query.split('&').any(|param| param == "refresh=1");
                handle_index(
                    &mut wr,
                    &remote,
                    &ports,
                    &acceptor,
                    refresh,
                    head.method == "HEAD",
                )
                .await;
                return;
            }
            if let Some(rest) = path.strip_prefix("/app/") {
                let app_name = rest.split('/').next().unwrap_or(rest);
                let link = ports.live_link(app_name);
                if let Some(location) = redirect_location(rest, query, link.as_ref()) {
                    let _ = write_redirect(&mut wr, &location).await;
                    return;
                }
            }
            forward(rd, &mut wr, &remote, head, leftover).await;
        }
    }
}

/// Read through to the end of the request head (bounded and timed).
async fn read_head<R: AsyncRead + Unpin>(rd: &mut R) -> Option<Vec<u8>> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    loop {
        if find_head_end(&buf).is_some() {
            return Some(buf);
        }
        if buf.len() > MAX_HEAD {
            return None;
        }
        match tokio::time::timeout(HEAD_TIMEOUT, rd.read(&mut chunk)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return None,
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|window| window == b"\r\n\r\n")
}

struct Head {
    first_line: String,
    method: String,
    target: String,
    version: String,
    headers: Vec<String>,
    upgrade: bool,
    has_body: bool,
}

impl Head {
    /// Point the request at a different origin-form target (used to mount an
    /// app's whole origin under `/app/<name>/…`).
    fn set_target(&mut self, target: &str) {
        self.target = target.to_string();
        self.first_line = format!("{} {} {}", self.method, target, self.version);
    }
}

fn parse_head(raw: &str) -> Option<Head> {
    let mut lines = raw.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let target = origin_form(parts.next()?);
    let version = parts.next()?.to_string();
    if !version.starts_with("HTTP/1.") {
        return None;
    }

    let mut headers = Vec::new();
    let mut upgrade = false;
    let mut has_body = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line.split_once(':')?;
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        if name == "connection" && value.to_ascii_lowercase().contains("upgrade") {
            upgrade = true;
        }
        if name == "upgrade" {
            upgrade = true;
        }
        if name == "content-length" && value != "0" {
            has_body = true;
        }
        if name == "transfer-encoding" {
            has_body = true;
        }
        headers.push(line.to_string());
    }

    Some(Head {
        first_line: format!("{method} {target} {version}"),
        method,
        target,
        version,
        headers,
        upgrade,
        has_body,
    })
}

/// Absolute-form targets (`GET http://host/path`) arrive only from proxies and
/// test clients; normalize to origin form before routing and forwarding.
fn origin_form(target: &str) -> String {
    if let Some(rest) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
        && let Some(slash) = rest.find('/')
    {
        return rest[slash..].to_string();
    }
    target.to_string()
}

fn split_query(target: &str) -> (&str, &str) {
    target.split_once('?').unwrap_or((target, ""))
}

/// Only requests addressed to this listener's own origin are served. A *wrong*
/// Host (a DNS-rebinding page) is refused; a *missing* Host (HTTP/1.0 tools)
/// passes, since HTTP/1.1 browsers always send the attacker's domain.
fn host_allowed(head: &Head, expected_host: &str, port: u16) -> bool {
    for line in &head.headers {
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("host")
        {
            return origin::host_is_ours(value, expected_host, port);
        }
    }
    true
}

// ---------------------------------------------------------------------------
// Index page
// ---------------------------------------------------------------------------

async fn handle_index<W: AsyncWrite + Unpin>(
    wr: &mut W,
    remote: &Arc<Remote>,
    ports: &AppPorts,
    acceptor: &TlsAcceptor,
    refresh: bool,
    head_only: bool,
) {
    let (status, page) = match build_page(remote, ports, acceptor, refresh).await {
        Ok(page) => ("200 OK", page),
        Err(err) => (
            "502 Bad Gateway",
            render_error("Could not reach the server", &format!("{err:#}")),
        ),
    };
    let _ = write_response(
        wr,
        status,
        "text/html; charset=utf-8",
        page.as_bytes(),
        !head_only,
    )
    .await;
}

async fn build_page(
    remote: &Arc<Remote>,
    ports: &AppPorts,
    acceptor: &TlsAcceptor,
    refresh: bool,
) -> Result<String> {
    if refresh {
        fetch_ok(remote, "POST", "/_hub/discover", "discovery refresh").await?;
    }
    let info = fetch_info(remote).await?;
    let body = fetch_ok(remote, "GET", "/_hub/catalog", "app catalog").await?;
    let catalog: CatalogResponse =
        serde_json::from_slice(&body).context("the server sent a malformed catalog")?;
    // Anything the catalog gained (e.g. via Refresh) gets its listener now,
    // before the links to it are rendered.
    let links = ports.ensure(remote, &catalog.apps, acceptor);
    Ok(render_page(&info, &catalog.apps, &links))
}

/// `GET /app/<name>[/sub]` on the index port (an old bookmark, a stale tab,
/// an icon URL) → the same place on the app's own origin host. `link` is `None`
/// for a name this server doesn't run — forwarding then lets the server answer
/// authoritatively (404 JSON).
fn redirect_location(rest: &str, query: &str, link: Option<&AppLink>) -> Option<String> {
    let link = link?;
    let sub = rest.split_once('/').map(|(_, sub)| sub).unwrap_or("");
    let mut location = format!("https://{}:{}/", link.host, link.port);
    if !sub.is_empty() {
        location.push_str(sub);
    }
    if !query.is_empty() {
        location.push('?');
        location.push_str(query);
    }
    Some(location)
}

async fn write_redirect<W: AsyncWrite + Unpin>(wr: &mut W, location: &str) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 307 Temporary Redirect\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    wr.write_all(head.as_bytes()).await?;
    let _ = wr.shutdown().await;
    Ok(())
}

#[derive(Deserialize)]
struct CatalogResponse {
    #[serde(default)]
    apps: Vec<CatalogEntry>,
}

#[derive(Deserialize)]
struct CatalogEntry {
    name: String,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    icon: Option<String>,
    port: u16,
}

/// Render the index. `links` maps each app to its own loopback origin (apps
/// without one — no free port left — fall back to path links on the index
/// port, which the index redirects to the app origin when it exists).
fn render_page(
    info: &ServerInfo,
    apps: &[CatalogEntry],
    links: &HashMap<String, AppLink>,
) -> String {
    let count = format!(
        "{} app{}",
        apps.len(),
        if apps.len() == 1 { "" } else { "s" }
    );
    let summary = match &info.version {
        Some(version) => format!("{count} · raemote {version}"),
        None => count,
    };
    let content = if apps.is_empty() {
        "<p class=\"empty\">No apps yet. The server rescans every 30 seconds — \
         start one and hit Refresh.</p>"
            .to_string()
    } else {
        apps.iter()
            .map(|app| app_row(app, links.get(&app.name)))
            .collect::<Vec<_>>()
            .join("\n")
    };
    fill(
        PAGE,
        &[
            ("__TITLE__", &esc(&info.name)),
            ("__SUMMARY__", &summary),
            ("__APPS__", &content),
        ],
    )
}

fn render_error(title: &str, message: &str) -> String {
    let content = format!(
        "<div class=\"error\"><h2>{}</h2><p>{}</p></div>",
        esc(title),
        esc(message)
    );
    fill(
        PAGE,
        &[
            ("__TITLE__", "Raemote Connector"),
            ("__SUMMARY__", "error"),
            ("__APPS__", &content),
        ],
    )
}

fn app_row(app: &CatalogEntry, link: Option<&AppLink>) -> String {
    let label = app
        .title
        .as_deref()
        .filter(|title| !title.is_empty())
        .unwrap_or(&app.name);
    let media = match &app.icon {
        Some(icon) => format!(
            "<img src=\"/app/{}{}\" alt=\"\" width=\"36\" height=\"36\" loading=\"lazy\">",
            esc(&app.name),
            esc(icon)
        ),
        None => {
            let monogram: String = label.chars().next().unwrap_or('?').to_uppercase().collect();
            format!("<span class=\"mono\">{}</span>", esc(&monogram))
        }
    };
    let href = match link {
        Some(link) => format!("https://{}:{}/", link.host, link.port),
        None => format!("/app/{}", esc(&app.name)),
    };
    format!(
        "<a class=\"app\" href=\"{href}\" target=\"_blank\" rel=\"noopener\">{}<span><b>{}</b><small>:{}</small></span></a>",
        media,
        esc(label),
        app.port
    )
}

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Replace the template tokens in a single left-to-right pass. Inserted text
/// is never rescanned, so a server named `__APPS__` cannot inject markup.
fn fill(template: &str, replacements: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    loop {
        let earliest = replacements
            .iter()
            .filter_map(|(token, _)| rest.find(token).map(|pos| (pos, *token)))
            .min_by_key(|(pos, _)| *pos);
        match earliest {
            None => {
                out.push_str(rest);
                return out;
            }
            Some((pos, token)) => {
                out.push_str(&rest[..pos]);
                let value = replacements
                    .iter()
                    .find(|(candidate, _)| *candidate == token)
                    .map(|(_, value)| *value)
                    .unwrap_or_default();
                out.push_str(value);
                rest = &rest[pos + token.len()..];
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Forwarding raw app traffic
// ---------------------------------------------------------------------------

struct FwdErr {
    responded: bool,
    stalled: bool,
    message: String,
}

impl FwdErr {
    fn new(message: impl Into<String>) -> Self {
        Self {
            responded: false,
            stalled: false,
            message: message.into(),
        }
    }
}

enum PumpKind {
    Stalled,
    Io(std::io::Error),
}

struct PumpErr {
    responded: bool,
    kind: PumpKind,
}

async fn forward<R, W>(mut rd: R, wr: &mut W, remote: &Remote, head: Head, leftover: Vec<u8>)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let prepared = prepare_forward_head(&head);
    // Only bodyless, non-upgrade requests may be replayed: a GET the server
    // never saw is safe to send again; a POST or a half-open WebSocket is not.
    let retryable = !head.has_body && !head.upgrade;
    let mut attempt = 0;
    loop {
        let result = try_forward_once(
            &mut rd,
            wr,
            remote,
            prepared.as_bytes(),
            &leftover,
            head.has_body,
            head.upgrade,
        )
        .await;
        let err = match result {
            Ok(true) => return,
            Ok(false) => FwdErr::new("the server closed the connection without responding"),
            Err(err) if err.responded => return,
            Err(err) if retryable && !err.stalled && attempt == 0 => {
                attempt += 1;
                remote.invalidate().await;
                continue;
            }
            Err(err) => err,
        };
        let status = if err.stalled {
            "504 Gateway Timeout"
        } else {
            "502 Bad Gateway"
        };
        let page = render_error("Could not reach the server", &err.message);
        let _ = write_response(
            wr,
            status,
            "text/html; charset=utf-8",
            page.as_bytes(),
            true,
        )
        .await;
        return;
    }
}

async fn try_forward_once<R, W>(
    rd: &mut R,
    wr: &mut W,
    remote: &Remote,
    prepared: &[u8],
    leftover: &[u8],
    has_body: bool,
    upgrade: bool,
) -> Result<bool, FwdErr>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let (mut send, recv) = remote
        .open_bi()
        .await
        .map_err(|err| FwdErr::new(format!("{err:#}")))?;
    send.write_all(prepared)
        .await
        .map_err(|err| FwdErr::new(format!("failed to send the request: {err}")))?;
    if !leftover.is_empty() {
        send.write_all(leftover)
            .await
            .map_err(|err| FwdErr::new(format!("failed to send the request: {err}")))?;
    }

    // Pump the rest of the request (body, or an endless WebSocket upload) while
    // the response streams back; a bodyless request just half-closes.
    let pump_upload = has_body || upgrade;
    let upload = async move {
        if pump_upload {
            let _ = tokio::io::copy(rd, &mut send).await;
        }
        let _ = send.finish();
    };
    tokio::pin!(upload);
    let download = pump_response(recv, wr);
    tokio::pin!(download);

    let first = tokio::select! {
        res = &mut download => Some(res),
        _ = &mut upload => None,
    };
    let outcome = match first {
        Some(res) => res,
        // The request side finished first (typical for bodyless GETs):
        // keep waiting for the response.
        None => download.await,
    };
    match outcome {
        Ok(responded) => Ok(responded),
        Err(err) => Err(FwdErr {
            responded: err.responded,
            stalled: matches!(err.kind, PumpKind::Stalled),
            message: match err.kind {
                PumpKind::Stalled => "the server accepted the connection but sent no response \
                     within 15 seconds"
                    .to_string(),
                PumpKind::Io(_) if err.responded => {
                    "the connection to the app was lost mid-response".to_string()
                }
                PumpKind::Io(io) => format!("the server closed the connection: {io}"),
            },
        }),
    }
}

/// Stream the response head+body back to the browser, reporting whether any
/// byte reached it. The first byte is bounded by [`FIRST_BYTE_TIMEOUT`]; after
/// that the pump runs until the server finishes (QUIC's own idle timeout
/// handles a dead peer).
async fn pump_response<W: AsyncWrite + Unpin>(
    mut recv: RecvStream,
    wr: &mut W,
) -> Result<bool, PumpErr> {
    let mut responded = false;
    let mut first = true;
    let mut buf = [0u8; 8192];
    loop {
        let n = if first {
            match tokio::time::timeout(FIRST_BYTE_TIMEOUT, recv.read(&mut buf)).await {
                Err(_) => {
                    return Err(PumpErr {
                        responded,
                        kind: PumpKind::Stalled,
                    });
                }
                Ok(res) => res,
            }
        } else {
            recv.read(&mut buf).await
        };
        match n {
            Ok(Some(0)) | Ok(None) => break,
            Ok(Some(n)) => {
                first = false;
                if let Err(err) = wr.write_all(&buf[..n]).await {
                    return Err(PumpErr {
                        responded,
                        kind: PumpKind::Io(err),
                    });
                }
                responded = true;
            }
            Err(err) => {
                return Err(PumpErr {
                    responded,
                    kind: PumpKind::Io(std::io::Error::other(err)),
                });
            }
        }
    }
    let _ = wr.shutdown().await;
    Ok(responded)
}

/// Rebuild the request head for the server: `Host` becomes `raemote`, and
/// (unless this is an upgrade) `Connection: close` is forced so the response
/// ends the exchange. The request target is already origin-form.
fn prepare_forward_head(head: &Head) -> String {
    let mut out = String::with_capacity(512);
    out.push_str(&head.first_line);
    out.push_str("\r\n");
    for line in &head.headers {
        let name = line.split(':').next().unwrap_or("").trim();
        if name.eq_ignore_ascii_case("host") {
            out.push_str("Host: raemote\r\n");
            continue;
        }
        if !head.upgrade && name.eq_ignore_ascii_case("connection") {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    if !head.upgrade {
        out.push_str("Connection: close\r\n");
    }
    out.push_str("\r\n");
    out
}

// ---------------------------------------------------------------------------
// Local response helpers
// ---------------------------------------------------------------------------

async fn write_response<W: AsyncWrite + Unpin>(
    wr: &mut W,
    status_line: &str,
    content_type: &str,
    body: &[u8],
    send_body: bool,
) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status_line}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    wr.write_all(head.as_bytes()).await?;
    if send_body {
        wr.write_all(body).await?;
    }
    let _ = wr.shutdown().await;
    Ok(())
}

async fn write_error<W: AsyncWrite + Unpin>(
    wr: &mut W,
    status_line: &str,
    message: &str,
) -> std::io::Result<()> {
    let body = format!("{status_line}: {message}\n");
    write_response(
        wr,
        status_line,
        "text/plain; charset=utf-8",
        body.as_bytes(),
        true,
    )
    .await
}

// ---------------------------------------------------------------------------
// Browser
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
fn spawn_browser(url: &str) -> std::io::Result<std::process::Child> {
    std::process::Command::new("open")
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
}

#[cfg(target_os = "linux")]
fn spawn_browser(url: &str) -> std::io::Result<std::process::Child> {
    std::process::Command::new("xdg-open")
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn spawn_browser(_url: &str) -> std::io::Result<std::process::Child> {
    Err(std::io::Error::other(
        "no browser launcher for this platform",
    ))
}

fn open_browser(url: &str) {
    match spawn_browser(url) {
        Ok(mut child) => {
            // Reap the launcher so a long-lived connector never accumulates
            // zombies.
            std::thread::spawn(move || {
                let _ = child.wait();
            });
        }
        Err(err) => eprintln!("could not open a browser ({err}); open {url} yourself"),
    }
}

// ---------------------------------------------------------------------------
// Embedded page
// ---------------------------------------------------------------------------

const PAGE: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__ · Raemote</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg%20xmlns='http://www.w3.org/2000/svg'%20viewBox='0%200%2016%2016'%3E%3Ccircle%20cx='8'%20cy='8'%20r='7'%20fill='%233478f6'/%3E%3C/svg%3E">
<style>
:root { color-scheme: light dark; }
* { box-sizing: border-box; }
body { margin: 0; background: Canvas; color: CanvasText;
  font: 15px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif; }
main { max-width: 960px; margin: 0 auto; padding: 28px 18px 40px; }
header { display: flex; flex-wrap: wrap; align-items: baseline; gap: 8px 14px; margin-bottom: 22px; }
h1 { font-size: 21px; font-weight: 650; margin: 0; }
.sub { margin: 0; font-size: 13px; opacity: .6; }
.btn { margin-left: auto; font-size: 13px; text-decoration: none; padding: 6px 14px;
  border-radius: 999px; color: inherit; border: 1px solid rgba(127,127,127,.45); }
.btn:hover { background: rgba(127,127,127,.15); }
.grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(210px, 1fr)); gap: 10px; }
.app { display: flex; align-items: center; gap: 11px; padding: 11px 13px;
  border: 1px solid rgba(127,127,127,.28); border-radius: 13px;
  color: inherit; text-decoration: none; }
.app:hover { background: rgba(127,127,127,.12); }
.app img, .app .mono { width: 36px; height: 36px; border-radius: 9px; flex: none; }
.app img { object-fit: cover; background: rgba(127,127,127,.2); }
.mono { display: grid; place-items: center; font-weight: 600; font-size: 17px;
  background: #3478f6; color: #fff; }
.app b { display: block; font-weight: 600; font-size: 14.5px;
  overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.app small { display: block; font-size: 12px; opacity: .55; }
.empty { opacity: .6; font-size: 14px; border: 1px dashed rgba(127,127,127,.4);
  border-radius: 13px; padding: 18px; }
.error { border: 1px solid rgba(200,60,60,.5); border-radius: 13px; padding: 16px 18px; }
.error h2 { margin: 0 0 6px; font-size: 16px; color: #e5484d; }
.error p { margin: 0; font-size: 13.5px; opacity: .8; overflow-wrap: anywhere; }
footer { margin-top: 26px; font-size: 12px; opacity: .5; }
code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
</style>
</head>
<body>
<main>
<header>
  <h1>__TITLE__</h1>
  <p class="sub">__SUMMARY__</p>
  <a class="btn" href="/?refresh=1">Refresh</a>
</header>
<section class="grid">__APPS__</section>
<footer>Bridged locally by <code>raemote connect</code> over an encrypted iroh tunnel.</footer>
</main>
</body>
</html>
"#;

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn node(tag: u8) -> EndpointId {
        // Derive from a secret key so the result is a valid ed25519 public key.
        SecretKey::from_bytes(&[tag; 32]).public()
    }

    #[test]
    fn parse_bind_uri_accepts_the_pair_link() {
        let uri = format!(
            "raemote://bind?node={}&token=abc123&exp=1700000000",
            node(1)
        );
        let (parsed, token) = parse_bind_uri(&uri).unwrap();
        assert_eq!(parsed, node(1));
        assert_eq!(token, "abc123");
    }

    #[test]
    fn parse_bind_uri_rejects_bad_input() {
        assert!(parse_bind_uri("https://example.com").is_err());
        assert!(parse_bind_uri("raemote://bind?token=abc").is_err());
        assert!(parse_bind_uri("raemote://bind?node=nope").is_err());
        assert!(parse_bind_uri(&format!("raemote://bind?node={}", node(2))).is_err());
    }

    #[test]
    fn forward_head_rewrites_host_and_forces_close() {
        let head = parse_head(
            "GET /app/wiki/Main HTTP/1.1\r\nHost: 127.0.0.1:7788\r\nConnection: keep-alive\r\nAccept: */*\r\n",
        )
        .unwrap();
        let out = prepare_forward_head(&head);
        assert!(out.starts_with("GET /app/wiki/Main HTTP/1.1\r\n"));
        assert!(out.contains("Host: raemote\r\n"));
        assert!(out.contains("Connection: close\r\n"));
        assert!(!out.to_ascii_lowercase().contains("connection: keep-alive"));
        assert!(out.ends_with("\r\n\r\n"));
        let lower = out.to_ascii_lowercase();
        assert_eq!(
            lower.matches("connection:").count(),
            1,
            "exactly one Connection"
        );
    }

    #[test]
    fn forward_head_keeps_upgrade_headers() {
        let head = parse_head(
            "GET /app/chat/socket HTTP/1.1\r\nHost: 127.0.0.1:7788\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
        )
        .unwrap();
        assert!(head.upgrade);
        let out = prepare_forward_head(&head);
        assert!(out.contains("Connection: Upgrade\r\n"));
        assert!(out.contains("Upgrade: websocket\r\n"));
        assert!(out.contains("Host: raemote\r\n"));
        assert!(!out.to_ascii_lowercase().contains("connection: close"));
    }

    #[test]
    fn parse_head_flags_bodies_and_absolutizes_targets() {
        let head = parse_head("POST /app/api/submit HTTP/1.1\r\nContent-Length: 0\r\n").unwrap();
        assert!(!head.has_body);
        let head = parse_head("POST /app/api/submit HTTP/1.1\r\nContent-Length: 12\r\n").unwrap();
        assert!(head.has_body);
        let head = parse_head("PUT /app/api/x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n").unwrap();
        assert!(head.has_body);
        let head =
            parse_head("GET http://127.0.0.1:7788/app/wiki/Main HTTP/1.1\r\nHost: x\r\n").unwrap();
        assert_eq!(head.target, "/app/wiki/Main");
        assert!(head.first_line.starts_with("GET /app/wiki/Main HTTP/1.1"));
        assert!(
            parse_head("GET / HTTP/1.0\r\n").is_some(),
            "1.0 is still HTTP"
        );
        assert!(parse_head("GET /\r\n").is_none(), "missing version");
        assert!(parse_head("not a request\r\n").is_none());
    }

    #[test]
    fn host_gate_accepts_only_our_listener() {
        let port = 7788;
        let expected = "apps-6f1a2b3c.r.pulsealkaid.com";
        let allowed =
            parse_head("GET / HTTP/1.1\r\nHost: apps-6f1a2b3c.r.pulsealkaid.com:7788\r\n").unwrap();
        assert!(host_allowed(&allowed, expected, port));
        let loopback = parse_head("GET / HTTP/1.1\r\nHost: 127.0.0.1:7788\r\n").unwrap();
        assert!(host_allowed(&loopback, expected, port));
        let rebound = parse_head("GET / HTTP/1.1\r\nHost: evil.example\r\n").unwrap();
        assert!(!host_allowed(&rebound, expected, port));
        let other_port =
            parse_head("GET / HTTP/1.1\r\nHost: apps-6f1a2b3c.r.pulsealkaid.com:9999\r\n").unwrap();
        assert!(!host_allowed(&other_port, expected, port));
        let other_app =
            parse_head("GET / HTTP/1.1\r\nHost: wiki-6f1a2b3c.r.pulsealkaid.com:7788\r\n").unwrap();
        assert!(!host_allowed(&other_app, expected, port));
        let hostless = parse_head("GET / HTTP/1.1\r\nAccept: */*\r\n").unwrap();
        assert!(host_allowed(&hostless, expected, port));
    }

    #[test]
    fn index_escapes_hostile_names_and_fills_once() {
        let info = ServerInfo {
            name: "__APPS__ <script>".to_string(),
            version: Some("0.1.3".to_string()),
        };
        let apps = vec![
            CatalogEntry {
                name: "wiki".to_string(),
                title: Some("Main & <Page>".to_string()),
                icon: Some("/favicon.ico".to_string()),
                port: 8080,
            },
            CatalogEntry {
                name: "notes".to_string(),
                title: None,
                icon: None,
                port: 3000,
            },
        ];
        let mut links = HashMap::new();
        links.insert(
            "wiki".to_string(),
            AppLink {
                port: 7791,
                slug: "wiki".to_string(),
                host: origin::app_host(&node(9).to_string(), "wiki"),
            },
        );
        let page = render_page(&info, &apps, &links);
        assert!(!page.contains("<script>"), "raw script must be escaped");
        assert!(page.contains("&lt;script&gt;"));
        assert!(
            page.contains("__APPS__ &lt;script&gt;"),
            "title token not re-expanded"
        );
        assert!(page.contains("Main &amp; &lt;Page&gt;"));
        let expected_href = format!(
            "href=\"https://{}:7791/\"",
            origin::app_host(&node(9).to_string(), "wiki")
        );
        assert!(
            page.contains(&expected_href),
            "an app with a port links to its own HTTPS origin: {page}"
        );
        assert!(
            page.contains("href=\"/app/notes\""),
            "an app without a port falls back to the path link"
        );
        assert!(page.contains("src=\"/app/wiki/favicon.ico\""));
        assert!(
            page.contains("<span class=\"mono\">N</span>"),
            "monogram fallback"
        );
        assert!(page.contains(":8080"));
        assert!(page.contains("raemote 0.1.3"));
        assert!(!page.contains("__SUMMARY__"), "all tokens replaced");
    }

    #[test]
    fn app_rows_open_in_a_new_tab_so_the_catalog_stays_open() {
        let info = ServerInfo {
            name: "Mini".to_string(),
            version: None,
        };
        let apps = vec![
            CatalogEntry {
                name: "wiki".to_string(),
                title: None,
                icon: None,
                port: 8080,
            },
            CatalogEntry {
                name: "notes".to_string(),
                title: None,
                icon: None,
                port: 3000,
            },
        ];
        let mut links = HashMap::new();
        links.insert(
            "wiki".to_string(),
            AppLink {
                port: 7791,
                slug: "wiki".to_string(),
                host: origin::app_host(&node(9).to_string(), "wiki"),
            },
        );
        let page = render_page(&info, &apps, &links);
        // Both link shapes — own origin and path fallback — open in a new tab
        // with no opener handed to the app.
        assert_eq!(
            page.matches("target=\"_blank\" rel=\"noopener\"").count(),
            2,
            "every app card opens in a new tab"
        );
        let expected_href = format!(
            "href=\"https://{}:7791/\"",
            origin::app_host(&node(9).to_string(), "wiki")
        );
        assert!(
            page.contains(&format!(
                "<a class=\"app\" {expected_href} target=\"_blank\" rel=\"noopener\">"
            )),
            "app links point at the app's HTTPS origin: {page}"
        );
        assert!(
            page.contains(
                "<a class=\"app\" href=\"/app/notes\" target=\"_blank\" rel=\"noopener\">"
            )
        );
        // Refresh navigates the catalog itself — it must stay in this tab.
        assert!(page.contains("<a class=\"btn\" href=\"/?refresh=1\">Refresh</a>"));
        assert!(
            !page.contains("/?refresh=1\" target"),
            "Refresh is not a new tab"
        );
    }

    #[test]
    fn empty_catalog_offers_refresh_hint() {
        let info = ServerInfo {
            name: "server".to_string(),
            version: None,
        };
        let page = render_page(&info, &[], &HashMap::new());
        assert!(page.contains("No apps yet"));
        assert!(!page.contains("__SUMMARY__"));
    }

    #[test]
    fn error_page_is_plain_html() {
        let page = render_error("Could not reach the server", "closed <now>");
        assert!(page.contains("closed &lt;now&gt;"));
        assert!(!page.contains("<now>"));
    }

    #[test]
    fn state_roundtrips_and_tolerates_garbage() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("connector.json");
        save_server_to(&path, node(7), Some("Mac mini")).unwrap();
        assert_eq!(load_last_from(&path), Some(node(7)));
        std::fs::write(&path, "not json").unwrap();
        assert_eq!(load_last_from(&path), None);
        assert_eq!(load_last_from(&dir.path().join("missing.json")), None);
    }

    #[test]
    fn known_servers_resolve_nicknames_and_unique_prefixes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("connector.json");
        save_server_to(&path, node(7), Some("Living Room Mac")).unwrap();
        save_server_to(&path, node(8), Some("Office Mac")).unwrap();
        let mut state = read_state(&path).unwrap();
        state
            .servers
            .get_mut(&node(7).to_string())
            .unwrap()
            .nickname = Some("mymachine_1".into());
        write_state(&path, &state).unwrap();
        let state = read_state(&path).unwrap();

        assert_eq!(resolve_known(&state, "mymachine_1").unwrap(), node(7));
        assert_eq!(resolve_known(&state, "MYMACHINE_1").unwrap(), node(7));
        assert_eq!(resolve_known(&state, "living room").unwrap(), node(7));
        let prefix = &node(8).to_string()[..12];
        assert_eq!(resolve_known(&state, prefix).unwrap(), node(8));
        assert_eq!(
            resolve_known(&state, &prefix.to_uppercase()).unwrap(),
            node(8)
        );

        assert!(resolve_known(&state, "nope").is_err());
    }

    #[test]
    fn exact_nickname_wins_and_ambiguous_prefixes_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("connector.json");
        save_server_to(&path, node(7), Some("Mac")).unwrap();
        save_server_to(&path, node(8), Some("Other")).unwrap();
        let mut state = read_state(&path).unwrap();
        state
            .servers
            .get_mut(&node(7).to_string())
            .unwrap()
            .nickname = Some("mac-one".into());
        state
            .servers
            .get_mut(&node(8).to_string())
            .unwrap()
            .nickname = Some("mac-two".into());
        write_state(&path, &state).unwrap();
        let state = read_state(&path).unwrap();

        // The exact explicit nickname beats the other server's display name.
        assert_eq!(resolve_known(&state, "mac").unwrap(), node(7));
        let err = resolve_known(&state, "mac-").unwrap_err().to_string();
        assert!(err.contains("multiple servers"), "{err}");
        assert!(err.contains(&node(7).to_string()), "{err}");
        assert!(err.contains(&node(8).to_string()), "{err}");
    }

    #[test]
    fn legacy_last_server_is_migrated_into_history() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("connector.json");
        let json = format!(
            r#"{{"node":"{}","name":"Attic Mac","ports":{{}}}}"#,
            node(11)
        );
        std::fs::write(&path, json).unwrap();
        let state = read_state(&path).unwrap();
        assert_eq!(resolve_known(&state, "attic").unwrap(), node(11));
    }

    #[test]
    fn nickname_can_be_set_cleared_and_must_be_unique() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("connector.json");
        save_server_to(&path, node(7), Some("Mac mini")).unwrap();
        save_server_to(&path, node(8), Some("Office Mac")).unwrap();

        let summary = rename_server_in(&path, &node(7).to_string(), "mymachine_1").unwrap();
        assert_eq!(summary.nickname.as_deref(), Some("mymachine_1"));
        assert_eq!(
            resolve_known(&read_state(&path).unwrap(), "mymachine_1").unwrap(),
            node(7)
        );

        let err = rename_server_in(&path, &node(8).to_string(), "MYMACHINE_1")
            .unwrap_err()
            .to_string();
        assert!(err.contains("already used"), "{err}");

        let summary = rename_server_in(&path, "mymachine_1", "").unwrap();
        assert_eq!(summary.nickname, None);
        // Clearing falls back to the server-advertised name.
        let full_node = summary.node;
        assert_eq!(
            resolve_known(&read_state(&path).unwrap(), &full_node).unwrap(),
            node(7)
        );
    }

    #[test]
    fn remembering_a_server_keeps_its_nickname_but_updates_the_display_name() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("connector.json");
        save_server_to(&path, node(7), Some("Old name")).unwrap();
        rename_server_in(&path, &node(7).to_string(), "mymachine_1").unwrap();
        save_server_to(&path, node(7), Some("New name")).unwrap();

        let state = read_state(&path).unwrap();
        let entry = state.servers.get(&node(7).to_string()).unwrap();
        assert_eq!(entry.nickname.as_deref(), Some("mymachine_1"));
        assert_eq!(entry.name.as_deref(), Some("New name"));
        assert!(entry.last_used > 0);
    }

    #[test]
    fn ssh_history_does_not_change_the_bare_connect_default() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("connector.json");
        save_server_to(&path, node(7), Some("Connect default")).unwrap();
        update_server(&path, node(8), None, false).unwrap();

        let state = read_state(&path).unwrap();
        assert_eq!(load_last_from(&path), Some(node(7)));
        assert_eq!(state.name.as_deref(), Some("Connect default"));
        assert!(state.servers.contains_key(&node(8).to_string()));
    }

    #[test]
    fn app_ports_skip_the_index_port_and_switching_to_a_free_port_when_taken() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("connector.json");
        let apps = || {
            vec![
                CatalogEntry {
                    name: "alpha".to_string(),
                    title: None,
                    icon: None,
                    port: 1,
                },
                CatalogEntry {
                    name: "beta".to_string(),
                    title: None,
                    icon: None,
                    port: 2,
                },
            ]
        };

        let mut ports = AppPorts::new(node(9), 23100, path.clone());
        ports.first = 23100;
        ports.last = 23103;
        let (map, _listeners) = ports.assign_all(&apps());
        assert_ne!(map["alpha"].port, 23100, "the index port is never assigned");
        assert_ne!(map["alpha"].port, map["beta"].port);
        assert_ne!(
            map["alpha"].host, map["beta"].host,
            "apps never share a hostname"
        );

        // Seed a stored port, then occupy it from "outside": the next run must
        // fall back to a different free port and persist the new assignment.
        let stored = map["alpha"].port;
        drop(_listeners);
        let occupied = std::net::TcpListener::bind(("127.0.0.1", stored)).unwrap();
        let mut ports2 = AppPorts::new(node(9), 23100, path.clone());
        ports2.first = 23100;
        ports2.last = 23105;
        let (map2, _listeners2) = ports2.assign_all(&apps());
        assert_ne!(map2["alpha"].port, stored);
        assert_ne!(map2["alpha"].port, 23100);
        let persisted = read_state(&path).unwrap();
        assert_eq!(
            persisted.ports.get(&format!("{}/alpha", node(9))),
            Some(&map2["alpha"].port)
        );
        drop(occupied);
    }

    #[test]
    fn app_ports_never_share_ports_even_if_the_state_file_collides() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("connector.json");
        let mut state = ClientState::default();
        state.ports.insert(format!("{}/alpha", node(9)), 23200);
        state.ports.insert(format!("{}/beta", node(9)), 23200);
        write_state(&path, &state).unwrap();

        let apps = vec![
            CatalogEntry {
                name: "alpha".to_string(),
                title: None,
                icon: None,
                port: 1,
            },
            CatalogEntry {
                name: "beta".to_string(),
                title: None,
                icon: None,
                port: 2,
            },
        ];
        let mut ports = AppPorts::new(node(9), 23100, path);
        ports.first = 23200;
        ports.last = 23205;
        let (map, _listeners) = ports.assign_all(&apps);
        assert_ne!(map["alpha"].port, map["beta"].port);
        assert_eq!(
            ports.live_link("alpha").map(|link| link.port),
            Some(map["alpha"].port)
        );
        assert_eq!(
            ports.live_link("beta").map(|link| link.port),
            Some(map["beta"].port)
        );
        assert_eq!(ports.live_link("missing"), None);
    }

    #[test]
    fn app_port_mounts_the_whole_origin_under_the_app_path() {
        // The app's origin root lives at /app/<name>/ — trailing slash, so the
        // server strips the prefix down to the origin's "/".
        assert_eq!(app_target("wiki", "/", ""), "/app/wiki/");
        assert_eq!(app_target("wiki", "/", "q=1"), "/app/wiki/?q=1");
        // Relative *and* root-absolute refs from a page arrive as plain paths
        // on the app's port (the old /app/lib/… 404 case) and are re-mounted.
        assert_eq!(app_target("wiki", "/lib/x.css", ""), "/app/wiki/lib/x.css");
        assert_eq!(
            app_target("wiki", "/lib/x.css", "v=2"),
            "/app/wiki/lib/x.css?v=2"
        );
        assert_eq!(
            app_target("miniwerm", "/lib/@wterm/dom/src/terminal.css", ""),
            "/app/miniwerm/lib/@wterm/dom/src/terminal.css"
        );

        let mut head =
            parse_head("GET /lib/x.css HTTP/1.1\r\nHost: 127.0.0.1:7791\r\nAccept: */*\r\n")
                .unwrap();
        head.set_target(&app_target("wiki", "/lib/x.css", ""));
        assert_eq!(head.target, "/app/wiki/lib/x.css");
        assert_eq!(head.first_line, "GET /app/wiki/lib/x.css HTTP/1.1");
    }

    #[test]
    fn stale_app_links_redirect_to_the_app_port() {
        let link = AppLink {
            port: 7791,
            slug: "wiki".to_string(),
            host: origin::app_host(&node(9).to_string(), "wiki"),
        };
        let base = format!("https://{}:7791", link.host);
        // /app/wiki → the app's whole origin
        assert_eq!(
            redirect_location("wiki", "", Some(&link)),
            Some(format!("{base}/"))
        );
        // /app/wiki/favicon.ico?v=2 → same path+query on the app origin
        assert_eq!(
            redirect_location("wiki/favicon.ico", "v=2", Some(&link)),
            Some(format!("{base}/favicon.ico?v=2"))
        );
        // A name this server doesn't run is not redirected — the server
        // answers authoritatively when the request is forwarded as-is.
        assert_eq!(redirect_location("lib/@wterm/x.css", "", None), None);
    }

    #[test]
    fn state_preserves_app_ports_when_remembering_a_server() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("connector.json");
        save_server_to(&path, node(7), Some("Mac mini")).unwrap();
        let mut state = read_state(&path).unwrap();
        state.ports.insert(format!("{}/wiki", node(7)), 7791);
        write_state(&path, &state).unwrap();

        save_server_to(&path, node(7), Some("Mac mini renamed")).unwrap();
        let state = read_state(&path).unwrap();
        assert_eq!(state.ports.get(&format!("{}/wiki", node(7))), Some(&7791));
        assert_eq!(state.name.as_deref(), Some("Mac mini renamed"));
        assert_eq!(load_last_from(&path), Some(node(7)));
    }

    #[test]
    fn app_ports_allocate_stably_and_persist() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("connector.json");
        let apps = || {
            vec![
                CatalogEntry {
                    name: "alpha".to_string(),
                    title: None,
                    icon: None,
                    port: 1,
                },
                CatalogEntry {
                    name: "beta".to_string(),
                    title: None,
                    icon: None,
                    port: 2,
                },
            ]
        };

        let mut ports = AppPorts::new(node(9), 7788, path.clone());
        ports.first = 23100;
        ports.last = 23109;
        let (map, listeners) = ports.assign_all(&apps());
        assert_eq!(map.len(), 2, "both apps got a port");
        let (alpha, beta) = (map["alpha"].port, map["beta"].port);
        assert_ne!(alpha, beta, "apps never share an origin");
        assert_eq!(map["alpha"].slug, "alpha");
        assert_eq!(
            map["alpha"].host,
            format!("alpha-{}.r.pulsealkaid.com", &node(9).to_string()[..8])
        );
        for port in [alpha, beta] {
            assert!((23100..=23109).contains(&port));
        }
        let state = read_state(&path).unwrap();
        assert_eq!(state.ports.get(&format!("{}/alpha", node(9))), Some(&alpha));
        assert_eq!(
            state.slugs.get(&format!("{}/alpha", node(9))),
            Some(&"alpha".to_string())
        );

        // A fresh run reads the same file and reuses the same ports and slugs.
        drop(listeners);
        let mut ports2 = AppPorts::new(node(9), 7788, path.clone());
        ports2.first = 23100;
        ports2.last = 23109;
        let (map2, _keep) = ports2.assign_all(&apps());
        assert_eq!(
            map2["alpha"], map["alpha"],
            "ports and slugs are stable across runs"
        );
        assert_eq!(map2["beta"], map["beta"]);

        // Re-assigning on the same instance changes nothing.
        let (again, pending) = ports.assign_all(&apps());
        assert_eq!(again, map);
        assert!(pending.is_empty(), "already-served apps are not re-bound");

        // A *different* server with the same app names gets its own ports
        // (the NodeId-isolation rule): its keys differ, its origins differ.
        let mut ports3 = AppPorts::new(node(10), 7788, path);
        ports3.first = 23100;
        ports3.last = 23109;
        let (map3, _keep3) = ports3.assign_all(&apps());
        assert_ne!(map3["alpha"].port, alpha, "two servers stay isolated");
        assert_ne!(map3["alpha"].port, beta);
        assert_ne!(map3["alpha"].host, map["alpha"].host);
    }

    #[test]
    fn colliding_app_names_get_distinct_slugs_within_a_server() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("connector.json");
        let apps = vec![
            CatalogEntry {
                name: "My App".to_string(),
                title: None,
                icon: None,
                port: 1,
            },
            CatalogEntry {
                name: "my_app".to_string(),
                title: None,
                icon: None,
                port: 2,
            },
        ];
        let mut ports = AppPorts::new(node(9), 7788, path);
        ports.first = 23300;
        ports.last = 23309;
        let (map, _listeners) = ports.assign_all(&apps);
        assert_eq!(map["My App"].slug, "my-app");
        assert_eq!(map["my_app"].slug, "my-app-2");
        assert_ne!(map["My App"].host, map["my_app"].host);
    }
}
