//! On-disk configuration (`~/.raemote/config.toml`) and `RAEMOTE_*` overrides.
//!
//! [`Config`] loads from TOML, with environment variables taking precedence,
//! and is validated before use.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Schema
// ---------------------------------------------------------------------------

/// One key of the config get/set surface, with both directions next to each
/// other so `config get` and `config set` can never drift apart.
pub struct ConfigKey {
    /// Dotted TOML key, e.g. `bind.token_ttl_secs`.
    pub name: &'static str,
    get: fn(&Config) -> String,
    set: fn(&mut Config, &str) -> Result<()>,
}

macro_rules! config_keys {
    ($( $key:literal => ($get:expr, $set:expr) ),* $(,)?) => {
        /// Every key accepted by `raemote config get/set`. The only list.
        pub const CONFIG_KEYS: &[ConfigKey] = &[
            $(ConfigKey { name: $key, get: $get, set: $set }),*
        ];
    };
}

config_keys! {
    "name" => (
        |c: &Config| c.name.clone().unwrap_or_default(),
        |c: &mut Config, v: &str| {
            c.name = (!v.trim().is_empty()).then(|| v.to_string());
            Ok(())
        }
    ),
    "bind.token_ttl_secs" => (
        |c: &Config| c.bind.token_ttl_secs.to_string(),
        |c: &mut Config, v: &str| {
            c.bind.token_ttl_secs = v.parse().context("invalid value")?;
            Ok(())
        }
    ),
    "bind.max_failed_attempts" => (
        |c: &Config| c.bind.max_failed_attempts.to_string(),
        |c: &mut Config, v: &str| {
            c.bind.max_failed_attempts = v.parse().context("invalid value")?;
            Ok(())
        }
    ),
    "bind.max_concurrent_connections" => (
        |c: &Config| c.bind.max_concurrent_connections.to_string(),
        |c: &mut Config, v: &str| {
            c.bind.max_concurrent_connections = v.parse().context("invalid value")?;
            Ok(())
        }
    ),
    "bind.allow_invites" => (
        |c: &Config| c.bind.allow_invites.to_string(),
        |c: &mut Config, v: &str| {
            c.bind.allow_invites = v.parse().context("invalid value")?;
            Ok(())
        }
    ),
    "bind.invite_ttl_secs" => (
        |c: &Config| c.bind.invite_ttl_secs.to_string(),
        |c: &mut Config, v: &str| {
            c.bind.invite_ttl_secs = v.parse().context("invalid value")?;
            Ok(())
        }
    ),
    "bind.max_pending_invites" => (
        |c: &Config| c.bind.max_pending_invites.to_string(),
        |c: &mut Config, v: &str| {
            c.bind.max_pending_invites = v.parse().context("invalid value")?;
            Ok(())
        }
    ),
    "bind.allow_ports" => (
        |c: &Config| {
            c.bind
                .allow_ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(",")
        },
        |c: &mut Config, v: &str| {
            // Empty clears the default (every app); otherwise a comma list.
            c.bind.allow_ports = if v.trim().is_empty() {
                Vec::new()
            } else {
                v.split(',')
                    .map(|port| {
                        port.trim()
                            .parse::<u16>()
                            .with_context(|| format!("invalid port {port:?}"))
                    })
                    .collect::<Result<Vec<u16>, _>>()?
            };
            Ok(())
        }
    ),
    "serve.max_concurrent_streams" => (
        |c: &Config| c.serve.max_concurrent_streams.to_string(),
        |c: &mut Config, v: &str| {
            c.serve.max_concurrent_streams = v.parse().context("invalid value")?;
            Ok(())
        }
    ),
    "serve.rate_limit.refill" => (
        |c: &Config| c.serve.rate_limit.refill.to_string(),
        |c: &mut Config, v: &str| {
            c.serve.rate_limit.refill = v.parse().context("invalid value")?;
            Ok(())
        }
    ),
    "serve.rate_limit.interval_ms" => (
        |c: &Config| c.serve.rate_limit.interval_ms.to_string(),
        |c: &mut Config, v: &str| {
            c.serve.rate_limit.interval_ms = v.parse().context("invalid value")?;
            Ok(())
        }
    ),
    "serve.rate_limit.max" => (
        |c: &Config| c.serve.rate_limit.max.to_string(),
        |c: &mut Config, v: &str| {
            c.serve.rate_limit.max = v.parse().context("invalid value")?;
            Ok(())
        }
    ),
    "sshd.enabled" => (
        |c: &Config| c.sshd.enabled.to_string(),
        |c: &mut Config, v: &str| {
            c.sshd.enabled = v.parse().context("invalid value")?;
            Ok(())
        }
    ),
    "sshd.port" => (
        |c: &Config| c.sshd.port.to_string(),
        |c: &mut Config, v: &str| {
            c.sshd.port = v.parse().context("invalid value")?;
            Ok(())
        }
    ),
    "network.proxy" => (
        |c: &Config| c.network.proxy.clone().unwrap_or_default(),
        |c: &mut Config, v: &str| {
            c.network.proxy = (!v.is_empty()).then(|| v.to_string());
            Ok(())
        }
    ),
    "network.relay_url" => (
        |c: &Config| c.network.relay_url.clone().unwrap_or_default(),
        |c: &mut Config, v: &str| {
            c.network.relay_url = (!v.is_empty()).then(|| v.to_string());
            Ok(())
        }
    ),
    "network.min_relay_protocol_version" => (
        |c: &Config| c.network.min_relay_protocol_version.to_string(),
        |c: &mut Config, v: &str| {
            c.network.min_relay_protocol_version = v.parse().map_err(anyhow::Error::msg)?;
            Ok(())
        }
    ),
    "discovery.loopback_only" => (
        |c: &Config| c.discovery.loopback_only.to_string(),
        |c: &mut Config, v: &str| {
            c.discovery.loopback_only = v.parse().context("invalid value")?;
            Ok(())
        }
    ),
    "discovery.include_unattributed" => (
        |c: &Config| c.discovery.include_unattributed.to_string(),
        |c: &mut Config, v: &str| {
            c.discovery.include_unattributed = v.parse().context("invalid value")?;
            Ok(())
        }
    ),
    "discovery.http_probe" => (
        |c: &Config| c.discovery.http_probe.to_string(),
        |c: &mut Config, v: &str| {
            c.discovery.http_probe = v.parse().context("invalid value")?;
            Ok(())
        }
    ),
    "discovery.https_probe" => (
        |c: &Config| c.discovery.https_probe.to_string(),
        |c: &mut Config, v: &str| {
            c.discovery.https_probe = v.parse().context("invalid value")?;
            Ok(())
        }
    ),
    "watchdog.enabled" => (
        |c: &Config| c.watchdog.enabled.to_string(),
        |c: &mut Config, v: &str| {
            c.watchdog.enabled = v.parse().context("invalid value")?;
            Ok(())
        }
    ),
    "watchdog.warn_threshold" => (
        |c: &Config| c.watchdog.warn_threshold.to_string(),
        |c: &mut Config, v: &str| {
            c.watchdog.warn_threshold = v.parse().context("invalid value")?;
            Ok(())
        }
    ),
    "watchdog.offline_secs" => (
        |c: &Config| c.watchdog.offline_secs.to_string(),
        |c: &mut Config, v: &str| {
            c.watchdog.offline_secs = v.parse().context("invalid value")?;
            Ok(())
        }
    ),
    "watchdog.cooldown_secs" => (
        |c: &Config| c.watchdog.cooldown_secs.to_string(),
        |c: &mut Config, v: &str| {
            c.watchdog.cooldown_secs = v.parse().context("invalid value")?;
            Ok(())
        }
    ),
    "watchdog.max_cooldown_secs" => (
        |c: &Config| c.watchdog.max_cooldown_secs.to_string(),
        |c: &mut Config, v: &str| {
            c.watchdog.max_cooldown_secs = v.parse().context("invalid value")?;
            Ok(())
        }
    ),
    "push.enabled" => (
        |c: &Config| c.push.enabled.to_string(),
        |c: &mut Config, v: &str| {
            c.push.enabled = v.parse().context("invalid value")?;
            Ok(())
        }
    ),
    "push.relay_url" => (
        |c: &Config| c.push.relay_url.clone(),
        |c: &mut Config, v: &str| {
            c.push.relay_url = v.to_string();
            Ok(())
        }
    ),
    "push.server_token" => (
        |c: &Config| secret_state(&c.push.server_token).to_string(),
        |c: &mut Config, v: &str| {
            c.push.server_token = v.to_string();
            Ok(())
        }
    ),
    "push.server_id" => (
        |c: &Config| c.push.server_id.clone(),
        |c: &mut Config, v: &str| {
            c.push.server_id = v.to_string();
            Ok(())
        }
    ),
    "push.request_timeout_secs" => (
        |c: &Config| c.push.request_timeout_secs.to_string(),
        |c: &mut Config, v: &str| {
            c.push.request_timeout_secs = v.parse().context("invalid value")?;
            Ok(())
        }
    ),
    "push.allow_insecure_loopback" => (
        |c: &Config| c.push.allow_insecure_loopback.to_string(),
        |c: &mut Config, v: &str| {
            c.push.allow_insecure_loopback = v.parse().context("invalid value")?;
            Ok(())
        }
    ),    "webhook.enabled" => (
        |c: &Config| c.webhook.enabled.to_string(),
        |c: &mut Config, v: &str| {
            c.webhook.enabled = v.parse().context("invalid value")?;
            Ok(())
        }
    ),
    "webhook.bind" => (
        |c: &Config| c.webhook.bind.clone(),
        |c: &mut Config, v: &str| {
            c.webhook.bind = v.trim().to_string();
            Ok(())
        }
    ),
    "webhook.token" => (
        |c: &Config| secret_state(&c.webhook.token).to_string(),
        |c: &mut Config, v: &str| {
            c.webhook.token = v.trim().to_string();
            Ok(())
        }
    ),
    "alerts.enabled" => (
        |c: &Config| c.alerts.enabled.to_string(),
        |c: &mut Config, v: &str| {
            c.alerts.enabled = v.parse().context("invalid value")?;
            Ok(())
        }
    ),
    "alerts.disk_path" => (
        |c: &Config| c.alerts.disk_path.clone().unwrap_or_default().display().to_string(),
        |c: &mut Config, v: &str| {
            c.alerts.disk_path = (!v.trim().is_empty()).then(|| PathBuf::from(v.trim()));
            Ok(())
        }
    ),
    "alerts.disk_percent" => (
        |c: &Config| c.alerts.disk_percent.to_string(),
        |c: &mut Config, v: &str| {
            c.alerts.disk_percent = v.parse().context("invalid value")?;
            Ok(())
        }
    ),
}

impl Config {
    /// Read one config key in its CLI display form.
    pub fn get_key(&self, key: &str) -> Option<String> {
        CONFIG_KEYS
            .iter()
            .find(|entry| entry.name == key)
            .map(|entry| (entry.get)(self))
    }

    /// Update one config key from its CLI string form.
    pub fn set_key(&mut self, key: &str, value: &str) -> Result<()> {
        let entry = CONFIG_KEYS
            .iter()
            .find(|entry| entry.name == key)
            .ok_or_else(|| anyhow::anyhow!("unknown key: {key}"))?;
        (entry.set)(self, value)
    }

    /// Config fields that only take effect after a daemon restart. Compared
    /// field by field in one place so `reload` can't forget a new key.
    pub fn restart_required_fields(&self, next: &Config) -> Vec<&'static str> {
        let mut fields = Vec::new();
        if self.network.relay_url != next.network.relay_url {
            fields.push("network.relay_url");
        }
        if self.network.min_relay_protocol_version != next.network.min_relay_protocol_version {
            fields.push("network.min_relay_protocol_version");
        }
        if self.network.proxy != next.network.proxy {
            fields.push("network.proxy");
        }
        if self.bind.max_concurrent_connections != next.bind.max_concurrent_connections {
            fields.push("bind.max_concurrent_connections");
        }
        if self.webhook.enabled != next.webhook.enabled {
            fields.push("webhook.enabled");
        }
        if self.webhook.bind != next.webhook.bind {
            fields.push("webhook.bind");
        }
        fields
    }
}

/// The complete server configuration, as stored in `~/.raemote/config.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Config {
    /// Display name for this server, shown to paired phones. Defaults to the
    /// machine's hostname when unset.
    #[serde(default)]
    pub name: Option<String>,
    /// Identity/key storage.
    #[serde(default)]
    pub identity: IdentityConfig,
    /// Network (relay, outbound proxy).
    #[serde(default)]
    pub network: NetworkConfig,
    /// Pairing tokens and bind connections.
    #[serde(default)]
    pub bind: BindConfig,
    /// HTTP serving limits.
    #[serde(default)]
    pub serve: ServeConfig,
    /// sshd forwarding over iroh to a local SSH server.
    #[serde(default, alias = "ssh")]
    pub sshd: SshdConfig,
    /// Local web-app discovery.
    #[serde(default)]
    pub discovery: DiscoveryConfig,
    /// Logging.
    #[serde(default)]
    pub log: LogConfig,
    /// Endpoint self-healing.
    #[serde(default)]
    pub watchdog: WatchdogConfig,
    /// Push notifications (raemote notify → relay → APNs).
    #[serde(default)]
    pub push: PushConfig,
    /// Local HTTP webhook for scripted notifications.
    #[serde(default)]
    pub webhook: WebhookConfig,
    /// Built-in alerts pushed to paired phones.
    #[serde(default)]
    pub alerts: AlertsConfig,
    /// Manually configured apps.
    #[serde(default)]
    pub apps: Vec<AppConfig>,
}

/// Identity settings.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct IdentityConfig {
    /// Override the default secret-key path (`~/.raemote/secret.key`).
    pub key_path: Option<PathBuf>,
}

/// Minimum iroh relay protocol version the endpoint will negotiate.
///
/// Protocol v3 binds the relay handshake signature to the relay URL, closing
/// the replay/downgrade path in v1 and v2. It requires an iroh-relay 1.6.0 or
/// newer with its public `relay_urls` configured.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RelayProtocolVersionSetting {
    /// Legacy relay protocol v1.
    V1,
    /// Relay protocol v2.
    V2,
    /// URL-bound relay protocol v3 (default).
    #[default]
    V3,
}

impl std::fmt::Display for RelayProtocolVersionSetting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::V1 => "v1",
            Self::V2 => "v2",
            Self::V3 => "v3",
        })
    }
}

impl std::str::FromStr for RelayProtocolVersionSetting {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "v1" | "1" => Ok(Self::V1),
            "v2" | "2" => Ok(Self::V2),
            "v3" | "3" => Ok(Self::V3),
            _ => Err(format!("expected v1, v2, or v3, got {value:?}")),
        }
    }
}

impl From<RelayProtocolVersionSetting> for iroh::RelayProtocolVersion {
    fn from(value: RelayProtocolVersionSetting) -> Self {
        match value {
            RelayProtocolVersionSetting::V1 => Self::V1,
            RelayProtocolVersionSetting::V2 => Self::V2,
            RelayProtocolVersionSetting::V3 => Self::V3,
        }
    }
}

/// Network settings for the iroh endpoint.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NetworkConfig {
    /// Custom relay URL (advanced; requires a restart to change).
    pub relay_url: Option<String>,
    /// Minimum relay protocol version. Defaults to v3; set `v2` only when a
    /// private relay has not been upgraded to iroh-relay 1.6.0 yet.
    #[serde(default)]
    pub min_relay_protocol_version: RelayProtocolVersionSetting,
    /// Outbound proxy for iroh relay/discovery traffic (HTTP CONNECT). Falls
    /// back to `ALL_PROXY`/`HTTP_PROXY`/`HTTPS_PROXY` env vars when unset.
    pub proxy: Option<String>,
}

/// Pairing-token and bind-connection settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BindConfig {
    /// Lifetime of a pairing token, in seconds.
    pub token_ttl_secs: u64,
    /// Failed bind attempts before the token is revoked.
    pub max_failed_attempts: u32,
    /// Maximum concurrent bind connections.
    pub max_concurrent_connections: usize,
    /// Fixed pairing token. When set, the daemon uses this value instead of a
    /// fresh random token, so the pairing link stays valid across restarts.
    ///
    /// It is a long-lived credential: keep the config file private and unset it
    /// when it is no longer needed.
    #[serde(default)]
    pub token: Option<String>,
    /// Default scope for pairing links this daemon mints: the ports a device
    /// may reach. Empty means every app. A per-link `raemote pair --ports` or
    /// `--all` overrides it for that link; setting it alongside a pinned
    /// `token` keeps that link's restriction across restarts.
    #[serde(default)]
    pub allow_ports: Vec<u16>,
    /// Whether an authorized device may mint one-time invitations that pair
    /// another device (device-to-device onboarding).
    #[serde(default = "default_true")]
    pub allow_invites: bool,
    /// Lifetime of a one-time invitation, in seconds.
    #[serde(default = "default_invite_ttl_secs")]
    pub invite_ttl_secs: u64,
    /// Maximum number of outstanding invitations at once.
    #[serde(default = "default_max_pending_invites")]
    pub max_pending_invites: usize,
}

fn default_true() -> bool {
    true
}

fn default_invite_ttl_secs() -> u64 {
    300
}

fn default_max_pending_invites() -> usize {
    3
}

impl Default for BindConfig {
    fn default() -> Self {
        Self {
            token_ttl_secs: 300,
            max_failed_attempts: 10,
            max_concurrent_connections: 50,
            token: None,
            allow_ports: Vec::new(),
            allow_invites: true,
            invite_ttl_secs: default_invite_ttl_secs(),
            max_pending_invites: default_max_pending_invites(),
        }
    }
}

impl BindConfig {
    /// The default scope for a pairing link this config mints: the configured
    /// `allow_ports` allowlist, or every app when it is empty.
    pub fn default_scope(&self) -> crate::auth::Scope {
        crate::auth::scope_from_ports(if self.allow_ports.is_empty() {
            None
        } else {
            Some(self.allow_ports.clone())
        })
    }

    /// The scope for one link, applying the CLI/API precedence:
    /// explicit `--ports`, then explicit `--all`, then `default_scope()`.
    pub fn link_scope(
        &self,
        allow_ports: Option<Vec<u16>>,
        full_access: bool,
    ) -> crate::auth::Scope {
        match (allow_ports, full_access) {
            (Some(ports), _) => crate::auth::scope_from_ports(Some(ports)),
            (None, true) => crate::auth::Scope::All,
            (None, false) => self.default_scope(),
        }
    }
}

/// HTTP serving limits.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServeConfig {
    /// Maximum concurrent streams per device.
    pub max_concurrent_streams: usize,
    /// Per-device rate limit.
    #[serde(default)]
    pub rate_limit: RateLimitConfig,
}

impl Default for ServeConfig {
    fn default() -> Self {
        Self {
            max_concurrent_streams: 100,
            rate_limit: RateLimitConfig::default(),
        }
    }
}

/// Leaky-bucket rate limit parameters, applied per device.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitConfig {
    /// Tokens added on each refill.
    pub refill: usize,
    /// Interval between refills, in milliseconds.
    pub interval_ms: u64,
    /// Maximum burst size.
    pub max: usize,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            refill: 100,
            interval_ms: 1000,
            max: 1000,
        }
    }
}

/// sshd-over-iroh forwarding settings.
///
/// SSH is opt-in: it requires `enabled` and a per-device SSH grant (set on a
/// pairing link or via `raemote devices access`). App port scopes and SSH are
/// separate grants and neither widens the other (see `docs/threat-model.md`).
/// These keys describe the *server-side* sshd; the client side is
/// `raemote ssh` / the iOS SSH Shell.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshdConfig {
    /// Whether paired devices may open an SSH session.
    #[serde(default)]
    pub enabled: bool,
    /// Loopback port of the machine's SSH server.
    #[serde(default = "default_sshd_port", alias = "ssh_port")]
    pub port: u16,
}

impl Default for SshdConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            port: default_sshd_port(),
        }
    }
}

fn default_sshd_port() -> u16 {
    22
}

/// Local web-app discovery settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryConfig {
    /// Whether discovery runs at all.
    pub enabled: bool,
    /// Seconds between scans.
    pub interval_secs: u64,
    /// Seconds before a known app is re-probed.
    pub recheck_secs: u64,
    /// Per-probe timeout, in milliseconds.
    pub probe_timeout_ms: u64,
    /// Maximum probes in flight at once.
    pub max_concurrent_probes: usize,
    /// Ignore listening ports below this value.
    pub min_port: u16,
    /// Probe candidates over HTTP.
    pub http_probe: bool,
    /// Probe candidates over HTTPS when HTTP did not identify an app.
    pub https_probe: bool,
    /// Only consider loopback/wildcard binds.
    pub loopback_only: bool,
    /// Also consider listening sockets whose owning process can't be read —
    /// another user's, or a root-owned system service such as the `nginx` in
    /// front of an app. The process name is unavailable then (the HTTP probe
    /// usually supplies the name instead), and every other filter still
    /// applies. Linux only: elsewhere the process list is already complete.
    #[serde(default = "default_true")]
    pub include_unattributed: bool,
    /// Ports to exclude, in addition to the built-in denylist.
    #[serde(default)]
    pub exclude_ports: Vec<u16>,
    /// Process names to exclude.
    #[serde(default)]
    pub exclude_processes: Vec<String>,
    /// Origins to hide, as `host:port` (for example `127.0.0.1:10808`). Use
    /// this to drop a false positive such as a local proxy.
    #[serde(default)]
    pub exclude_origins: Vec<String>,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_secs: 30,
            recheck_secs: 300,
            probe_timeout_ms: 400,
            max_concurrent_probes: 16,
            min_port: 1024,
            http_probe: true,
            https_probe: true,
            loopback_only: true,
            include_unattributed: true,
            exclude_ports: Vec::new(),
            exclude_processes: Vec::new(),
            exclude_origins: Vec::new(),
        }
    }
}

/// Logging settings.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LogConfig {
    /// Log level override (for example `info` or `debug`).
    pub level: Option<String>,
}

/// Endpoint self-healing settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchdogConfig {
    /// Rebuild the iroh endpoint when it wedges or loses its relay.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// "Dropping message for relay actor" warnings that mean the relay task
    /// has stalled (they arrive one per network report, ~20-25s apart).
    #[serde(default = "default_warn_threshold")]
    pub warn_threshold: u64,
    /// Rebuild after this long without any live relay connection; `0` disables
    /// that trigger (the stall detector stays on).
    #[serde(default = "default_offline_secs")]
    pub offline_secs: u64,
    /// Minimum time between rebuilds; doubles per consecutive rebuild.
    #[serde(default = "default_cooldown_secs")]
    pub cooldown_secs: u64,
    /// Cap for that backoff.
    #[serde(default = "default_max_cooldown_secs")]
    pub max_cooldown_secs: u64,
}

impl Default for WatchdogConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            warn_threshold: default_warn_threshold(),
            offline_secs: default_offline_secs(),
            cooldown_secs: default_cooldown_secs(),
            max_cooldown_secs: default_max_cooldown_secs(),
        }
    }
}

/// Push notification settings.
///
/// `server_token` is a server-scoped credential issued by the entitlement
/// service (or an operator during local development). It must never be logged
/// or included in `raemote config show` output.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushConfig {
    /// Whether outbound notifications are enabled.
    #[serde(default)]
    pub enabled: bool,
    /// Base URL of the Raemote push relay.
    #[serde(default)]
    pub relay_url: String,
    /// Server-scoped bearer token. Secret.
    #[serde(default)]
    pub server_token: String,
    /// Entitlement-service server id that owns `server_token`.
    #[serde(default)]
    pub server_id: String,
    /// Per-request relay timeout, in seconds.
    #[serde(default = "default_push_request_timeout_secs")]
    pub request_timeout_secs: u64,
    /// Development only: allow plain HTTP to an exact loopback host.
    #[serde(default)]
    pub allow_insecure_loopback: bool,
}

impl Default for PushConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            relay_url: String::new(),
            server_token: String::new(),
            server_id: String::new(),
            request_timeout_secs: default_push_request_timeout_secs(),
            allow_insecure_loopback: false,
        }
    }
}

fn default_push_request_timeout_secs() -> u64 {
    10
}

fn default_warn_threshold() -> u64 {
    3
}

fn default_offline_secs() -> u64 {
    900
}

fn default_cooldown_secs() -> u64 {
    300
}

fn default_max_cooldown_secs() -> u64 {
    1800
}

/// Local HTTP webhook settings.
///
/// The listener is off by default and binds loopback only. `token` is a shared
/// bearer secret; it must be at least 32 non-whitespace characters and is
/// redacted from `config show`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookConfig {
    /// Whether the local webhook listener is enabled (restart required).
    #[serde(default)]
    pub enabled: bool,
    /// Listen address (`host:port`). Defaults to loopback.
    #[serde(default = "default_webhook_bind")]
    pub bind: String,
    /// Bearer token required on every webhook request. Secret.
    #[serde(default)]
    pub token: String,
}

impl Default for WebhookConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind: default_webhook_bind(),
            token: String::new(),
        }
    }
}

fn default_webhook_bind() -> String {
    "127.0.0.1:7789".to_string()
}

/// Built-in alert settings (pushed through the push subsystem).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertsConfig {
    /// Whether built-in alerts run.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Filesystem path to watch for low disk space; defaults to the data dir.
    #[serde(default)]
    pub disk_path: Option<PathBuf>,
    /// Used-space percentage that triggers the disk alert.
    #[serde(default = "default_disk_percent")]
    pub disk_percent: u8,
    /// Named deadlines that produce ahead-of-time and overdue alerts.
    #[serde(default)]
    pub deadlines: Vec<DeadlineConfig>,
}

impl Default for AlertsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            disk_path: None,
            disk_percent: default_disk_percent(),
            deadlines: Vec::new(),
        }
    }
}

fn default_disk_percent() -> u8 {
    90
}

/// One named deadline alert.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadlineConfig {
    /// Display name, unique among deadlines.
    pub name: String,
    /// Due date as `YYYY-MM-DD` (UTC).
    pub date: String,
}

/// A manually configured app: `/app/{name}` proxies to a local port or URL.
///
/// `port` is the compact form (`http://127.0.0.1:{port}`). For reverse-proxy
/// vhosts or HTTPS origins, set `url` (e.g. `https://wiki.lan:8443`) and leave
/// `port` as 0; `insecure` skips certificate verification for a local
/// certificate.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppConfig {
    /// URL-safe name.
    pub name: String,
    /// Loopback port the app listens on (0 when `url` is set).
    #[serde(default)]
    pub port: u16,
    /// Optional origin URL (`http://host:port` or `https://host:port`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Skip TLS certificate verification for a local HTTPS origin.
    #[serde(default, skip_serializing_if = "is_false")]
    pub insecure: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl AppConfig {
    /// Build an app from the compact port form.
    pub fn from_port(name: impl Into<String>, port: u16) -> Self {
        Self {
            name: name.into(),
            port,
            url: None,
            insecure: false,
        }
    }

    /// Resolve this entry to a proxy origin.
    pub fn origin(&self) -> Result<crate::discovery::model::Origin> {
        match &self.url {
            Some(url) => crate::discovery::model::Origin::parse_url(url, self.insecure),
            None => {
                if self.port == 0 {
                    anyhow::bail!("app '{}' has neither a port nor a url", self.name);
                }
                Ok(crate::discovery::model::Origin::http(
                    "127.0.0.1",
                    self.port,
                ))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Path resolution
// ---------------------------------------------------------------------------

/// The config file path: `<config_dir>/config.toml`, or `~/.raemote/config.toml`
/// when no directory is given.
pub fn config_path(config_dir: Option<&Path>) -> Result<PathBuf> {
    let base = match config_dir {
        Some(dir) => dir.to_path_buf(),
        None => crate::identity::data_dir()?,
    };
    Ok(base.join("config.toml"))
}

/// Ensure the data directory exists and return it.
pub fn ensure_config_dir() -> Result<PathBuf> {
    let dir = crate::identity::ensure_data_dir()?;
    Ok(dir)
}

// ---------------------------------------------------------------------------
// Load / Save
// ---------------------------------------------------------------------------

/// Serialize `config` to `path` atomically (temp file + rename, mode `0600`).
pub fn save(config: &Config, path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
        crate::identity::restrict(parent, 0o700);
    }
    let content = toml::to_string_pretty(config).context("failed to serialize config")?;
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, &content).with_context(|| format!("failed to write {}", tmp.display()))?;
    crate::identity::restrict(&tmp, 0o600);
    std::fs::rename(&tmp, path)
        .with_context(|| format!("failed to rename {} -> {}", tmp.display(), path.display()))?;
    Ok(())
}

/// Load the config at `path`, applying `RAEMOTE_*` overrides. A missing file
/// yields [`Config::default`].
pub fn load(path: &Path) -> Result<Config> {
    if !path.exists() {
        return Ok(Config::default());
    }
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    let mut config: Config =
        toml::from_str(&content).with_context(|| format!("failed to parse {}", path.display()))?;
    env_override(&mut config)?;
    Ok(config)
}

/// Reload config from disk, preserving the original `loaded_from` path.
pub fn reload(path: &Path) -> Result<Config> {
    let mut config = load(path)?;
    config.identity.key_path = None; // ensure loaded_from stays consistent
    Ok(config)
}

/// Load config for the CLI: from disk + env overrides, or generate a default.
pub fn load_or_init(path: &Path) -> Result<Config> {
    if path.exists() {
        load(path)
    } else {
        Ok(Config::default())
    }
}

// ---------------------------------------------------------------------------
// Env overrides
// ---------------------------------------------------------------------------

fn env_override(config: &mut Config) -> Result<()> {
    override_from_env(&mut config.bind.token_ttl_secs, "RAEMOTE_BIND_TTL_SECS");
    if let Ok(token) = std::env::var("RAEMOTE_BIND_TOKEN")
        && !token.trim().is_empty()
    {
        config.bind.token = Some(token);
    }
    override_from_env(
        &mut config.bind.max_failed_attempts,
        "RAEMOTE_BIND_MAX_ATTEMPTS",
    );
    override_from_env(
        &mut config.bind.max_concurrent_connections,
        "RAEMOTE_MAX_BIND_CONNECTIONS",
    );
    override_from_env(&mut config.bind.allow_invites, "RAEMOTE_BIND_ALLOW_INVITES");
    override_from_env(
        &mut config.bind.invite_ttl_secs,
        "RAEMOTE_BIND_INVITE_TTL_SECS",
    );
    override_from_env(
        &mut config.bind.max_pending_invites,
        "RAEMOTE_BIND_MAX_INVITES",
    );
    // Strict on purpose: this value decides what every pairing link grants,
    // so a typo must fail loudly — never parse to "no restriction" silently.
    // An empty value is treated as unset (same convention as RAEMOTE_BIND_TOKEN).
    if let Ok(ports) = std::env::var("RAEMOTE_BIND_ALLOW_PORTS")
        && !ports.trim().is_empty()
    {
        let mut parsed = Vec::with_capacity(ports.split(',').count());
        for entry in ports.split(',') {
            let entry = entry.trim();
            let port = entry
                .parse::<u16>()
                .with_context(|| format!("invalid port {entry:?} in RAEMOTE_BIND_ALLOW_PORTS"))?;
            parsed.push(port);
        }
        config.bind.allow_ports = parsed;
    }
    override_from_env(
        &mut config.network.min_relay_protocol_version,
        "RAEMOTE_NETWORK_MIN_RELAY_PROTOCOL_VERSION",
    );
    override_from_env(
        &mut config.serve.max_concurrent_streams,
        "RAEMOTE_MAX_CONCURRENT_STREAMS",
    );
    override_from_env(
        &mut config.serve.rate_limit.refill,
        "RAEMOTE_RATE_LIMIT_REFILL",
    );
    override_from_env(
        &mut config.serve.rate_limit.interval_ms,
        "RAEMOTE_RATE_LIMIT_INTERVAL_MS",
    );
    override_from_env(&mut config.serve.rate_limit.max, "RAEMOTE_RATE_LIMIT_MAX");
    override_from_env(&mut config.sshd.enabled, "RAEMOTE_SSHD_ENABLED");
    override_from_env(&mut config.sshd.port, "RAEMOTE_SSHD_PORT");
    override_from_env(&mut config.discovery.enabled, "RAEMOTE_DISCOVERY_ENABLED");
    override_from_env(
        &mut config.discovery.interval_secs,
        "RAEMOTE_DISCOVERY_INTERVAL_SECS",
    );
    override_from_env(
        &mut config.discovery.probe_timeout_ms,
        "RAEMOTE_DISCOVERY_PROBE_TIMEOUT_MS",
    );
    override_from_env(
        &mut config.discovery.max_concurrent_probes,
        "RAEMOTE_DISCOVERY_MAX_CONCURRENT_PROBES",
    );
    override_from_env(
        &mut config.discovery.http_probe,
        "RAEMOTE_DISCOVERY_HTTP_PROBE",
    );
    override_from_env(
        &mut config.discovery.https_probe,
        "RAEMOTE_DISCOVERY_HTTPS_PROBE",
    );
    override_from_env(&mut config.watchdog.enabled, "RAEMOTE_WATCHDOG_ENABLED");
    override_from_env(
        &mut config.watchdog.warn_threshold,
        "RAEMOTE_WATCHDOG_WARN_THRESHOLD",
    );
    override_from_env(
        &mut config.watchdog.offline_secs,
        "RAEMOTE_WATCHDOG_OFFLINE_SECS",
    );
    override_from_env(
        &mut config.watchdog.cooldown_secs,
        "RAEMOTE_WATCHDOG_COOLDOWN_SECS",
    );
    override_from_env(
        &mut config.watchdog.max_cooldown_secs,
        "RAEMOTE_WATCHDOG_MAX_COOLDOWN_SECS",
    );
    override_from_env(&mut config.push.enabled, "RAEMOTE_PUSH_ENABLED");
    if let Ok(value) = std::env::var("RAEMOTE_PUSH_RELAY_URL") {
        config.push.relay_url = value;
    }
    if let Ok(value) = std::env::var("RAEMOTE_PUSH_SERVER_TOKEN") {
        config.push.server_token = value;
    }
    if let Ok(value) = std::env::var("RAEMOTE_PUSH_SERVER_ID") {
        config.push.server_id = value;
    }
    override_from_env(
        &mut config.push.request_timeout_secs,
        "RAEMOTE_PUSH_TIMEOUT_SECS",
    );
    override_from_env(
        &mut config.push.allow_insecure_loopback,
        "RAEMOTE_PUSH_ALLOW_INSECURE_LOOPBACK",
    );
    override_from_env(&mut config.webhook.enabled, "RAEMOTE_WEBHOOK_ENABLED");
    if let Ok(value) = std::env::var("RAEMOTE_WEBHOOK_BIND") {
        config.webhook.bind = value;
    }
    if let Ok(value) = std::env::var("RAEMOTE_WEBHOOK_TOKEN") {
        config.webhook.token = value;
    }
    override_from_env(&mut config.alerts.enabled, "RAEMOTE_ALERTS_ENABLED");
    if let Ok(value) = std::env::var("RAEMOTE_ALERTS_DISK_PATH") {
        config.alerts.disk_path = (!value.trim().is_empty()).then(|| PathBuf::from(value));
    }
    override_from_env(
        &mut config.alerts.disk_percent,
        "RAEMOTE_ALERTS_DISK_PERCENT",
    );
    // RUST_LOG is handled by tracing-subscriber EnvFilter, not stored in config.
    Ok(())
}

/// Apply an environment override if the variable is set and parses.
fn override_from_env<T: std::str::FromStr>(val: &mut T, key: &str) {
    if let Some(parsed) = std::env::var(key).ok().and_then(|s| s.parse::<T>().ok()) {
        *val = parsed;
    }
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

/// Validate the config, returning an error that lists every problem found.
pub fn validate(config: &Config) -> Result<()> {
    let mut errors = Vec::new();

    if config.bind.token_ttl_secs == 0 {
        errors.push("bind.token_ttl_secs must be > 0".into());
    }
    if let Some(token) = &config.bind.token
        && token.trim().len() < 16
    {
        errors.push("bind.token must be at least 16 characters".into());
    }
    for port in &config.bind.allow_ports {
        if *port == 0 {
            errors.push("bind.allow_ports entries must be > 0".into());
        }
    }
    if config.bind.max_failed_attempts == 0 {
        errors.push("bind.max_failed_attempts must be > 0".into());
    }
    if config.bind.max_concurrent_connections == 0 {
        errors.push("bind.max_concurrent_connections must be > 0".into());
    }
    if config.bind.invite_ttl_secs == 0 {
        errors.push("bind.invite_ttl_secs must be > 0".into());
    }
    if config.bind.max_pending_invites == 0 {
        errors.push("bind.max_pending_invites must be > 0".into());
    }
    if config.serve.max_concurrent_streams == 0 {
        errors.push("serve.max_concurrent_streams must be > 0".into());
    }
    if config.serve.rate_limit.refill == 0 {
        errors.push("serve.rate_limit.refill must be > 0".into());
    }
    if config.serve.rate_limit.interval_ms == 0 {
        errors.push("serve.rate_limit.interval_ms must be > 0".into());
    }
    if config.serve.rate_limit.max == 0 {
        errors.push("serve.rate_limit.max must be > 0".into());
    }
    if config.sshd.port == 0 {
        errors.push("sshd.port must be > 0".into());
    }
    if config.discovery.interval_secs == 0 {
        errors.push("discovery.interval_secs must be > 0".into());
    }
    if config.discovery.recheck_secs == 0 {
        errors.push("discovery.recheck_secs must be > 0".into());
    }
    if config.discovery.probe_timeout_ms == 0 {
        errors.push("discovery.probe_timeout_ms must be > 0".into());
    }
    if config.discovery.max_concurrent_probes == 0 {
        errors.push("discovery.max_concurrent_probes must be > 0".into());
    }
    if config.watchdog.warn_threshold == 0 {
        errors.push("watchdog.warn_threshold must be > 0".into());
    }
    if config.watchdog.cooldown_secs == 0 {
        errors.push("watchdog.cooldown_secs must be > 0".into());
    }
    if config.watchdog.max_cooldown_secs < config.watchdog.cooldown_secs {
        errors.push("watchdog.max_cooldown_secs must be >= watchdog.cooldown_secs".into());
    }
    if config.push.request_timeout_secs == 0 {
        errors.push("push.request_timeout_secs must be > 0".into());
    }
    if config.push.enabled {
        if config.push.relay_url.trim().is_empty() {
            errors.push("push.relay_url is required when push.enabled is true".into());
        }
        if config.push.server_token.trim().is_empty() {
            errors.push("push.server_token is required when push.enabled is true".into());
        }
        if let Err(err) = crate::push::client::validate_relay_url(
            &config.push.relay_url,
            config.push.allow_insecure_loopback,
        ) {
            errors.push(format!("push.relay_url: {err}"));
        }
    }
    if !config.push.server_token.is_empty() {
        if config
            .push
            .server_token
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
        {
            errors
                .push("push.server_token must not contain whitespace or control characters".into());
        }
        if config.push.server_token.len() < 16 && !config.push.allow_insecure_loopback {
            errors.push(
                "push.server_token must be at least 16 characters (short tokens are allowed only with push.allow_insecure_loopback)"
                    .into(),
            );
        }
    }

    if !config.webhook.token.is_empty() {
        if config
            .webhook
            .token
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
        {
            errors.push("webhook.token must not contain whitespace or control characters".into());
        }
        if config.webhook.token.len() < 32 {
            errors.push("webhook.token must be at least 32 characters".into());
        }
    }
    if config.webhook.bind.parse::<std::net::SocketAddr>().is_err() {
        errors.push("webhook.bind must be an IP:port address".into());
    }
    if config.webhook.enabled && config.webhook.token.is_empty() {
        errors.push("webhook.token is required when webhook.enabled is true".into());
    }
    if config.alerts.disk_percent == 0 || config.alerts.disk_percent > 100 {
        errors.push("alerts.disk_percent must be between 1 and 100".into());
    }
    let mut deadline_names = std::collections::HashSet::new();
    for deadline in &config.alerts.deadlines {
        if deadline.name.trim().is_empty() || deadline.name.len() > 64 {
            errors.push("alerts deadline name must be 1-64 characters".into());
        }
        if !deadline_names.insert(deadline.name.as_str()) {
            errors.push(format!("duplicate deadline name: {}", deadline.name));
        }
        if let Err(err) = crate::alerts::parse_date(&deadline.date) {
            errors.push(format!("deadline '{}': {err}", deadline.name));
        }
    }

    let mut names = std::collections::HashSet::new();
    for app in &config.apps {
        if !names.insert(&app.name) {
            errors.push(format!("duplicate app name: {}", app.name));
        }
        if app.url.is_none() && app.port == 0 {
            errors.push(format!("app '{}' port must be > 0", app.name));
        }
        if let Err(err) = app.origin() {
            errors.push(format!("app '{}': {err}", app.name));
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(anyhow::anyhow!(
            "config validation failed:\n  {}",
            errors.join("\n  ")
        ))
    }
}

// ---------------------------------------------------------------------------
// TOML templates (for CLI init)
// ---------------------------------------------------------------------------

/// A commented default configuration file, used by `raemote config init`.
pub fn default_toml() -> &'static str {
    r#"# raemote server configuration
# See https://github.com/raemote/raemote_cli for documentation.

# Name this server shows to your paired phones (defaults to the hostname).
# name = "my-server"

[identity]
# key_path = "~/.raemote/secret.key"

[network]
# relay_url = ""
# proxy = "http://127.0.0.1:10808"   # outbound HTTP CONNECT proxy; falls back to ALL_PROXY/HTTP(S)_PROXY
# Require iroh relay protocol v3 (binds the handshake to the relay URL).
# Set "v2" only for a private relay older than iroh-relay 1.6.0.
# min_relay_protocol_version = "v3"

[bind]
token_ttl_secs = 300
max_failed_attempts = 10
max_concurrent_connections = 50
# Allow an already-paired device to invite another device (one-time link).
allow_invites = true
# Lifetime of a one-time invitation, and how many can be outstanding.
invite_ttl_secs = 300
max_pending_invites = 3
# Fixed pairing token (optional). When set, the pairing link is stable across
# restarts and lives as long as token_ttl_secs. Treat it as a long-lived secret.
# token = "0123456789abcdef... (64+ random hex chars)"
# token_ttl_secs = 3153600000   # ~100 years (clamped) for an effectively permanent link
# Default access for pairing links this daemon mints (empty = all apps).
# `raemote pair --ports` / `--all` overrides it per link; set it alongside a
# pinned `token` so that link keeps its restriction across restarts.
# allow_ports = [3000, 8080]

[serve]
max_concurrent_streams = 100

[serve.rate_limit]
refill = 100
interval_ms = 1000
max = 1000

[sshd]
# Off by default. SSH access is granted per paired device (`raemote pair --ssh`,
# `raemote devices access <id> --ssh` / `--no-ssh`). Set port if sshd listens
# elsewhere.
enabled = false
port = 22

[discovery]
enabled = true
interval_secs = 30
recheck_secs = 300
probe_timeout_ms = 400
max_concurrent_probes = 16
min_port = 1024
http_probe = true
https_probe = true
loopback_only = true
# Also pick up listeners owned by another user (e.g. a root-owned nginx).
include_unattributed = true
exclude_ports = []
exclude_processes = []
exclude_origins = []

[log]
# level = "info"

[watchdog]
# Rebuild the iroh endpoint in place when its relay task stalls (the log line
# "dropping message for relay actor, channel is full") or it loses every relay
# for offline_secs. The node id, pairing token, paired devices and catalog all
# survive a rebuild; connected devices are never interrupted (the rebuild waits
# until they leave).
enabled = true
# Stall warnings that mean the relay task wedged (one per network report).
warn_threshold = 3
# Rebuild after this many seconds with no relay connection; 0 disables it.
offline_secs = 900
# Minimum gap between rebuilds, doubling each time up to max_cooldown_secs.
cooldown_secs = 300
max_cooldown_secs = 1800

[push]
# Send notifications through the Raemote push relay (APNs on iOS).
# `server_token` is a secret issued by the entitlement service; `config show`
# redacts it. For local development only, plain HTTP to 127.0.0.1/localhost/::1
# is accepted when allow_insecure_loopback is true.
enabled = false
relay_url = ""
server_token = ""
server_id = ""
request_timeout_secs = 10
allow_insecure_loopback = false

[webhook]
# Local HTTP endpoint for scripted notifications (POST /v1/notify with
# `Authorization: Bearer <token>`). Loopback only by default; prefer the
# webhook bridge over port-forwarding. `token` is a secret (`config show`
# redacts it); use `raemote webhook enable` to generate one.
enabled = false
bind = "127.0.0.1:7789"
token = ""

[alerts]
# Built-in alerts pushed to paired phones (requires push.enabled + a paired
# phone with push registered). Deadlines are added with
# `raemote alerts deadline add <name> --date YYYY-MM-DD`.
enabled = true
disk_percent = 90
# disk_path = "/"

# [[alerts.deadlines]]
# name = "Backup"
# date = "2027-01-01"

# [[apps]]
# name = "my_app"
# port = 3000
# Or a reverse-proxy vhost / HTTPS origin (`port` may be omitted):
# name = "wiki"
# url = "https://wiki.lan:8443"
# insecure = true   # local/self-signed certificate
"#
}

/// A display-only copy with secret config values redacted.
///
/// `raemote config show` must never print `push.server_token`. Keep this
/// function as the single place that decides which values are secret.
pub fn redacted(config: &Config) -> Config {
    let mut copy = config.clone();
    if !copy.push.server_token.is_empty() {
        copy.push.server_token = "<redacted>".to_string();
    }
    if !copy.webhook.token.is_empty() {
        copy.webhook.token = "<redacted>".to_string();
    }
    copy
}

/// How a secret config value should be displayed (`set` or `unset`).
pub fn secret_state(value: &str) -> &'static str {
    if value.is_empty() { "unset" } else { "set" }
}

/// The name this server presents to paired devices.
///
/// A configured `name` wins; otherwise the machine hostname; otherwise
/// `raemote-server`.
pub fn server_name(cfg: &Config) -> String {
    if let Some(name) = cfg.name.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
        return name.to_string();
    }
    hostname().unwrap_or_else(|| "raemote-server".to_string())
}

/// The machine hostname, or `None` if it cannot be determined.
fn hostname() -> Option<String> {
    #[cfg(unix)]
    {
        let mut buf = [0u8; 256];
        // SAFETY: `buf` is valid and writable for `buf.len()` bytes.
        let rc = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
        if rc != 0 {
            return None;
        }
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        let name = String::from_utf8_lossy(&buf[..end]).trim().to_string();
        if name.is_empty() {
            return None;
        }
        // Drop a trailing `.local` for a friendlier default.
        Some(name.strip_suffix(".local").unwrap_or(&name).to_string())
    }
    #[cfg(not(unix))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serializes tests that mutate process-global environment variables, which
    /// otherwise race when the test harness runs them in parallel.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn env_guard() -> std::sync::MutexGuard<'static, ()> {
        ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    #[test]
    fn default_config_valid() {
        let config = Config::default();
        assert_eq!(
            config.network.min_relay_protocol_version,
            RelayProtocolVersionSetting::V3
        );
        validate(&config).unwrap();
    }

    #[test]
    fn relay_protocol_version_parses_and_serializes() {
        let config: Config =
            toml::from_str("[network]\nmin_relay_protocol_version = \"v2\"\n").unwrap();
        assert_eq!(
            config.network.min_relay_protocol_version,
            RelayProtocolVersionSetting::V2
        );
        assert_eq!(config.network.min_relay_protocol_version.to_string(), "v2");
        assert_eq!("3".parse(), Ok(RelayProtocolVersionSetting::V3));
        assert!("v4".parse::<RelayProtocolVersionSetting>().is_err());
    }

    #[test]
    fn relay_protocol_version_env_override() {
        let _guard = env_guard();
        // SAFETY: guarded by ENV_LOCK, no concurrent env access
        unsafe {
            std::env::set_var("RAEMOTE_NETWORK_MIN_RELAY_PROTOCOL_VERSION", "v2");
        }
        let mut config = Config::default();
        env_override(&mut config).unwrap();
        assert_eq!(
            config.network.min_relay_protocol_version,
            RelayProtocolVersionSetting::V2
        );
        // SAFETY: guarded by ENV_LOCK, no concurrent env access
        unsafe {
            std::env::remove_var("RAEMOTE_NETWORK_MIN_RELAY_PROTOCOL_VERSION");
        }
    }

    #[test]
    fn env_override_applied() {
        let _guard = env_guard();
        // SAFETY: guarded by ENV_LOCK, no concurrent env access
        unsafe {
            std::env::set_var("RAEMOTE_BIND_TTL_SECS", "123");
        }
        let mut config = Config::default();
        env_override(&mut config).unwrap();
        assert_eq!(config.bind.token_ttl_secs, 123);
        // SAFETY: single-threaded test, no concurrent env access
        unsafe {
            std::env::remove_var("RAEMOTE_BIND_TTL_SECS");
        }
    }

    #[test]
    fn ssh_defaults_off_and_env_can_enable_it() {
        let _guard = env_guard();
        let config = Config::default();
        assert!(!config.sshd.enabled);
        assert_eq!(config.sshd.port, 22);
        // SAFETY: guarded by ENV_LOCK, no concurrent env access
        unsafe {
            std::env::set_var("RAEMOTE_SSHD_ENABLED", "true");
            std::env::set_var("RAEMOTE_SSHD_PORT", "2222");
        }
        let mut config = Config::default();
        env_override(&mut config).unwrap();
        assert!(config.sshd.enabled);
        assert_eq!(config.sshd.port, 2222);
        // SAFETY: single-threaded test, no concurrent env access
        unsafe {
            std::env::remove_var("RAEMOTE_SSHD_ENABLED");
            std::env::remove_var("RAEMOTE_SSHD_PORT");
        }
    }

    #[test]
    fn legacy_ssh_config_keys_are_accepted() {
        // Older releases used `[ssh] enabled / ssh_port`; keep reading them so
        // an upgrade doesn't silently turn a running sshd off.
        let config: Config = toml::from_str("[ssh]\nenabled = true\nssh_port = 2222\n").unwrap();
        assert!(config.sshd.enabled);
        assert_eq!(config.sshd.port, 2222);
    }

    #[test]
    fn env_override_invalid_ignored() {
        let _guard = env_guard();
        // SAFETY: guarded by ENV_LOCK, no concurrent env access
        unsafe {
            std::env::set_var("RAEMOTE_BIND_TTL_SECS", "not_a_number");
        }
        let mut config = Config::default();
        env_override(&mut config).unwrap();
        assert_eq!(config.bind.token_ttl_secs, 300);
        // SAFETY: single-threaded test, no concurrent env access
        unsafe {
            std::env::remove_var("RAEMOTE_BIND_TTL_SECS");
        }
    }

    #[test]
    fn allow_ports_env_parses_comma_list() {
        let _guard = env_guard();
        // SAFETY: guarded by ENV_LOCK, no concurrent env access
        unsafe {
            std::env::set_var("RAEMOTE_BIND_ALLOW_PORTS", "3000, 8080");
        }
        let mut config = Config::default();
        env_override(&mut config).unwrap();
        assert_eq!(config.bind.allow_ports, vec![3000, 8080]);
        // SAFETY: single-threaded test, no concurrent env access
        unsafe {
            std::env::remove_var("RAEMOTE_BIND_ALLOW_PORTS");
        }
    }

    #[test]
    fn allow_ports_env_rejects_a_bad_port_instead_of_failing_open() {
        let _guard = env_guard();
        // SAFETY: guarded by ENV_LOCK, no concurrent env access
        unsafe {
            std::env::set_var("RAEMOTE_BIND_ALLOW_PORTS", "3000,not-a-port");
        }
        let mut config = Config::default();
        config.bind.allow_ports = vec![3000];
        let err = env_override(&mut config).unwrap_err();
        assert!(err.to_string().contains("RAEMOTE_BIND_ALLOW_PORTS"));
        // The configured restriction is left untouched; only a valid env
        // value replaces it (the error stops startup loudly either way).
        assert_eq!(config.bind.allow_ports, vec![3000]);
        // SAFETY: single-threaded test, no concurrent env access
        unsafe {
            std::env::remove_var("RAEMOTE_BIND_ALLOW_PORTS");
        }
    }

    #[test]
    fn roundtrip_toml() {
        let original = Config::default();
        let toml_str = toml::to_string_pretty(&original).unwrap();
        let parsed: Config = toml::from_str(&toml_str).unwrap();
        assert_eq!(original.bind.token_ttl_secs, parsed.bind.token_ttl_secs);
        assert_eq!(
            original.serve.max_concurrent_streams,
            parsed.serve.max_concurrent_streams
        );
    }

    #[test]
    fn save_and_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let config = Config::default();
        save(&config, &path).unwrap();
        let loaded = load(&path).unwrap();
        assert_eq!(config.bind.token_ttl_secs, loaded.bind.token_ttl_secs);
    }

    #[test]
    fn load_missing_returns_default() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nonexistent.toml");
        let config = load(&path).unwrap();
        assert_eq!(config.bind.token_ttl_secs, 300);
    }

    #[test]
    fn validation_rejects_zero_ttl() {
        let mut config = Config::default();
        config.bind.token_ttl_secs = 0;
        assert!(validate(&config).is_err());
    }

    #[test]
    fn webhook_and_alerts_config_validate_and_redact() {
        let mut config = Config::default();
        config.webhook.enabled = true;
        config.webhook.bind = "127.0.0.1:7789".into();
        config.webhook.token = "short".into();
        assert!(validate(&config).is_err());
        config.webhook.token = "0123456789abcdef0123456789abcdef".into();
        config.alerts.deadlines.push(DeadlineConfig {
            name: "Backup".into(),
            date: "2027-01-01".into(),
        });
        validate(&config).unwrap();
        let shown = redacted(&config);
        assert_eq!(shown.webhook.token, "<redacted>");
        assert_eq!(config.get_key("webhook.token").as_deref(), Some("set"));
        assert_eq!(
            config.get_key("webhook.bind").as_deref(),
            Some("127.0.0.1:7789")
        );
        assert_eq!(config.get_key("alerts.disk_percent").as_deref(), Some("90"));
        config.alerts.deadlines.push(DeadlineConfig {
            name: "Bad".into(),
            date: "2023-02-29".into(),
        });
        assert!(validate(&config).is_err());
        config.alerts.deadlines.pop();
        config.alerts.deadlines.push(DeadlineConfig {
            name: "Backup".into(),
            date: "2027-02-01".into(),
        });
        assert!(validate(&config).is_err());
    }

    #[test]
    fn webhook_restart_required_fields() {
        let a = Config::default();
        let mut b = a.clone();
        b.webhook.enabled = true;
        b.webhook.bind = "0.0.0.0:7789".into();
        let fields = a.restart_required_fields(&b);
        assert!(fields.contains(&"webhook.enabled"));
        assert!(fields.contains(&"webhook.bind"));
        b.webhook.enabled = a.webhook.enabled;
        b.webhook.bind = a.webhook.bind.clone();
        b.webhook.token = "0123456789abcdef0123456789abcdef".into();
        assert!(a.restart_required_fields(&b).is_empty());
    }

    #[test]
    fn validation_rejects_duplicate_app_names() {
        let mut config = Config::default();
        config.apps.push(AppConfig::from_port("a", 1000));
        config.apps.push(AppConfig::from_port("a", 2000));
        assert!(validate(&config).is_err());
    }

    #[test]
    fn validation_accepts_config_with_apps() {
        let mut config = Config::default();
        config.apps.push(AppConfig::from_port("web", 3000));
        config.apps.push(AppConfig::from_port("api", 8080));
        validate(&config).unwrap();
    }

    #[test]
    fn validation_accepts_url_apps_and_rejects_paths() {
        let mut config = Config::default();
        config.apps.push(AppConfig {
            name: "wiki".into(),
            port: 0,
            url: Some("https://wiki.lan:8443".into()),
            insecure: true,
        });
        validate(&config).unwrap();
        config.apps[0].url = Some("https://wiki.lan:8443/path".into());
        assert!(validate(&config).is_err());
    }

    #[test]
    fn default_toml_is_parseable() {
        let toml_str = default_toml();
        let config: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(config.bind.token_ttl_secs, 300);
    }

    #[test]
    fn server_name_prefers_config_then_falls_back() {
        let cfg = Config {
            name: Some("  My Server  ".to_string()),
            ..Default::default()
        };
        assert_eq!(server_name(&cfg), "My Server");

        // Blank config values fall back to a non-empty resolved name.
        let blank = Config {
            name: Some("   ".to_string()),
            ..Default::default()
        };
        assert!(!server_name(&blank).trim().is_empty());
    }

    #[test]
    fn bind_token_env_override() {
        let _guard = env_guard();
        // SAFETY: guarded by ENV_LOCK, no concurrent env access
        unsafe {
            std::env::set_var("RAEMOTE_BIND_TOKEN", "0123456789abcdef");
        }
        let mut config = Config::default();
        env_override(&mut config).unwrap();
        assert_eq!(config.bind.token.as_deref(), Some("0123456789abcdef"));
        // SAFETY: single-threaded test, no concurrent env access
        unsafe {
            std::env::remove_var("RAEMOTE_BIND_TOKEN");
        }
    }

    #[test]
    fn validation_rejects_short_fixed_token() {
        let mut config = Config::default();
        config.bind.token = Some("short".into());
        assert!(validate(&config).is_err());
    }

    #[test]
    fn validation_accepts_long_fixed_token() {
        let mut config = Config::default();
        config.bind.token = Some("0123456789abcdef0123456789abcdef".into());
        validate(&config).unwrap();
    }

    #[test]
    fn discovery_defaults() {
        let config = Config::default();
        assert!(config.discovery.enabled);
        assert_eq!(config.discovery.interval_secs, 30);
        assert_eq!(config.discovery.recheck_secs, 300);
        assert_eq!(config.discovery.probe_timeout_ms, 400);
        assert_eq!(config.discovery.max_concurrent_probes, 16);
        assert_eq!(config.discovery.min_port, 1024);
        assert!(config.discovery.loopback_only);
        assert!(config.discovery.https_probe);
        assert!(config.discovery.exclude_ports.is_empty());
    }

    #[test]
    fn discovery_env_override() {
        let _guard = env_guard();
        // SAFETY: guarded by ENV_LOCK, no concurrent env access
        unsafe {
            std::env::set_var("RAEMOTE_DISCOVERY_ENABLED", "false");
            std::env::set_var("RAEMOTE_DISCOVERY_INTERVAL_SECS", "45");
        }
        let mut config = Config::default();
        env_override(&mut config).unwrap();
        assert!(!config.discovery.enabled);
        assert_eq!(config.discovery.interval_secs, 45);
        // SAFETY: single-threaded test, no concurrent env access
        unsafe {
            std::env::remove_var("RAEMOTE_DISCOVERY_ENABLED");
            std::env::remove_var("RAEMOTE_DISCOVERY_INTERVAL_SECS");
        }
    }

    #[test]
    fn validation_rejects_zero_discovery_interval() {
        let mut config = Config::default();
        config.discovery.interval_secs = 0;
        assert!(validate(&config).is_err());
    }

    #[test]
    fn push_validation_accepts_https_and_rejects_plain_lan_http() {
        let mut config = Config::default();
        config.push.enabled = true;
        config.push.relay_url = "https://push.example.com".into();
        config.push.server_token = "0123456789abcdef".into();
        config.push.server_id = "22222222-2222-4222-8222-222222222222".into();
        validate(&config).unwrap();

        config.push.relay_url = "http://192.168.1.2:8787".into();
        assert!(validate(&config).is_err());

        config.push.relay_url = "http://127.0.0.1:8787".into();
        config.push.allow_insecure_loopback = true;
        config.push.server_token = "dev-token".into();
        validate(&config).unwrap();
    }

    #[test]
    fn push_secret_is_redacted_for_display_only() {
        let mut config = Config::default();
        config.push.server_token = "super-secret-token".into();
        let shown = redacted(&config);
        assert_eq!(shown.push.server_token, "<redacted>");
        assert_eq!(config.push.server_token, "super-secret-token");
        assert_eq!(secret_state(""), "unset");
        assert_eq!(secret_state("set"), "set");
    }

    #[test]
    fn config_key_table_is_unique_and_every_key_reads_back() {
        let mut seen = std::collections::HashSet::new();
        let config = Config::default();
        for entry in CONFIG_KEYS {
            assert!(
                seen.insert(entry.name),
                "duplicate config key {}",
                entry.name
            );
            assert!(
                config.get_key(entry.name).is_some(),
                "listed key {} is not gettable",
                entry.name
            );
        }
        assert_eq!(config.get_key("no.such.key"), None);
    }

    #[test]
    fn config_set_roundtrips_each_kind_of_value() {
        let mut config = Config::default();
        config.set_key("name", "  My Server  ").unwrap();
        assert_eq!(config.get_key("name").as_deref(), Some("  My Server  "));
        config.set_key("name", "   ").unwrap();
        assert_eq!(config.name, None);

        config.set_key("bind.allow_ports", "3000, 8080").unwrap();
        assert_eq!(config.bind.allow_ports, vec![3000, 8080]);
        assert_eq!(
            config.get_key("bind.allow_ports").as_deref(),
            Some("3000,8080")
        );
        config.set_key("bind.allow_ports", "").unwrap();
        assert!(config.bind.allow_ports.is_empty());

        config
            .set_key("network.min_relay_protocol_version", "v2")
            .unwrap();
        assert_eq!(
            config.network.min_relay_protocol_version,
            RelayProtocolVersionSetting::V2
        );
        assert_eq!(
            config
                .get_key("network.min_relay_protocol_version")
                .as_deref(),
            Some("v2")
        );

        config
            .set_key("push.relay_url", "https://push.example.com")
            .unwrap();
        assert_eq!(
            config.get_key("push.relay_url").as_deref(),
            Some("https://push.example.com")
        );
        config
            .set_key("push.server_token", "super-secret-token")
            .unwrap();
        assert_eq!(config.get_key("push.server_token").as_deref(), Some("set"));
        config.set_key("push.server_token", "").unwrap();
        assert_eq!(
            config.get_key("push.server_token").as_deref(),
            Some("unset")
        );

        config
            .set_key("network.proxy", "http://127.0.0.1:10808")
            .unwrap();
        assert_eq!(
            config.get_key("network.proxy").as_deref(),
            Some("http://127.0.0.1:10808")
        );
        config.set_key("network.proxy", "").unwrap();
        assert_eq!(config.network.proxy, None);
    }

    #[test]
    fn config_set_rejects_unknown_keys_and_bad_values() {
        let mut config = Config::default();
        let err = config.set_key("no.such.key", "1").unwrap_err().to_string();
        assert!(err.contains("unknown key"), "{err}");
        assert!(config.set_key("bind.token_ttl_secs", "soon").is_err());
        assert!(config.set_key("bind.allow_ports", "3000,nope").is_err());
    }

    #[test]
    fn bind_link_scope_prefers_explicit_ports_then_all_then_default() {
        let mut bind = BindConfig::default();
        assert_eq!(bind.default_scope(), crate::auth::Scope::All);
        bind.allow_ports = vec![3000, 8080];
        assert_eq!(
            bind.default_scope(),
            crate::auth::Scope::Ports([3000u16, 8080].into_iter().collect())
        );
        // Explicit ports override the default and `full_access`.
        assert_eq!(
            bind.link_scope(Some(vec![9000]), true),
            crate::auth::Scope::Ports([9000u16].into_iter().collect())
        );
        // Explicit --all wins over the configured default.
        assert_eq!(bind.link_scope(None, true), crate::auth::Scope::All);
        // Neither: the configured default.
        assert_eq!(bind.link_scope(None, false), bind.default_scope());
    }

    #[test]
    fn restart_required_fields_are_reported_from_one_place() {
        let base = Config::default();
        assert!(base.restart_required_fields(&base).is_empty());

        let mut next = Config::default();
        next.network.relay_url = Some("https://relay.example.com".into());
        next.network.proxy = Some("http://127.0.0.1:10808".into());
        next.network.min_relay_protocol_version = RelayProtocolVersionSetting::V2;
        next.bind.max_concurrent_connections = 7;
        assert_eq!(
            base.restart_required_fields(&next),
            vec![
                "network.relay_url",
                "network.min_relay_protocol_version",
                "network.proxy",
                "bind.max_concurrent_connections",
            ]
        );
    }
}
