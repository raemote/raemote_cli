//! Local IPC between the CLI and a running daemon.
//!
//! The daemon listens on a Unix socket and speaks newline-delimited JSON after
//! a `Hello` handshake authenticated by a per-process token (see
//! [`DaemonInfo`]).

pub mod unix;

use std::path::{Path, PathBuf};

use anyhow::Result;
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Protocol
// ---------------------------------------------------------------------------

/// IPC request from CLI to daemon.
#[derive(Debug, Serialize, Deserialize)]
pub enum Request {
    /// Authenticate with the IPC secret.
    Hello {
        /// The IPC secret from `daemon.json`.
        token: String,
    },
    /// Get daemon status.
    Status,
    /// Get the current binding token URI.
    GetToken,
    /// Mint a fresh binding token and return its URI.
    RefreshToken {
        /// Override the configured token lifetime (seconds).
        ttl_secs: Option<u64>,
        /// Restrict the token to these ports (comma-separated). `None` means
        /// "no explicit restriction": the configured `bind.allow_ports`
        /// default applies (or every app when that is empty).
        allow_ports: Option<Vec<u16>>,
        /// Explicitly grant every app, overriding `bind.allow_ports`.
        /// Ignored when `allow_ports` is set.
        #[serde(default)]
        full_access: bool,
        /// Grant or withhold SSH shell access. `None` uses the default
        /// (allowed for full-app access, withheld for a restricted scope).
        #[serde(default)]
        allow_ssh: Option<bool>,
    },
    /// Change a paired device's access scope (owner-only).
    SetDeviceAccess {
        /// The device node id.
        node_id: String,
        /// Restrict to these ports. `None` leaves the app scope unchanged
        /// unless `full_access` is set.
        allow_ports: Option<Vec<u16>>,
        /// Grant access to every app (when true).
        #[serde(default)]
        full_access: bool,
        /// Grant or withhold SSH shell access; `None` leaves it unchanged.
        #[serde(default)]
        allow_ssh: Option<bool>,
    },
    /// Send a push notification to one paired device.
    Notify {
        /// Phone node id, unique prefix, or display name.
        device_id: String,
        /// Notification title.
        title: String,
        /// Notification body.
        content: String,
        /// Tap destination.
        target: Option<crate::push::envelope::NotifyTarget>,
        /// Time to live in seconds.
        ttl_secs: Option<u64>,
        /// Optional APNs collapse id.
        collapse: Option<String>,
        /// Hide the lock-screen preview.
        private: bool,
        /// Encrypt and validate only.
        dry_run: bool,
        /// Reuse a message id after a failed attempt.
        message_id: Option<String>,
    },
    /// Send a push notification to every authorized push-registered device.
    NotifyAll {
        /// Notification title.
        title: String,
        /// Notification body.
        content: String,
        /// Tap destination.
        target: Option<crate::push::envelope::NotifyTarget>,
        /// Time to live in seconds.
        ttl_secs: Option<u64>,
        /// Optional APNs collapse id.
        collapse: Option<String>,
        /// Hide the lock-screen preview.
        private: bool,
        /// Encrypt and validate only.
        dry_run: bool,
    },
    /// Report push configuration and registration state.
    PushStatus,
    /// Reload config from disk.
    Reload,
    /// List authorized node IDs.
    ListAuthorized,
    /// Revoke a previously authorized device by node id.
    RevokeAuthorized {
        /// The device node id to revoke.
        node_id: String,
    },
    /// Set (or clear) the display name of an authorized device.
    RenameAuthorized {
        /// The device node id.
        node_id: String,
        /// The new name; empty clears it.
        name: String,
    },
    /// List the merged catalog (manual + exposed + discovered apps).
    ListApps,
    /// Add or update a runtime-only exposed app.
    Expose {
        /// Catalog name.
        name: String,
        /// Target origin URL (`http://…` or `https://…`).
        url: String,
        /// Skip TLS verification for a local HTTPS certificate.
        insecure: bool,
        /// Optional lifetime in seconds.
        ttl_secs: Option<u64>,
        /// Page title found while validating the target.
        title: Option<String>,
        /// Same-origin icon path found while validating the target.
        icon: Option<String>,
    },
    /// Remove a runtime exposed app.
    Unexpose {
        /// Catalog name.
        name: String,
    },
    /// Trigger a discovery scan and return the resulting catalog.
    DiscoverNow,
    /// Trigger a discovery scan and return the catalog plus why listening
    /// sockets were skipped (`raemote discover --verbose`).
    DiscoverReport,
    /// Shut down the daemon.
    Shutdown,
}

/// IPC response from daemon to CLI.
#[derive(Debug, Serialize, Deserialize)]
pub enum Response {
    /// Authentication accepted.
    Ok,
    /// Authentication rejected.
    Denied,
    /// Error message.
    Error(String),
    /// Daemon status.
    Status(Box<StatusResponse>),
    /// Token info.
    Token(TokenResponse),
    /// Authorized devices with resolved display names.
    Devices(Vec<DeviceInfo>),
    /// Reload result.
    Reload(ReloadResponse),
    /// Merged catalog apps.
    Apps(Vec<AppInfoResponse>),
    /// Merged catalog apps plus the discovery skip report.
    DiscoverReport(DiscoverReportResponse),
    /// Push registration state for one device.
    PushRegistration(crate::push::PushRegistrationView),
    /// Server-wide push diagnostics.
    PushStatus(crate::push::PushStatus),
    /// A notification was encrypted (and possibly sent).
    Notify(crate::push::NotifyOutcome),
    /// Per-device results of a fan-out notification.
    NotifyAll(crate::push::FanoutOutcome),
}

/// Daemon status, returned for [`Request::Status`].
#[derive(Debug, Serialize, Deserialize)]
pub struct StatusResponse {
    /// Version of the daemon that answered. Empty when an older daemon (one
    /// that predates this field) replies; `raemote status` fills it from
    /// `daemon.json` in that case.
    #[serde(default)]
    pub version: String,
    /// The server's display name (configured, else the hostname).
    pub name: String,
    /// The server's iroh node id (hex).
    pub node_id: String,
    /// Seconds the daemon has been running.
    pub uptime_secs: u64,
    /// Path to the config file in use.
    pub config_path: String,
    /// Number of authorized devices.
    pub authorized_count: usize,
    /// Number of discovered (non-manual) apps.
    pub discovered_count: usize,
    /// Unix expiry of the active pairing token, if any.
    pub token_expires_at_unix: Option<u64>,
    /// TTL of the active pairing token, in seconds, if any.
    pub token_ttl_secs: Option<u64>,
    /// Number of live serve connections (authorized devices currently connected).
    pub active_connections: usize,
    /// Per-device rate/concurrency limiters currently cached. One per device
    /// identity that has connected; reused across reconnects and dropped when a
    /// device is revoked, so it stays flat for a client that comes and goes.
    pub cached_limiters: usize,
    /// Relay URLs the endpoint is configured to use.
    pub relay_urls: Vec<String>,
    /// Local socket addresses the endpoint is bound to.
    pub bound_sockets: Vec<String>,
    /// Whether the endpoint currently has a live relay connection. `None` when
    /// iroh has not selected a home relay (startup, or no relay configured).
    #[serde(default)]
    pub relay_connected: Option<bool>,
    /// Seconds since the current endpoint was bound by the daemon (it restarts
    /// when the watchdog rebuilds it; [`Self::uptime_secs`] is the process).
    #[serde(default)]
    pub endpoint_uptime_secs: u64,
    /// How many times the watchdog rebuilt the endpoint.
    #[serde(default)]
    pub endpoint_restarts: u64,
    /// The most recent rebuild, if any.
    #[serde(default)]
    pub endpoint_last_restart: Option<EndpointRestart>,
    /// Whether paired devices can currently open an SSH session.
    #[serde(default, alias = "ssh_enabled")]
    pub sshd_enabled: bool,
    /// Loopback sshd port the daemon forwards to (0 on an older daemon).
    #[serde(default, alias = "ssh_port")]
    pub sshd_port: u16,
    /// Whether outbound push notifications are enabled.
    #[serde(default)]
    pub push_enabled: bool,
    /// Configured push relay URL.
    #[serde(default)]
    pub push_relay_url: String,
    /// Whether a push server token is configured (never the value).
    #[serde(default)]
    pub push_token_set: bool,
    /// Number of local device push registrations.
    #[serde(default)]
    pub push_registered_count: usize,
    /// Last push relay error.
    #[serde(default)]
    pub push_last_error: Option<String>,
    /// Entitlement-service server id (not a secret).
    #[serde(default)]
    pub push_server_id: String,
    /// The last entitlement snapshot, when one has been fetched.
    #[serde(default)]
    pub push_entitlement: Option<crate::push::EntitlementSnapshot>,
    /// Why the last entitlement refresh failed, if it did.
    #[serde(default)]
    pub push_entitlement_error: Option<String>,
    /// Whether the local webhook listener is enabled in config.
    #[serde(default)]
    pub webhook_enabled: bool,
    /// Configured webhook listen address.
    #[serde(default)]
    pub webhook_bind: String,
}

/// One endpoint rebuild performed by the watchdog.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointRestart {
    /// Why the endpoint was rebuilt (`relay actor stalled`, `relay offline`).
    pub reason: String,
    /// Unix timestamp of the rebuild.
    pub at_unix: u64,
}

/// Result of [`Request::DiscoverReport`]: the catalog, plus what was skipped.
#[derive(Debug, Serialize, Deserialize)]
pub struct DiscoverReportResponse {
    /// The merged catalog, as [`AppInfoResponse`]s.
    pub apps: Vec<AppInfoResponse>,
    /// Listening sockets that did not become apps, with the reason.
    pub skipped: Vec<crate::discovery::listener::Skipped>,
}

/// A catalog entry, returned by [`Request::ListApps`] and [`Request::DiscoverNow`].
#[derive(Debug, Serialize, Deserialize)]
pub struct AppInfoResponse {
    /// URL-safe app name.
    pub name: String,
    /// Catalog host.
    pub host: String,
    /// Catalog port.
    pub port: u16,
    /// Scheme (`http` or `https`).
    pub scheme: String,
    /// `manual`, `exposed`, or `discovered`.
    pub source: String,
    /// Page title, when known.
    pub title: Option<String>,
    /// Same-origin path of the app's declared icon, when known.
    pub icon: Option<String>,
    /// Owning process name, when known.
    pub process: Option<String>,
}

/// A paired device and its display name, returned by
/// [`Request::ListAuthorized`].
#[derive(Debug, Serialize, Deserialize)]
pub struct DeviceInfo {
    /// The device node id (hex).
    pub node_id: String,
    /// Human-readable name (`device-<hex>` when the device has no name).
    pub name: String,
    /// What this device may reach.
    pub access: crate::auth::Scope,
    /// Whether this device has an SSH shell grant.
    #[serde(default)]
    pub ssh: bool,
    /// Whether this device has a local push registration.
    #[serde(default)]
    pub push_registered: bool,
}

/// Pairing token details, returned by [`Request::GetToken`] and
/// [`Request::RefreshToken`].
#[derive(Debug, Serialize, Deserialize)]
pub struct TokenResponse {
    /// The QR-ready `raemote://bind?...` URI.
    pub uri: String,
    /// Unix expiry of the token.
    pub expires_at_unix: u64,
    /// What a device pairing with this token may reach.
    pub scope: crate::auth::Scope,
    /// Whether a device pairing with this token gets SSH shell access.
    #[serde(default)]
    pub ssh: bool,
}

/// Result of [`Request::Reload`].
#[derive(Debug, Serialize, Deserialize)]
pub struct ReloadResponse {
    /// Whether the new config was applied.
    pub applied: bool,
    /// Config fields whose changes require a restart.
    pub restart_required: Vec<String>,
}

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------

/// Path to `~/.raemote/daemon.json` (the daemon's metadata file).
pub fn daemon_json_path() -> Result<PathBuf> {
    let dir = crate::identity::data_dir()?;
    Ok(dir.join("daemon.json"))
}

/// Path to `~/.raemote/daemon.sock` (the IPC socket).
pub fn socket_path() -> Result<PathBuf> {
    let dir = crate::identity::data_dir()?;
    Ok(dir.join("daemon.sock"))
}

// ---------------------------------------------------------------------------
// Daemon JSON metadata
// ---------------------------------------------------------------------------

/// Metadata a running daemon writes to `~/.raemote/daemon.json`.
#[derive(Debug, Serialize, Deserialize)]
pub struct DaemonInfo {
    /// Daemon process id.
    pub pid: u32,
    /// Unix start time.
    pub started_at_unix: u64,
    /// IPC socket path.
    pub socket_path: PathBuf,
    /// Per-process secret used for the IPC `Hello` handshake.
    pub ipc_token: String,
    /// Daemon version.
    pub version: String,
}

/// Write [`DaemonInfo`] atomically (temp file + rename, mode `0600`).
pub fn write_daemon_json(path: &Path, info: &DaemonInfo) -> Result<()> {
    let content = serde_json::to_string_pretty(info)?;
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, &content)?;
    crate::identity::restrict(&tmp, 0o600);
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Read [`DaemonInfo`] from `path`.
pub fn read_daemon_json(path: &Path) -> Result<DaemonInfo> {
    let content = std::fs::read_to_string(path)?;
    let info: DaemonInfo = serde_json::from_str(&content)?;
    Ok(info)
}

/// Best-effort removal of `daemon.json` (called on shutdown).
pub fn remove_daemon_json(path: &Path) {
    let _ = std::fs::remove_file(path);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn daemon_json_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("daemon.json");
        let info = DaemonInfo {
            pid: 12345,
            started_at_unix: 1700000000,
            socket_path: PathBuf::from("/tmp/test.sock"),
            ipc_token: "abc123".to_string(),
            version: "0.1.0".to_string(),
        };
        write_daemon_json(&path, &info).unwrap();
        let loaded = read_daemon_json(&path).unwrap();
        assert_eq!(loaded.pid, 12345);
        assert_eq!(loaded.ipc_token, "abc123");
    }

    #[test]
    fn daemon_json_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nonexistent.json");
        assert!(read_daemon_json(&path).is_err());
    }
}
