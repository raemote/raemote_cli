//! SSH forwarding over an iroh stream (`raemote/ssh/0`).
//!
//! A paired device opens one bidirectional stream and we splice it onto a
//! local TCP connection to the machine's SSH server. The SSH protocol itself is
//! never parsed or terminated here: the client runs the SSH handshake, user
//! authentication and terminal over the encrypted iroh connection, so the
//! server operator's existing `sshd` (and its keys, password policy, etc.)
//! stays in charge.
//!
//! This is deliberately a thin transport. The authorization boundary is the
//! same as for the HTTP API: the iroh handshake authenticates the peer's node
//! id, only ids in the trusted set get a stream, and the device must carry an
//! SSH grant (app port scopes stay independent). The ALPN keeps this
//! capability enumerable and separate from pairing and the web-app API (see
//! `docs/threat-model.md`).

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use iroh::endpoint::{Connection, VarInt};
use iroh::protocol::{AcceptError, ProtocolHandler};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use crate::auth::AuthState;
use crate::config::Config;
use crate::iroh_stream::IrohStream;

/// ALPN for SSH forwarding. One bidirectional stream carries the raw SSH
/// byte stream, in both directions, until either side closes.
pub const SSH_ALPN: &[u8] = b"raemote/ssh/0";

/// Same code as the HTTP API: refuse an unpaired peer before accepting a stream.
const ERR_UNAUTHORIZED: u32 = 401;
/// The device is paired but has no SSH grant.
const ERR_FORBIDDEN: u32 = 403;
/// The owner turned SSH off in config.
const ERR_DISABLED: u32 = 503;
/// The configured local SSH port refused the connection.
const ERR_NO_SSH_SERVER: u32 = 502;

/// Handler for [`SSH_ALPN`].
#[derive(Debug)]
pub struct SshHandler {
    auth: Arc<AuthState>,
    config: Arc<RwLock<Config>>,
    /// Shared with the daemon's serve handler and watchdog: an SSH session is
    /// a live connection and must not be interrupted by an endpoint rebuild.
    active_connections: Arc<AtomicUsize>,
}

impl SshHandler {
    /// Build an SSH handler over shared auth/config. Config is read on every
    /// accept so `sshd.enabled` / `sshd.port` take effect on the next session
    /// without an endpoint restart.
    pub fn new(
        auth: Arc<AuthState>,
        config: Arc<RwLock<Config>>,
        active_connections: Arc<AtomicUsize>,
    ) -> Self {
        Self {
            auth,
            config,
            active_connections,
        }
    }
}

/// Decrements the live-session count when the connection ends, including on
/// an early return or a panic in the copy loop.
struct SessionGuard(Arc<AtomicUsize>);

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The loopback target for a given config, or `None` when sshd forwarding is
/// disabled.
fn sshd_target(config: &Config) -> Option<SocketAddr> {
    config
        .sshd
        .enabled
        .then(|| SocketAddr::from((Ipv4Addr::LOCALHOST, config.sshd.port)))
}

impl ProtocolHandler for SshHandler {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let node = connection.remote_id();
        if !self.auth.is_authorized(node) {
            tracing::warn!(node = %node.fmt_short(), "closing unauthorized ssh connection");
            connection.close(VarInt::from_u32(ERR_UNAUTHORIZED), b"unauthorized");
            return Ok(());
        }
        if !self.auth.ssh_allowed(node) {
            tracing::warn!(node = %node.fmt_short(), "closing ssh connection without an SSH grant");
            connection.close(VarInt::from_u32(ERR_FORBIDDEN), b"ssh not granted");
            return Ok(());
        }

        let target = {
            let config = self.config.read().expect("config poisoned");
            sshd_target(&config)
        };
        let Some(target) = target else {
            tracing::warn!(node = %node.fmt_short(), "ssh connection refused: sshd forwarding is disabled");
            connection.close(VarInt::from_u32(ERR_DISABLED), b"sshd disabled");
            return Ok(());
        };

        self.active_connections.fetch_add(1, Ordering::Relaxed);
        let _session_guard = SessionGuard(self.active_connections.clone());

        let (send, recv) = match connection.accept_bi().await {
            Ok(bi) => bi,
            Err(err) => {
                tracing::debug!(?err, node = %node.fmt_short(), "ssh connection closed before stream");
                return Ok(());
            }
        };
        // Same rule as the serve handler: a device revoked between the
        // handshake and the stream must not get a shell.
        if !self.auth.is_authorized(node) {
            tracing::warn!(node = %node.fmt_short(), "closing ssh stream for revoked device");
            connection.close(VarInt::from_u32(ERR_UNAUTHORIZED), b"revoked");
            return Ok(());
        }
        if !self.auth.ssh_allowed(node) {
            tracing::warn!(node = %node.fmt_short(), "closing ssh stream for device without an SSH grant");
            connection.close(VarInt::from_u32(ERR_FORBIDDEN), b"ssh not granted");
            return Ok(());
        }

        let mut upstream = match TcpStream::connect(target).await {
            Ok(stream) => stream,
            Err(err) => {
                tracing::warn!(
                    ?err,
                    node = %node.fmt_short(),
                    %target,
                    "no local ssh server listening"
                );
                connection.close(
                    VarInt::from_u32(ERR_NO_SSH_SERVER),
                    b"ssh server unavailable",
                );
                return Ok(());
            }
        };
        let mut stream = IrohStream::new(send, recv);

        tracing::info!(node = %node.fmt_short(), %target, "ssh session started");
        match tokio::io::copy_bidirectional(&mut stream, &mut upstream).await {
            Ok((to_server, from_server)) => tracing::info!(
                node = %node.fmt_short(),
                to_server,
                from_server,
                "ssh session ended"
            ),
            Err(err) => tracing::info!(
                ?err,
                node = %node.fmt_short(),
                "ssh session ended with an error"
            ),
        }
        let _ = upstream.shutdown().await;
        // The stream's FIN is queued, but dropping the `Connection` right away
        // sends CONNECTION_CLOSE and can make the peer see "connection lost"
        // before it drains the final bytes (e.g. `raemote ssh --proxy` exiting
        // after EOF). Give the client a brief grace period to close cleanly.
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), connection.closed()).await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sshd_is_off_until_enabled() {
        let config = Config::default();
        assert_eq!(sshd_target(&config), None);
    }

    #[test]
    fn sshd_target_is_loopback_with_the_configured_port() {
        let mut config = Config::default();
        config.sshd.enabled = true;
        assert_eq!(
            sshd_target(&config),
            Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 22)))
        );
        config.sshd.port = 2222;
        assert_eq!(
            sshd_target(&config),
            Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 2222)))
        );
    }
}
