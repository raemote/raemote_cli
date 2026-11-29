//! `raemote ssh` — open a real SSH login over the iroh SSH tunnel.
//!
//! The CLI keeps this machine's `~/.raemote/client.key` identity, dials the
//! paired server's `raemote/ssh/0` ALPN, opens a loopback listener, and hands
//! its port to the system `ssh` client. That client does what it always does —
//! password prompt, ssh-agent / key login, terminal, port forwarding — while
//! every byte travels inside the authenticated iroh tunnel instead of over the
//! LAN. No SSH protocol code is duplicated here.

use std::str::FromStr;
use std::time::Duration;

use anyhow::{Context, Result};
use iroh::EndpointId;
use tokio::io::copy_bidirectional;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::Mutex;

use crate::iroh_stream::IrohStream;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// `raemote ssh [user@]<node-id>` (the username defaults to `$USER`).
pub async fn run(target: &str) -> Result<()> {
    let (username, node_str) = match target.split_once('@') {
        Some((user, node)) if !user.is_empty() && !node.is_empty() => (user.to_string(), node),
        _ => (
            std::env::var("USER")
                .or_else(|_| std::env::var("USERNAME"))
                .unwrap_or_else(|_| "root".to_string()),
            target,
        ),
    };
    let node = EndpointId::from_str(node_str)
        .with_context(|| format!("{node_str:?} is not a node id (expected [user@]<node-id>)"))?;

    let endpoint = crate::connector::build_endpoint().await?;
    println!("device node id: {}", endpoint.id());
    let conn = tokio::time::timeout(CONNECT_TIMEOUT, endpoint.connect(node, crate::ssh::SSH_ALPN))
        .await
        .context("timed out connecting for SSH")?
        .with_context(|| {
            format!(
                "could not reach {} over the SSH ALPN — is raemoted running with \
                 sshd enabled, and is this machine paired? (see `raemote pair` \
                 then `raemote connect <link>`)",
                node.fmt_short()
            )
        })?;
    // The server closes unauthorized/disabled sessions immediately; give the
    // close reason a beat to arrive instead of failing at the first stream.
    tokio::time::sleep(Duration::from_millis(200)).await;
    if let Some(reason) = conn.close_reason() {
        anyhow::bail!("SSH session refused by {}: {reason}", node.fmt_short());
    }

    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .context("could not bind the local SSH relay port")?;
    let port = listener.local_addr()?.port();
    let conn = Mutex::new(conn);

    let relay = tokio::spawn(async move {
        loop {
            let (mut tcp, _) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(err) => {
                    eprintln!("SSH relay listener failed: {err}");
                    return;
                }
            };
            let conn = conn.lock().await.clone();
            tokio::spawn(async move {
                match conn.open_bi().await {
                    Ok((send, recv)) => {
                        let mut stream = IrohStream::new(send, recv);
                        let _ = copy_bidirectional(&mut tcp, &mut stream).await;
                    }
                    Err(err) => eprintln!("SSH stream failed: {err}"),
                }
            });
        }
    });

    eprintln!("SSH login to {} as {username} over raemote/ssh/0 …", node.fmt_short());
    let status = Command::new("ssh")
        .arg("-p")
        .arg(port.to_string())
        // 127.0.0.1 is localhost: ssh never adds this host to known_hosts.
        .arg("-o")
        .arg("NoHostAuthenticationForLocalhost=yes")
        .arg(format!("{username}@127.0.0.1"))
        .stdin(std::process::Stdio::inherit())
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit())
        .status()
        .await
        .context("could not start `ssh` — is an OpenSSH client installed?")?;

    relay.abort();
    if !status.success() {
        anyhow::bail!("ssh exited with {status}");
    }
    Ok(())
}
