//! `raemote ssh` — open a real SSH login over the iroh SSH tunnel.
//!
//! The CLI keeps this machine's `~/.raemote/client.key` identity, dials the
//! paired server's `raemote/ssh/0` ALPN, opens a loopback listener, and hands
//! its port to the system `ssh` client. That client does what it always does —
//! password prompt, ssh-agent / key login, terminal, port forwarding — while
//! every byte travels inside the authenticated iroh tunnel instead of over the
//! LAN. No SSH protocol code is duplicated here.
//!
//! `--proxy` skips the local listener and the external `ssh` client: it speaks
//! SSH directly on stdin/stdout for use as an OpenSSH `ProxyCommand`.

use std::io::{IsTerminal, Write};
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, copy_bidirectional};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::Mutex;

use crate::iroh_stream::IrohStream;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// `raemote ssh [user@]<node-id>` (the username defaults to `$USER`).
///
/// With `proxy`, this behaves like an OpenSSH `ProxyCommand`: it speaks the
/// SSH protocol on stdin/stdout instead of launching the system `ssh` client.
/// `scp`, `sftp`, `rsync` and plain `ssh` can then use it as their transport.
pub async fn run(target: &str, proxy: bool) -> Result<()> {
    let (username, node_str) = match target.split_once('@') {
        Some((user, node)) if !user.is_empty() && !node.is_empty() => (user.to_string(), node),
        _ => (
            std::env::var("USER")
                .or_else(|_| std::env::var("USERNAME"))
                .unwrap_or_else(|_| "root".to_string()),
            target,
        ),
    };
    let node = crate::connector::resolve_server(node_str).with_context(|| {
        format!(
            "could not resolve {node_str:?} (expected [user@]<node-id>, a unique \
             node-id prefix, or a nickname from `raemote servers list`)"
        )
    })?;

    let endpoint = crate::connector::build_endpoint().await?;
    if !proxy {
        println!("device node id: {}", endpoint.id());
    }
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
    if let Err(err) = crate::connector::remember_ssh_server(node) {
        eprintln!("warning: could not remember this server: {err:#}");
    }

    if proxy {
        return proxy_stdio(&conn).await;
    }

    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .context("could not bind the local SSH relay port")?;
    let port = listener.local_addr()?.port();
    // Kept for the diagnostics below: the relay task owns the connection, but
    // a clone lets the failure path say *why* the tunnel went away (ssh's
    // exit status 255 only ever means "the transport died").
    let probe = conn.clone();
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
        // The transport died under the session, so whatever full-screen
        // application was running inside it never got to disable the terminal
        // modes it enabled (mouse reporting, alternate screen, …). ssh cannot
        // know which modes those were, so put the terminal back into a sane
        // state before the shell prompt comes back.
        if std::io::stdout().is_terminal() {
            let _ = restore_terminal(&mut std::io::stdout());
        }
        if let Some(err) = probe.close_reason() {
            eprintln!("raemote: SSH tunnel closed: {err}");
        } else if let Ok(err) = tokio::time::timeout(Duration::from_millis(50), probe.closed()).await
        {
            eprintln!("raemote: SSH tunnel closed: {err}");
        }
        anyhow::bail!("ssh exited with {status}");
    }
    Ok(())
}

/// Escape sequences that undo the terminal modes a full-screen application
/// turns on and, when it is killed by a dropped connection, never turns off.
///
/// The visible symptom is a shell prompt that swallows mouse motion as text
/// (`35;51;35M`, `35;60;32M`, …): the application enabled SGR mouse tracking
/// (DECSET 1003 + 1006) and its `DECRST` counterpart never made it out of the
/// session. Focus reporting, bracketed paste, the alternate screen, the cursor
/// keys/keypad modes and a hidden cursor leak the same way. Only emitted when
/// the session ended abnormally — a normal exit means the remote side had its
/// chance to clean up, and a blind `2004l` afterwards would disable the local
/// shell's own bracketed paste.
const TERMINAL_RESTORE: &str = concat!(
    // Leave the alternate screen first (both the xterm and the old variant).
    "\x1b[?1049l",
    "\x1b[?47l",
    // Mouse tracking: X10, button-event, any-event, UTF-8, SGR, urxvt.
    "\x1b[?9l",
    "\x1b[?1000l",
    "\x1b[?1002l",
    "\x1b[?1003l",
    "\x1b[?1005l",
    "\x1b[?1006l",
    "\x1b[?1015l",
    // Focus reporting and bracketed paste.
    "\x1b[?1004l",
    "\x1b[?2004l",
    // Normal cursor keys, numeric keypad, default rendition, visible cursor.
    "\x1b[?1l",
    "\x1b>",
    "\x1b[0m",
    "\x1b[?25h",
);

fn restore_terminal(out: &mut impl Write) -> std::io::Result<()> {
    out.write_all(TERMINAL_RESTORE.as_bytes())?;
    out.flush()
}

/// Pump the SSH protocol between the parent process's stdio and one iroh
/// bidirectional stream. Nothing may be written to stdout here: stdout is the
/// SSH transport that `scp`/`sftp`/`ssh` are parsing.
///
/// It must never call [`restore_terminal`]: in this mode stdout is not a
/// terminal but the SSH byte stream a parent `ssh`/`scp` is parsing, so an
/// escape sequence there is protocol corruption ("Bad packet length"), not a
/// terminal reset.
async fn proxy_stdio(conn: &iroh::endpoint::Connection) -> Result<()> {
    let (send, recv) = conn
        .open_bi()
        .await
        .context("could not open an SSH stream for the proxy")?;
    let stream = IrohStream::new(send, recv);
    let (read, write) = tokio::io::split(stream);
    pump_stdio(tokio::io::stdin(), read, write, tokio::io::stdout()).await
}

/// Generic byte pump so the proxy's two directions can be tested without an
/// iroh endpoint or a real terminal.
async fn pump_stdio<R, W, RW, WW>(
    mut input: R,
    mut read: RW,
    mut write: W,
    mut output: WW,
) -> Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
    RW: AsyncRead + Unpin + Send + 'static,
    WW: AsyncWrite + Unpin + Send + 'static,
{
    let to_remote = async {
        let result = tokio::io::copy(&mut input, &mut write).await;
        // The SSH client signals end-of-request by closing stdin. Finish the
        // iroh send half so sshd sees the same EOF.
        let _ = write.shutdown().await;
        result
    };
    let mut from_remote = tokio::spawn(async move {
        let result = tokio::io::copy(&mut read, &mut output).await;
        let _ = output.flush().await;
        result
    });

    tokio::select! {
        result = to_remote => {
            result.context("failed to send to the SSH stream")?;
            // The local side is done sending, but the remote may still have
            // output buffered (the SSH disconnect/EOF sequence).
            let result = from_remote.await.context("stdout task failed")?;
            result.context("failed to receive from the SSH stream")?;
        }
        result = &mut from_remote => {
            result.context("stdout task failed")??;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    #[test]
    fn restore_sequence_undoes_what_a_killed_full_screen_app_leaves_on() {
        let mut out = Vec::new();
        restore_terminal(&mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        for seq in [
            "\x1b[?1049l", // alternate screen
            "\x1b[?1000l", // X10 mouse tracking
            "\x1b[?1002l", // button-event tracking
            "\x1b[?1003l", // any-event tracking (mouse motion as text)
            "\x1b[?1006l", // SGR encoding (the "35;51;35M" reports)
            "\x1b[?1004l", // focus reporting
            "\x1b[?2004l", // bracketed paste
            "\x1b[?25h",   // cursor visible again
        ] {
            assert!(text.contains(seq), "restore sequence is missing {seq:?}");
        }
        assert!(text.ends_with("\x1b[?25h"));
    }

    #[test]
    fn restore_sequence_never_enables_a_mode() {
        let mut out = Vec::new();
        restore_terminal(&mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        for token in text.split('\x1b').skip(1) {
            // The only "set" is showing the cursor again; everything else
            // must be a reset, so a session that leaves the shell alone is not
            // pushed into a mouse/paste mode it never asked for.
            assert!(
                token.ends_with('l') || token.ends_with('m') || token == ">" || token == "[?25h",
                "unexpected terminal sequence {token:?}"
            );
        }
    }

    #[tokio::test]
    async fn proxy_pump_moves_both_directions_and_propagates_eof() {
        let (input_rx, mut input_tx) = duplex(64);
        let (remote_tx, mut remote_rx) = duplex(64);
        let (mut remote_out_tx, remote_out_rx) = duplex(64);
        let (output_tx, mut output_rx) = duplex(64);

        let pump = tokio::spawn(pump_stdio(input_rx, remote_out_rx, remote_tx, output_tx));

        input_tx.write_all(b"hello").await.unwrap();
        input_tx.shutdown().await.unwrap();

        let mut forwarded = [0u8; 5];
        remote_rx.read_exact(&mut forwarded).await.unwrap();
        assert_eq!(&forwarded, b"hello");
        assert_eq!(remote_rx.read(&mut [0u8; 1]).await.unwrap(), 0);

        remote_out_tx.write_all(b"world").await.unwrap();
        remote_out_tx.shutdown().await.unwrap();

        let mut returned = [0u8; 5];
        output_rx.read_exact(&mut returned).await.unwrap();
        assert_eq!(&returned, b"world");
        assert_eq!(output_rx.read(&mut [0u8; 1]).await.unwrap(), 0);

        pump.await.unwrap().unwrap();
    }
}
