//! macOS `launchd` user agent for the daemon.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};

const PLIST_LABEL: &str = "com.raemote.raemoted";

/// The real user id. launchd's `gui/<uid>` domain needs the uid, not the pid.
fn uid() -> u32 {
    // SAFETY: `getuid` is always safe and cannot fail.
    unsafe { libc::getuid() }
}

fn plist_path() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").context("HOME is not set")?;
    Ok(PathBuf::from(home)
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{PLIST_LABEL}.plist")))
}

fn raemoted_path() -> Result<PathBuf> {
    let exe = std::env::current_exe().context("failed to find current exe")?;
    let dir = exe.parent().context("failed to get exe parent")?;
    Ok(dir.join("raemoted"))
}

fn job_target() -> String {
    format!("gui/{}/{PLIST_LABEL}", uid())
}

/// Whether the LaunchAgent plist is installed.
pub fn is_installed() -> bool {
    plist_path().map(|p| p.exists()).unwrap_or(false)
}

/// Whether launchd currently has the LaunchAgent loaded.
pub fn is_loaded() -> bool {
    std::process::Command::new("launchctl")
        .args(["print", &job_target()])
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

/// Whether the loaded LaunchAgent currently has a running process.
///
/// A job can be loaded but stopped (for example after `raemote stop`). The
/// update path uses this to decide whether the daemon it sees is the service's
/// own process or one started by hand.
pub fn is_active() -> bool {
    match std::process::Command::new("launchctl")
        .args(["print", &job_target()])
        .output()
    {
        Ok(output) if output.status.success() => String::from_utf8_lossy(&output.stdout)
            .lines()
            .any(|line| line.trim_start().starts_with("pid =")),
        _ => false,
    }
}

fn plist_content() -> Result<String> {
    let raemoted = raemoted_path()?;
    let config_path = crate::config::config_path(None)?;
    // Records are already persisted (rotated, count-capped) by the daemon's
    // own `~/.raemote` appender (daemon.rs `init_tracing`), so stderr goes to
    // /dev/null: nothing from the daemon lands in world-writable, unmanaged
    // sinks like /tmp.
    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{PLIST_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{}</string>
        <string>--config</string>
        <string>{}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key>
        <false/>
    </dict>
    <key>StandardOutPath</key>
    <string>/dev/null</string>
</dict>
</plist>
"#,
        raemoted.display(),
        config_path.display()
    ))
}

/// Ask launchd to start a fresh instance of the (already loaded) job.
fn kickstart() -> Result<()> {
    let output = std::process::Command::new("launchctl")
        .args(["kickstart", "-k", &job_target()])
        .output()
        .context("failed to run launchctl kickstart")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("launchctl kickstart {} failed: {stderr}", job_target());
    }
    Ok(())
}

/// Load (or reload) the LaunchAgent from its plist and start it.
fn bootstrap(path: &std::path::Path) -> Result<()> {
    let target = format!("gui/{}", uid());
    let plist_str = path.to_str().context("plist path is not valid UTF-8")?;

    // A bootout followed immediately by a bootstrap can transiently report
    // "Input/output error" while launchd finishes tearing the old job down.
    // Retry only that error; a real failure (no GUI session, bad plist) should
    // fail immediately with its own message.
    let mut attempts = 0;
    loop {
        let output = std::process::Command::new("launchctl")
            .args(["bootstrap", &target, plist_str])
            .output()
            .context("failed to run launchctl bootstrap")?;

        if output.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        // Already loaded means the job was not unloaded (or another install
        // won the race). Restart it so it at least runs the binary on disk.
        if stderr.contains("Already loaded") {
            return kickstart();
        }
        attempts += 1;
        let transient =
            stderr.contains("Input/output error") || stderr.contains("Bootstrap failed: 5");
        if !transient || attempts >= 10 {
            anyhow::bail!(
                "launchctl bootstrap gui/{} failed: {stderr}\n\
                 the LaunchAgent needs an active GUI session at the console — log in once \
                 (e.g. via Screen Sharing), then run 'raemote service install' again",
                uid()
            );
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Write the LaunchAgent plist, reload it, and start the daemon.
///
/// Re-running this is how an upgrade takes effect: the old job is unloaded,
/// the plist is re-read, and launchd starts the freshly installed binary.
pub fn install() -> Result<()> {
    let path = plist_path()?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let content = plist_content()?;
    std::fs::write(&path, &content)
        .with_context(|| format!("failed to write {}", path.display()))?;
    crate::identity::restrict(&path, 0o600);

    if is_loaded() {
        // Reload the plist so a changed binary path or config path is picked
        // up, then let bootstrap() start it. bootout is best-effort: if it
        // races with launchd, bootstrap() falls back to a kickstart.
        let target = format!("gui/{}", uid());
        let plist_str = path.to_str().context("plist path is not valid UTF-8")?;
        let output = std::process::Command::new("launchctl")
            .args(["bootout", &target, plist_str])
            .output()
            .context("failed to run launchctl bootout")?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if !stderr.contains("Could not find specified service") {
                eprintln!("launchctl bootout: {stderr}");
            }
        }
    }

    bootstrap(&path)?;
    println!("service installed: {}", path.display());
    Ok(())
}

/// Restart the installed LaunchAgent without rewriting its plist.
pub fn restart() -> Result<()> {
    let path = plist_path()?;
    if !path.exists() {
        anyhow::bail!("service is not installed; run 'raemote service install' first");
    }
    if is_loaded() {
        kickstart()?;
    } else {
        bootstrap(&path)?;
    }
    println!("service restarted");
    Ok(())
}

/// Unload the LaunchAgent and remove its plist.
pub fn uninstall() -> Result<()> {
    let path = plist_path()?;
    if !path.exists() {
        eprintln!("service not installed");
        return Ok(());
    }

    let target = format!("gui/{}", uid());
    let plist_str = path.to_str().context("plist path is not valid UTF-8")?;
    let output = std::process::Command::new("launchctl")
        .args(["bootout", &target, plist_str])
        .output()
        .context("failed to run launchctl bootout")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if !stderr.contains("Could not find specified service") {
            eprintln!("launchctl bootout: {stderr}");
        }
    }

    std::fs::remove_file(&path)?;
    println!("service uninstalled");
    Ok(())
}

/// Print the LaunchAgent's status.
pub fn status() -> Result<()> {
    let path = plist_path();
    if let Ok(p) = path {
        if p.exists() {
            println!("service plist: {}", p.display());
        } else {
            println!("service not installed");
            return Ok(());
        }
    }

    let target = format!("gui/{}/{}", uid(), PLIST_LABEL);
    let output = std::process::Command::new("launchctl")
        .args(["print", &target])
        .output()
        .context("failed to run launchctl print")?;

    if output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        // Extract key info
        for line in stdout.lines() {
            let line = line.trim();
            if line.starts_with("pid =")
                || line.starts_with("state =")
                || line.starts_with("last exit status =")
            {
                println!("{line}");
            }
        }
    } else {
        println!("service not running");
    }

    Ok(())
}
