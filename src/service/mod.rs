//! Installing the daemon as a user service (launchd on macOS, systemd on
//! Linux).

use anyhow::Result;

#[cfg(target_os = "macos")]
pub mod launchd;

#[cfg(target_os = "linux")]
pub mod systemd;

/// Whether the daemon user service is installed on this host.
pub fn is_installed() -> bool {
    #[cfg(target_os = "macos")]
    {
        launchd::is_installed()
    }
    #[cfg(target_os = "linux")]
    {
        systemd::is_installed()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        false
    }
}

/// Whether the service manager currently knows about the daemon unit/job.
///
/// On macOS this means the loaded LaunchAgent has a running process; on Linux
/// it means the systemd unit is active. An update uses this to tell a daemon
/// started by the service apart from one started by hand: only the latter has
/// to be stopped before the service manager takes over.
pub fn is_active() -> bool {
    #[cfg(target_os = "macos")]
    {
        launchd::is_active()
    }
    #[cfg(target_os = "linux")]
    {
        systemd::is_active()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        false
    }
}

/// Install (or reinstall) the service and start the daemon on the current
/// binaries. Re-running this is how an in-place upgrade takes effect.
pub fn install() -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        launchd::install()
    }
    #[cfg(target_os = "linux")]
    {
        systemd::install()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        Err(anyhow::anyhow!(
            "service install is only supported on macOS and Linux"
        ))
    }
}

/// Restart the installed service now.
pub fn restart() -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        launchd::restart()
    }
    #[cfg(target_os = "linux")]
    {
        systemd::restart()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        Err(anyhow::anyhow!(
            "service restart is only supported on macOS and Linux"
        ))
    }
}
