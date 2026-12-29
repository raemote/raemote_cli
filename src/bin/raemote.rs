use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use raemote::catalog::slugify;
use raemote::config::{self, AppConfig};
use raemote::discovery::listener::Skipped;
use raemote::discovery::model::Origin;
use raemote::discovery::probe;
use raemote::ipc::unix::IpcClient;
use raemote::ipc::{self, AppInfoResponse, Request, Response, StatusResponse};

#[derive(Parser)]
#[command(name = "raemote", version, about = "raemote management CLI")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Show daemon status
    Status {
        /// Print machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Reload daemon configuration
    Reload,
    /// Pair a phone: show the pairing link and QR code
    #[command(alias = "qr")]
    Pair {
        /// Show the current link without minting a new one
        #[arg(long)]
        no_refresh: bool,
        /// Print machine-readable JSON (skips the QR graphic)
        #[arg(long)]
        json: bool,
        /// Lifetime of the newly minted link in seconds (overrides config)
        #[arg(long, value_name = "SECS")]
        ttl: Option<u64>,
        /// Restrict the link to apps on these ports (comma-separated).
        /// Without --ports or --all, the link uses the configured
        /// `bind.allow_ports` default — or grants every app when that is empty.
        #[arg(long, value_name = "PORTS", value_delimiter = ',')]
        ports: Option<Vec<u16>>,
        /// Grant every app, overriding a configured `bind.allow_ports` default
        #[arg(long, conflicts_with = "ports")]
        all: bool,
        /// Grant SSH shell access to devices that pair with this link
        #[arg(long, conflicts_with = "no_ssh")]
        ssh: bool,
        /// Withhold SSH shell access for this link
        #[arg(long, conflicts_with = "ssh")]
        no_ssh: bool,
    },
    /// Pair with a server and browse its apps in a local web UI
    Connect {
        /// `raemote://bind?…` pairing URI, a node id, a unique prefix, or a
        /// nickname (defaults to the last server this command used)
        target: Option<String>,
        /// Port for the app list (every app serves on its own port, 7790+)
        #[arg(long, default_value_t = raemote::connector::DEFAULT_PORT)]
        port: u16,
        /// Print the URL without opening a browser
        #[arg(long)]
        no_open: bool,
    },
    /// Open an SSH login to a paired server over the iroh tunnel
    Ssh {
        /// `[user@]<node-id|nickname|prefix>` — the user defaults to `$USER`
        target: String,
        /// Speak the SSH protocol on stdin/stdout instead of launching `ssh`.
        /// This is the ProxyCommand mode used by scp, sftp and rsync.
        #[arg(long)]
        proxy: bool,
    },
    /// Manage ~/.ssh/config Host entries that tunnel through `raemote ssh --proxy`
    SshConfig {
        #[command(subcommand)]
        command: SshConfigCommands,
    },
    /// Send a push notification to a paired device (iOS in v1)
    Notify {
        /// Phone node id, unique prefix, or display name
        #[arg(required_unless_present = "all")]
        device_id: Option<String>,
        /// Send to every authorized device with a push registration
        #[arg(long, conflicts_with = "device_id")]
        all: bool,
        /// Notification title
        #[arg(long)]
        title: String,
        /// Notification body
        #[arg(long)]
        content: String,
        /// Open this catalog app when the notification is tapped
        #[arg(long, conflicts_with = "ssh")]
        app: Option<String>,
        /// App-relative path to open (requires --app)
        #[arg(long, requires = "app")]
        path: Option<String>,
        /// Open an SSH session when the notification is tapped
        #[arg(long, conflicts_with = "app")]
        ssh: bool,
        /// SSH username (requires --ssh)
        #[arg(long, requires = "ssh")]
        user: Option<String>,
        /// Time to live in seconds (default 3600)
        #[arg(long, value_name = "SECS")]
        ttl: Option<u64>,
        /// APNs collapse id (newer notifications replace older ones)
        #[arg(long)]
        collapse: Option<String>,
        /// Hide the title and body on the lock screen
        #[arg(long)]
        private: bool,
        /// Encrypt and validate without contacting the relay
        #[arg(long)]
        dry_run: bool,
        /// Reuse the message id from a failed attempt
        #[arg(long, value_name = "UUID")]
        id: Option<String>,
        /// Print machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// List or name servers remembered by `connect` and `ssh`
    Servers {
        #[command(subcommand)]
        command: ServersCommands,
    },
    /// Local HTTP webhook for scripted notifications
    Webhook {
        #[command(subcommand)]
        command: WebhookCommands,
    },
    /// Built-in alerts pushed to paired phones (disk, deadlines, updates)
    Alerts {
        #[command(subcommand)]
        command: AlertsCommands,
    },
    /// Manage paired devices
    #[command(alias = "authorized")]
    Devices {
        #[command(subcommand)]
        command: DevicesCommands,
    },
    /// Install a push relay credential for paired device(s) (self-hosted/local)
    Push {
        #[command(subcommand)]
        command: PushCommands,
    },
    /// Manage the daemon service
    Service {
        #[command(subcommand)]
        command: ServiceCommands,
    },
    /// Start the daemon
    Start,
    /// Stop the daemon
    Stop,
    /// Restart the daemon
    Restart,
    /// Configuration management
    Config {
        #[command(subcommand)]
        command: ConfigCommands,
    },
    /// App management
    Apps {
        #[command(subcommand)]
        command: AppsCommands,
    },
    /// Expose a local port or reverse-proxy URL to paired devices
    Expose {
        /// Port number or http(s):// URL (the URL host is sent as Host/SNI and connects to loopback)
        target: String,
        /// App name shown in the catalog (default: the page title, else app-PORT)
        #[arg(long)]
        name: Option<String>,
        /// Skip TLS certificate verification for a local/self-signed HTTPS target
        #[arg(long)]
        insecure: bool,
        /// Expire this runtime entry after this many seconds
        #[arg(long, value_name = "SECS", conflicts_with = "persist")]
        ttl: Option<u64>,
        /// Write the entry into config [[apps]] instead of runtime memory
        #[arg(long)]
        persist: bool,
        /// Print machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Remove a runtime exposed app (use `raemote apps remove` for config apps)
    Unexpose {
        /// App name
        name: String,
    },
    /// Run a discovery scan and list the resulting apps
    Discover {
        /// Print machine-readable JSON
        #[arg(long)]
        json: bool,
        /// Also list the listening sockets that were skipped, and why
        #[arg(long)]
        verbose: bool,
    },
    /// Show the daemon log
    Logs {
        /// Number of trailing lines to show
        #[arg(short = 'n', long, default_value_t = 100)]
        lines: usize,
        /// Keep printing new lines as they are written
        #[arg(short, long)]
        follow: bool,
    },
    /// Check the daemon, configuration, and connectivity
    Doctor {
        /// Print machine-readable JSON
        #[arg(long)]
        json: bool,
        /// Show extra detail (all relays and sockets)
        #[arg(long)]
        verbose: bool,
    },
    /// Download and run the official installer to update raemote
    Update {
        /// Only check for a newer release; do not install anything
        #[arg(long)]
        check: bool,
        /// Print machine-readable JSON (passed through to install.sh when installing)
        #[arg(long)]
        json: bool,
        /// Pin a release tag instead of the latest release (when installing)
        #[arg(long)]
        tag: Option<String>,
        /// Release source: auto, gitee, or github
        #[arg(long, default_value = "auto")]
        source: String,
        /// Restart the daemon now instead of waiting for live sessions to end
        #[arg(long)]
        restart_now: bool,
        /// Update a non-default install directory without asking first
        #[arg(long)]
        no_confirm: bool,
    },
}

#[derive(Subcommand)]
enum WebhookCommands {
    /// Enable the webhook listener and generate a token if needed
    Enable {
        /// Listen on all interfaces instead of loopback only
        #[arg(long, conflicts_with = "bind")]
        lan: bool,
        /// Explicit listen address (IP:port)
        #[arg(long, value_name = "ADDR")]
        bind: Option<String>,
    },
    /// Disable the webhook listener
    Disable,
    /// Show webhook configuration and listener status
    Status {
        /// Print machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Print the bearer token (keep it out of logs and shell history)
    Token,
}

#[derive(Subcommand)]
enum AlertsCommands {
    /// Manage deadline alerts
    Deadline {
        #[command(subcommand)]
        command: DeadlineCommands,
    },
    /// Show alert settings and announced state
    Status {
        /// Print machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum DeadlineCommands {
    /// Add or replace a named deadline (YYYY-MM-DD, UTC)
    Add {
        /// Deadline name (unique)
        name: String,
        /// Due date
        #[arg(long, value_name = "YYYY-MM-DD")]
        date: String,
    },
    /// List deadline alerts
    List {
        /// Print machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Remove a deadline by name
    Remove {
        /// Deadline name
        name: String,
    },
}

#[derive(Subcommand)]
enum PushCommands {
    /// Install a server-scoped relay credential for paired device(s)
    Install {
        /// Relay base URL
        #[arg(long)]
        relay_url: String,
        /// Server id issued by the relay admin API
        #[arg(long)]
        server_id: String,
        /// Paired phone: node id, unique prefix, or display name (repeatable)
        #[arg(long = "device", value_name = "DEVICE", required = true)]
        device: Vec<String>,
        /// Print machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum DevicesCommands {
    /// List paired devices
    List {
        /// Print machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Rename a paired device (display only)
    Rename {
        /// The device node id
        node_id: String,
        /// The new name (use "" to clear it)
        name: String,
    },
    /// Revoke a device's access by its node id
    Revoke {
        /// The node id to revoke
        node_id: String,
    },
    /// Change which apps a paired device may reach and whether it may use SSH
    Access {
        /// The device node id
        node_id: String,
        /// Restrict to apps on these ports (comma-separated)
        #[arg(long, value_name = "PORTS", value_delimiter = ',')]
        ports: Option<Vec<u16>>,
        /// Grant access to every app
        #[arg(long, conflicts_with = "ports")]
        all: bool,
        /// Grant SSH shell access
        #[arg(long, conflicts_with = "no_ssh")]
        ssh: bool,
        /// Withhold SSH shell access
        #[arg(long, conflicts_with = "ssh")]
        no_ssh: bool,
    },
}

#[derive(Subcommand)]
enum SshConfigCommands {
    /// Add or update a managed Host entry (for git, scp, sftp, rsync, ssh)
    Add {
        /// `[user@]<node-id|nickname|prefix>`
        target: String,
        /// SSH host alias to write (default: the server's nickname/name,
        /// else `raemote-<first 8 node-id chars>`)
        #[arg(long)]
        alias: Option<String>,
    },
    /// Remove a managed Host entry
    Remove {
        /// The host alias written by `add`
        alias: String,
    },
    /// List managed Host entries
    List {
        /// Print machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum ServersCommands {
    /// List remembered servers, most recently used first
    List {
        /// Print machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Set (or clear, with "") a server's local nickname
    #[command(alias = "nickname")]
    Rename {
        /// Full node id, unique prefix, or current nickname
        target: String,
        /// New nickname (use "" to clear it)
        nickname: String,
    },
}

#[derive(Subcommand)]
enum ServiceCommands {
    /// Install the daemon as a system service
    Install,
    /// Uninstall the daemon service
    Uninstall,
    /// Restart the installed service now (drops live connections)
    Restart,
    /// Activate newly installed binaries, waiting for live sessions to end
    /// first (used by install.sh so an upgrade never cuts its own SSH session)
    Activate {
        /// Wait this long for live sessions to end (0 = restart now)
        #[arg(long, default_value_t = 900)]
        grace_secs: u64,
        /// Detach into a new session so the worker survives an SSH disconnect
        #[arg(long, hide = true)]
        daemonize: bool,
        /// Restore these binaries if the new daemon fails to start
        #[arg(long, value_name = "DIR")]
        backup_dir: Option<PathBuf>,
    },
    /// Show service status
    Status,
}

#[derive(Subcommand)]
enum ConfigCommands {
    /// Show current configuration
    Show,
    /// Get a configuration value
    Get { key: String },
    /// Set a configuration value
    Set { key: String, value: String },
    /// Open config in editor
    Edit,
    /// Initialize default config file
    Init,
    /// Show config file path
    Path,
}

#[derive(Subcommand)]
enum AppsCommands {
    /// List configured apps
    List,
    /// Add an app
    Add {
        /// App name
        name: String,
        /// Port number
        port: u16,
    },
    /// Remove an app
    Remove {
        /// App name
        name: String,
    },
    /// Hide a discovered app (by name or host:port) from the catalog
    Hide {
        /// App name, host:port, or a bare loopback port
        target: String,
    },
    /// Unhide a previously hidden origin
    Unhide {
        /// host:port or a bare loopback port
        target: String,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    // The update worker is deliberately detached: `install.sh` starts it from
    // an SSH session that is served by the very daemon being replaced. A
    // SIGHUP when that session ends must not kill the worker halfway through
    // the swap. This runs before Tokio starts any threads, so the fork used
    // when this process is already a process-group leader is safe.
    if let Commands::Service {
        command: ServiceCommands::Activate {
            daemonize: true, ..
        },
    } = &cli.command
    {
        detach_session();
    }

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to start the async runtime")?
        .block_on(run(cli))
}

/// Leave the controlling terminal and become a session leader.
///
/// `setsid(2)` fails when the process is already a process-group leader — the
/// usual case when a shell runs a command in the foreground. Forking once makes
/// the child eligible; the parent exits immediately so the caller (and the SSH
/// session) is not held open. This is a best effort: the worker also ignores
/// SIGHUP through `nohup`, and even without a new session the install has
/// already swapped the binaries, so a later service start picks them up.
#[cfg(unix)]
fn detach_session() {
    // SAFETY: this runs at the start of `main`, before the Tokio runtime or any
    // other thread exists. The child continues with a single-threaded copy of
    // the process; the parent exits without running duplicated destructors.
    unsafe {
        if libc::setsid() == -1 {
            match libc::fork() {
                -1 => {}
                0 => {
                    let _ = libc::setsid();
                }
                _ => libc::_exit(0),
            }
        }
    }
}

#[cfg(not(unix))]
fn detach_session() {}

async fn run(cli: Cli) -> Result<()> {
    maybe_notify_update(&cli.command).await;
    match cli.command {
        Commands::Status { json } => cmd_status(json).await,
        Commands::Reload => cmd_reload().await,
        Commands::Pair {
            no_refresh,
            json,
            ttl,
            ports,
            all,
            ssh,
            no_ssh,
        } => {
            let allow_ssh = if ssh {
                Some(true)
            } else if no_ssh {
                Some(false)
            } else {
                None
            };
            cmd_pair(no_refresh, json, ttl, ports, all, allow_ssh).await
        }
        Commands::Connect {
            target,
            port,
            no_open,
        } => raemote::connector::run(target.as_deref(), port, !no_open).await,
        Commands::Ssh { target, proxy } => raemote::ssh_client::run(&target, proxy).await,
        Commands::SshConfig { command } => match command {
            SshConfigCommands::Add { target, alias } => cmd_ssh_config_add(&target, alias.as_deref()),
            SshConfigCommands::Remove { alias } => cmd_ssh_config_remove(&alias),
            SshConfigCommands::List { json } => cmd_ssh_config_list(json),
        },
        Commands::Notify {
            device_id,
            all,
            title,
            content,
            app,
            path,
            ssh,
            user,
            ttl,
            collapse,
            private,
            dry_run,
            id,
            json,
        } => {
            cmd_notify(
                device_id, all, title, content, app, path, ssh, user, ttl, collapse, private,
                dry_run, id, json,
            )
            .await
        }
        Commands::Webhook { command } => match command {
            WebhookCommands::Enable { lan, bind } => cmd_webhook_enable(lan, bind).await,
            WebhookCommands::Disable => cmd_webhook_disable().await,
            WebhookCommands::Status { json } => cmd_webhook_status(json).await,
            WebhookCommands::Token => cmd_webhook_token(),
        },
        Commands::Alerts { command } => match command {
            AlertsCommands::Deadline { command } => match command {
                DeadlineCommands::Add { name, date } => cmd_alerts_deadline_add(&name, &date).await,
                DeadlineCommands::List { json } => cmd_alerts_deadline_list(json),
                DeadlineCommands::Remove { name } => cmd_alerts_deadline_remove(&name).await,
            },
            AlertsCommands::Status { json } => cmd_alerts_status(json),
        },
        Commands::Servers { command } => match command {
            ServersCommands::List { json } => cmd_servers_list(json),
            ServersCommands::Rename { target, nickname } => cmd_servers_rename(&target, &nickname),
        },
        Commands::Devices { command } => match command {
            DevicesCommands::List { json } => cmd_devices_list(json).await,
            DevicesCommands::Rename { node_id, name } => cmd_devices_rename(&node_id, &name).await,
            DevicesCommands::Revoke { node_id } => cmd_devices_revoke(&node_id).await,
            DevicesCommands::Access {
                node_id,
                ports,
                all,
                ssh,
                no_ssh,
            } => {
                let allow_ssh = if ssh {
                    Some(true)
                } else if no_ssh {
                    Some(false)
                } else {
                    None
                };
                cmd_devices_access(&node_id, ports, all, allow_ssh).await
            }
        },
        Commands::Push { command } => match command {
            PushCommands::Install {
                relay_url,
                server_id,
                device,
                json,
            } => cmd_push_install(relay_url, server_id, device, json).await,
        },
        Commands::Service { command } => match command {
            ServiceCommands::Install => cmd_service_install(),
            ServiceCommands::Uninstall => cmd_service_uninstall(),
            ServiceCommands::Restart => cmd_service_restart(),
            ServiceCommands::Activate {
                grace_secs,
                backup_dir,
                ..
            } => cmd_service_activate(grace_secs, backup_dir).await,
            ServiceCommands::Status => cmd_service_status(),
        },
        Commands::Start => cmd_start(),
        Commands::Stop => cmd_stop().await,
        Commands::Restart => cmd_restart().await,
        Commands::Config { command } => match command {
            ConfigCommands::Show => cmd_config_show(),
            ConfigCommands::Get { key } => cmd_config_get(&key),
            ConfigCommands::Set { key, value } => cmd_config_set(&key, &value).await,
            ConfigCommands::Edit => cmd_config_edit(),
            ConfigCommands::Init => cmd_config_init(),
            ConfigCommands::Path => cmd_config_path(),
        },
        Commands::Apps { command } => match command {
            AppsCommands::List => cmd_apps_list().await,
            AppsCommands::Add { name, port } => cmd_apps_add(&name, port).await,
            AppsCommands::Remove { name } => cmd_apps_remove(&name).await,
            AppsCommands::Hide { target } => cmd_apps_hide(&target).await,
            AppsCommands::Unhide { target } => cmd_apps_unhide(&target).await,
        },
        Commands::Expose {
            target,
            name,
            insecure,
            ttl,
            persist,
            json,
        } => cmd_expose(&target, name.as_deref(), insecure, ttl, persist, json).await,
        Commands::Unexpose { name } => cmd_unexpose(&name).await,
        Commands::Discover { json, verbose } => cmd_discover(json, verbose).await,
        Commands::Logs { lines, follow } => cmd_logs(lines, follow).await,
        Commands::Doctor { json, verbose } => cmd_doctor(json, verbose).await,
        Commands::Update {
            check,
            json,
            tag,
            source,
            restart_now,
            no_confirm,
        } => cmd_update(check, json, tag, source, restart_now, no_confirm).await,
    }
}

// ---------------------------------------------------------------------------
// IPC helpers
// ---------------------------------------------------------------------------

fn load_ipc_token() -> Result<String> {
    let path = ipc::daemon_json_path()?;
    let info = ipc::read_daemon_json(&path)
        .with_context(|| "daemon not running (no daemon.json found)")?;
    Ok(info.ipc_token)
}

/// Whether a live daemon is reachable. `daemon.json` can be left behind by a
/// daemon that died without cleanup, so verify the IPC socket actually accepts
/// a connection rather than trusting the file's existence.
fn daemon_running() -> bool {
    let path = match ipc::daemon_json_path() {
        Ok(p) => p,
        Err(_) => return false,
    };
    if ipc::read_daemon_json(&path).is_err() {
        return false;
    }
    let socket = match ipc::socket_path() {
        Ok(s) => s,
        Err(_) => return false,
    };
    #[cfg(unix)]
    {
        std::os::unix::net::UnixStream::connect(&socket).is_ok()
    }
    #[cfg(not(unix))]
    {
        let _ = socket;
        true
    }
}

/// Version recorded by the running daemon in `daemon.json`.
///
/// Only meaningful while [`daemon_running`] is true; a daemon killed without
/// cleanup leaves the file behind.
fn running_daemon_version() -> Option<String> {
    let path = ipc::daemon_json_path().ok()?;
    ipc::read_daemon_json(&path).ok().map(|info| info.version)
}

fn update_check_disabled() -> bool {
    matches!(
        std::env::var("RAEMOTE_NO_UPDATE_CHECK").as_deref(),
        Ok("1") | Ok("true") | Ok("yes")
    )
}

/// Show a once-a-day update hint without slowing down ordinary commands.
///
/// The network is only touched when the cache says the daily check is due; a
/// failed check retries after an hour. The notice goes to stderr so `--json`
/// output on stdout stays clean.
async fn maybe_notify_update(command: &Commands) {
    if update_check_disabled()
        || matches!(command, Commands::Update { .. })
        || matches!(
            command,
            Commands::Service {
                command: ServiceCommands::Activate { .. }
            }
        )
    {
        return;
    }

    let Ok(path) = raemote::update::cache_path() else {
        return;
    };
    let now = unix_now();
    let current = raemote::update::current_version();
    let mut cache = raemote::update::load_cache(&path);

    if raemote::update::is_due(&cache, now) {
        match raemote::update::fetch_latest_version("auto").await {
            Ok((latest, _source)) => raemote::update::record_success(&mut cache, &latest, now),
            Err(_) => raemote::update::record_failure(&mut cache, now),
        }
        let _ = raemote::update::save_cache(&path, &cache);
    }

    let Some(latest) = cache.latest_version.as_deref() else {
        return;
    };
    if !raemote::update::is_newer(latest, current)
        || cache.notified_version.as_deref() == Some(latest)
    {
        return;
    }

    let latest = latest.to_string();
    raemote::update::mark_notified(&mut cache, &latest);
    let _ = raemote::update::save_cache(&path, &cache);
    eprintln!("raemote {latest} is available (you have {current}); run `raemote update`.");
}

fn same_path(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

/// Whether `dir` is the installer's official default (`$HOME/.local/bin`).
fn is_default_bin_dir_with_home(dir: &Path, home: Option<&Path>) -> bool {
    let Some(home) = home else {
        return false;
    };
    same_path(dir, &home.join(".local").join("bin"))
}

fn is_default_bin_dir(dir: &Path) -> bool {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    is_default_bin_dir_with_home(dir, home.as_deref())
}

/// Whether this user can create a file in `dir` — the permission install.sh's
/// stage-and-rename needs.
fn dir_is_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(
        ".raemote-write-test-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(file) => {
            drop(file);
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// Ask before updating a directory that is not the installer's default.
fn confirm_custom_bin_dir(dir: &Path) -> Result<bool> {
    use std::io::{IsTerminal, Write};

    if !std::io::stdin().is_terminal() {
        anyhow::bail!(
            "raemote is installed in {} (not the default ~/.local/bin).\n\
             Re-run with `raemote update --no-confirm` to update that directory without a prompt.",
            dir.display()
        );
    }

    eprint!(
        "raemote is installed in {} (not the default ~/.local/bin).\n\
         Update the binaries in this directory? [y/N] ",
        dir.display()
    );
    std::io::stderr().flush().ok();
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    let answer = answer.trim().to_ascii_lowercase();
    Ok(answer == "y" || answer == "yes")
}

async fn cmd_update(
    check: bool,
    json: bool,
    tag: Option<String>,
    source: String,
    restart_now: bool,
    no_confirm: bool,
) -> Result<()> {
    if !matches!(source.as_str(), "auto" | "gitee" | "github") {
        anyhow::bail!("invalid --source '{source}' (expected auto|gitee|github)");
    }

    let exe = std::env::current_exe().context("failed to find the current executable")?;
    let bin_dir = exe
        .parent()
        .context("failed to find the install directory")?;
    let custom_bin_dir = !is_default_bin_dir(bin_dir);
    if !check && custom_bin_dir && !dir_is_writable(bin_dir) {
        anyhow::bail!(
            "raemote is installed in {} (not the default ~/.local/bin), and this user cannot write to that directory.\n\
             Reinstall into the default directory with:\n  curl -fsSL https://github.com/raemote/raemote_cli/raw/main/install.sh | sh\n\
             (or run `raemote update` as a user who can write there)",
            bin_dir.display()
        );
    }

    let release = match raemote::update::check_for_update(&source).await {
        Ok(release) => Some(release),
        Err(err) if check => return Err(err),
        Err(err) => {
            eprintln!(
                "warning: could not check the latest release ({err:#}); \
                 letting the installer resolve it"
            );
            None
        }
    };

    if check {
        let release = release.expect("a failed check returned above");
        if json {
            println!("{}", serde_json::to_string(&release)?);
        } else {
            println!("current: {}", release.current);
            println!("latest : {}", release.latest);
            if release.update_available {
                println!("update available — run `raemote update`");
            } else {
                println!("up to date");
            }
        }
        return Ok(());
    }

    if let Some(release) = &release
        && !release.update_available
        && tag.is_none()
    {
        if json {
            println!("{}", serde_json::to_string(release)?);
        } else {
            println!("raemote {} is already the latest version", release.current);
        }
        return Ok(());
    }

    if custom_bin_dir {
        if no_confirm {
            eprintln!(
                "note: updating {} (not the default ~/.local/bin; --no-confirm)",
                bin_dir.display()
            );
        } else if !confirm_custom_bin_dir(bin_dir)? {
            eprintln!("update cancelled; nothing was changed");
            return Ok(());
        }
    }

    let temp = raemote::update::UpdateTempDir::new()?;
    let script = temp.path().join("install.sh");
    let url = raemote::update::download_install_script(&source, &script).await?;
    eprintln!("using installer from {url}");
    raemote::update::run_installer(&script, bin_dir, &source, tag.as_deref(), restart_now, json)
        .await?;

    if let Some(release) = release
        && let Ok(path) = raemote::update::cache_path()
    {
        let mut cache = raemote::update::load_cache(&path);
        raemote::update::record_success(&mut cache, &release.latest, unix_now());
        raemote::update::mark_notified(&mut cache, &release.latest);
        let _ = raemote::update::save_cache(&path, &cache);
    }
    Ok(())
}

async fn ipc_request(req: Request) -> Result<Response> {
    let token = load_ipc_token()?;
    let socket = ipc::socket_path()?;
    let mut client = IpcClient::connect(&socket, &token).await?;
    client.request(req).await
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

async fn cmd_status(json: bool) -> Result<()> {
    if !daemon_running() {
        eprintln!("daemon is not running");
        std::process::exit(1);
    }
    match ipc_request(Request::Status).await? {
        Response::Status(mut s) => {
            // An older daemon does not send its version in StatusResponse; its
            // daemon.json still records it. Comparing that with this binary's
            // version is what makes a deferred upgrade visible instead of
            // looking like it silently did nothing.
            if s.version.is_empty() {
                s.version = running_daemon_version().unwrap_or_default();
            }
            let binary_version = env!("CARGO_PKG_VERSION");
            let update_pending = !s.version.is_empty() && s.version != binary_version;
            if json {
                let mut value = serde_json::to_value(&s)?;
                if let Some(obj) = value.as_object_mut() {
                    obj.insert("binary_version".into(), binary_version.into());
                    obj.insert("update_pending".into(), update_pending.into());
                }
                println!("{}", serde_json::to_string(&value)?);
                return Ok(());
            }
            println!("name       : {}", s.name);
            println!("node id    : {}", s.node_id);
            if update_pending {
                println!(
                    "version    : {} running, {} installed (update pending — it activates \
                     when no device is connected; 'raemote service restart' applies now)",
                    s.version, binary_version
                );
            } else {
                println!("version    : {binary_version}");
            }
            println!("uptime     : {}s", s.uptime_secs);
            println!("config     : {}", s.config_path);
            println!("paired     : {} device(s)", s.authorized_count);
            println!("connected  : {} live connection(s)", s.active_connections);
            println!(
                "limiters   : {} cached (one per connected device)",
                s.cached_limiters
            );
            println!("discovered : {} app(s)", s.discovered_count);
            if s.sshd_enabled {
                println!("sshd       : enabled (127.0.0.1:{})", s.sshd_port);
            } else {
                println!("sshd       : disabled");
            }
            if s.webhook_enabled {
                println!("webhook    : enabled on {}", s.webhook_bind);
            } else {
                println!("webhook    : disabled");
            }
            if s.push_enabled {
                println!(
                    "push       : enabled ({} credential(s), {} registered device(s))",
                    s.push_credentials.len(),
                    s.push_registered_count
                );
                if s.push_credentials.is_empty() {
                    println!(
                        "push relay : no credential installed (enable notifications from a paired phone)"
                    );
                }
                for credential in &s.push_credentials {
                    println!(
                        "push relay : {} (server {})",
                        credential.relay_url, credential.server_id
                    );
                    match &credential.entitlement {
                        Some(snapshot) => {
                            let valid_until = snapshot
                                .entitlement
                                .valid_until
                                .map(|end| format!(", valid until {end}"))
                                .unwrap_or_default();
                            println!(
                                "push plan  : {} / {}{} (up to {}/day)",
                                snapshot.entitlement.plan,
                                snapshot.entitlement.status,
                                valid_until,
                                snapshot.entitlement.limits.push_per_day
                            );
                        }
                        None => println!(
                            "push plan  : unknown (waiting for the entitlement refresh)"
                        ),
                    }
                    if let Some(error) = &credential.entitlement_error {
                        println!("push plan  : refresh failed: {error}");
                    }
                }
                if let Some(error) = &s.push_last_error {
                    println!("push error : {error}");
                }
            } else {
                println!("push       : disabled");
            }
            match s.token_expires_at_unix {
                Some(exp) if exp > unix_now() => {
                    println!(
                        "pairing    : expires in {}",
                        humanize_duration(exp - unix_now())
                    )
                }
                _ => println!("pairing    : no active token (run `raemote pair`)"),
            }
            if let Some(relay) = s.relay_urls.first() {
                println!("relay      : {relay}");
            }
            match s.relay_connected {
                Some(true) => println!("relay state: connected"),
                Some(false) => {
                    println!("relay state: not connected (watchdog will rebuild if it lasts)")
                }
                None => println!("relay state: selecting a relay"),
            }
            match &s.endpoint_last_restart {
                Some(restart) => println!(
                    "watchdog   : {} rebuild(s), last {} at {}",
                    s.endpoint_restarts,
                    restart.reason,
                    humanize_unix(restart.at_unix)
                ),
                None => println!(
                    "watchdog   : armed, 0 rebuilds (endpoint up {})",
                    humanize_duration(s.endpoint_uptime_secs)
                ),
            }
            Ok(())
        }
        resp => Err(anyhow::anyhow!("unexpected response: {resp:?}")),
    }
}

async fn cmd_reload() -> Result<()> {
    if !daemon_running() {
        eprintln!("daemon is not running");
        std::process::exit(1);
    }
    // First, write the current config to disk (in case CLI modified it).
    let config_path = config::config_path(None)?;
    let cfg = config::load(&config_path)?;
    config::validate(&cfg)?;

    match ipc_request(Request::Reload).await? {
        Response::Reload(r) => {
            if r.applied {
                println!("config reloaded");
                if !r.restart_required.is_empty() {
                    println!("restart required for: {}", r.restart_required.join(", "));
                }
            } else {
                eprintln!("reload failed");
            }
            Ok(())
        }
        resp => Err(anyhow::anyhow!("unexpected response: {resp:?}")),
    }
}

/// Current unix time in whole seconds.
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Humanize a duration in seconds (for example `45s`, `4m 58s`, `3h 12m`, `42d`).
fn humanize_duration(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m {}s", secs / 60, secs % 60)
    } else if secs < 86_400 {
        format!("{}h {}m", secs / 3600, (secs % 3600) / 60)
    } else if secs < 31_536_000 {
        format!("{}d", secs / 86_400)
    } else {
        format!("~{:.1} years", secs as f64 / 31_536_000.0)
    }
}

/// Format a past unix timestamp relative to now (for example `3m 12s ago`).
fn humanize_unix(ts: u64) -> String {
    let now = unix_now();
    if ts >= now {
        "just now".to_string()
    } else {
        format!("{} ago", humanize_duration(now - ts))
    }
}

/// Format a device scope for display.
fn format_scope(scope: &raemote::auth::Scope) -> String {
    match scope {
        raemote::auth::Scope::All => "all apps".to_string(),
        raemote::auth::Scope::Ports(ports) => {
            if ports.is_empty() {
                "no apps".to_string()
            } else {
                let list: Vec<String> = ports.iter().map(u16::to_string).collect();
                format!("ports {}", list.join(", "))
            }
        }
    }
}

async fn cmd_pair(
    no_refresh: bool,
    json: bool,
    ttl: Option<u64>,
    ports: Option<Vec<u16>>,
    all: bool,
    allow_ssh: Option<bool>,
) -> Result<()> {
    if !daemon_running() {
        eprintln!("daemon is not running");
        std::process::exit(1);
    }
    let req = if no_refresh {
        Request::GetToken
    } else {
        Request::RefreshToken {
            ttl_secs: ttl,
            allow_ports: ports,
            full_access: all,
            allow_ssh,
        }
    };
    match ipc_request(req).await? {
        Response::Token(t) => {
            if json {
                println!("{}", serde_json::to_string(&t)?);
                return Ok(());
            }

            let now = unix_now();
            let remaining = t.expires_at_unix.saturating_sub(now);

            println!("link    : {}", t.uri);
            if remaining == 0 {
                println!("expires : already expired — run `raemote pair` to mint a new one");
            } else {
                println!(
                    "expires : in {} (unix {})",
                    humanize_duration(remaining),
                    t.expires_at_unix
                );
            }
            println!("access  : {}", format_scope(&t.scope));
            println!("ssh     : {}", if t.ssh { "granted" } else { "off" });
            println!("note    : one link can pair more than one device until it expires");

            // Render QR code
            match qrcode::QrCode::new(t.uri.as_bytes()) {
                Ok(code) => {
                    let qr = code
                        .render::<qrcode::render::unicode::Dense1x2>()
                        .quiet_zone(true)
                        .build();
                    println!("\n{qr}");
                }
                Err(e) => println!("\n(could not render QR code: {e})"),
            }
            println!("In the Raemote app, tap +, then scan the code above or paste the link.");
            Ok(())
        }
        Response::Error(message) => Err(anyhow::anyhow!("{message}")),
        resp => Err(anyhow::anyhow!("unexpected response: {resp:?}")),
    }
}

fn cmd_ssh_config_add(target: &str, alias: Option<&str>) -> Result<()> {
    let entry = raemote::ssh_config::add(target, alias)?;
    let path = raemote::ssh_config::config_path()?;
    let user = match entry.user.as_deref() {
        Some(user) => format!(" (user {user})"),
        None => String::new(),
    };
    println!(
        "wrote {} entry {:?}{user} -> {}\n  ssh {}\n  git clone {}:/path/to/repo",
        path.display(),
        entry.alias,
        entry.node,
        entry.alias,
        entry.alias
    );
    Ok(())
}

fn cmd_ssh_config_remove(alias: &str) -> Result<()> {
    let path = raemote::ssh_config::config_path()?;
    if raemote::ssh_config::remove(alias)? {
        println!("removed {} entry {alias:?}", path.display());
        Ok(())
    } else {
        anyhow::bail!("{} has no raemote-managed Host {alias:?}", path.display())
    }
}

fn cmd_ssh_config_list(json: bool) -> Result<()> {
    let entries = raemote::ssh_config::list()?;
    if json {
        println!("{}", serde_json::to_string_pretty(&entries)?);
        return Ok(());
    }
    if entries.is_empty() {
        println!("no raemote SSH aliases yet");
        println!("Add one with `raemote ssh-config add <server>`.");
        return Ok(());
    }
    println!("{} raemote SSH alias(es):", entries.len());
    for entry in entries {
        let target = match entry.user.as_deref() {
            Some(user) => format!("{user}@{}", entry.node),
            None => entry.node.clone(),
        };
        println!("  {:<24} -> {target}", entry.alias);
    }
    println!();
    println!("Use them like any SSH host: `ssh <alias>`, `git clone <alias>:/path/to/repo`.");
    Ok(())
}

fn cmd_servers_list(json: bool) -> Result<()> {
    let servers = raemote::connector::known_servers()?;
    if json {
        println!("{}", serde_json::to_string_pretty(&servers)?);
        return Ok(());
    }
    if servers.is_empty() {
        println!("no servers remembered yet");
        println!("Use `raemote connect <link>` or `raemote ssh <node-id>` once to remember one.");
        return Ok(());
    }

    println!("{} remembered server(s):", servers.len());
    println!("  {:<24} {:<16} NODE ID", "NAME", "LAST USED");
    for server in servers {
        let label = match (&server.nickname, &server.server_name) {
            (Some(nickname), Some(name)) if nickname != name => {
                format!("{nickname} ({name})")
            }
            (Some(nickname), _) => nickname.clone(),
            (None, Some(name)) => name.clone(),
            (None, None) => "-".to_string(),
        };
        let last_used = if server.last_used == 0 {
            "unknown".to_string()
        } else {
            humanize_unix(server.last_used)
        };
        println!("  {label:<24} {last_used:<16} {}", server.node);
    }
    println!();
    println!("`connect` and `ssh` accept a nickname or any unique node-id prefix.");
    Ok(())
}

fn cmd_servers_rename(target: &str, nickname: &str) -> Result<()> {
    let server = raemote::connector::rename_server(target, nickname)?;
    if nickname.trim().is_empty() {
        println!("cleared the nickname for {}", server.node);
    } else {
        println!(
            "named {} {:?}; `raemote connect` and `raemote ssh` can now use it",
            server.node,
            nickname.trim()
        );
    }
    Ok(())
}

async fn cmd_devices_list(json: bool) -> Result<()> {
    if !daemon_running() {
        eprintln!("daemon is not running");
        std::process::exit(1);
    }
    match ipc_request(Request::ListAuthorized).await? {
        Response::Devices(devices) => {
            if json {
                println!("{}", serde_json::to_string_pretty(&devices)?);
                return Ok(());
            }
            if devices.is_empty() {
                println!("no paired devices yet");
                println!("Pair one with `raemote pair`.");
            } else {
                println!("{} paired device(s):", devices.len());
                for device in &devices {
                    println!(
                        "  {:<24} {}  [{}]{} {}",
                        device.name,
                        device.node_id,
                        format_scope(&device.access),
                        if device.push_registered { "  push" } else { "" },
                        if device.ssh { "ssh" } else { "no-ssh" }
                    );
                }
            }
            Ok(())
        }
        resp => Err(anyhow::anyhow!("unexpected response: {resp:?}")),
    }
}

async fn cmd_devices_rename(node_id: &str, name: &str) -> Result<()> {
    if !daemon_running() {
        eprintln!("daemon is not running");
        std::process::exit(1);
    }
    let node_id = node_id.trim();
    if node_id.is_empty() {
        return Err(anyhow::anyhow!("no node id given"));
    }
    let request = Request::RenameAuthorized {
        node_id: node_id.to_string(),
        name: name.to_string(),
    };
    match ipc_request(request).await? {
        Response::Ok => {
            if name.trim().is_empty() {
                println!("cleared the name of {node_id}");
            } else {
                println!("renamed {node_id} to \"{}\"", name.trim());
            }
            Ok(())
        }
        Response::Error(message) => Err(anyhow::anyhow!("{message}")),
        resp => Err(anyhow::anyhow!("unexpected response: {resp:?}")),
    }
}

async fn cmd_devices_revoke(node_id: &str) -> Result<()> {
    if !daemon_running() {
        eprintln!("daemon is not running");
        std::process::exit(1);
    }
    let node_id = node_id.trim();
    if node_id.is_empty() {
        return Err(anyhow::anyhow!("no node id given"));
    }
    let request = Request::RevokeAuthorized {
        node_id: node_id.to_string(),
    };
    match ipc_request(request).await? {
        Response::Ok => {
            println!("revoked device {node_id}");
            Ok(())
        }
        Response::Error(message) => Err(anyhow::anyhow!("{message}")),
        resp => Err(anyhow::anyhow!("unexpected response: {resp:?}")),
    }
}

async fn cmd_devices_access(
    node_id: &str,
    ports: Option<Vec<u16>>,
    all: bool,
    allow_ssh: Option<bool>,
) -> Result<()> {
    if !daemon_running() {
        eprintln!("daemon is not running");
        std::process::exit(1);
    }
    let node_id = node_id.trim();
    if node_id.is_empty() {
        return Err(anyhow::anyhow!("no node id given"));
    }
    // Exactly one of --ports or --all, but either may be omitted when only
    // changing the SSH grant.
    if all && ports.is_some() {
        return Err(anyhow::anyhow!("--all and --ports are mutually exclusive"));
    }
    if !all && ports.is_none() && allow_ssh.is_none() {
        return Err(anyhow::anyhow!(
            "specify --ports <port,...>, --all, --ssh, or --no-ssh"
        ));
    }
    let scope = if all {
        Some(raemote::auth::Scope::All)
    } else {
        ports.map(|p| raemote::auth::scope_from_ports(Some(p)))
    };
    let allow_ports = scope
        .as_ref()
        .and_then(|s| s.ports())
        .map(|set| set.iter().copied().collect::<Vec<u16>>());
    let full_access = matches!(scope, Some(raemote::auth::Scope::All));
    let request = Request::SetDeviceAccess {
        node_id: node_id.to_string(),
        allow_ports,
        full_access,
        allow_ssh,
    };
    match ipc_request(request).await? {
        Response::Ok => {
            let mut parts = Vec::new();
            if let Some(scope) = scope {
                parts.push(format_scope(&scope));
            }
            if let Some(ssh) = allow_ssh {
                parts.push(if ssh {
                    "ssh granted".into()
                } else {
                    "ssh off".into()
                });
            }
            println!("set access for {node_id} to: {}", parts.join(", "));
            Ok(())
        }
        Response::Error(message) => Err(anyhow::anyhow!("{message}")),
        resp => Err(anyhow::anyhow!("unexpected response: {resp:?}")),
    }
}

#[allow(clippy::too_many_arguments)]
async fn cmd_notify(
    device_id: Option<String>,
    all: bool,
    title: String,
    content: String,
    app: Option<String>,
    path: Option<String>,
    ssh: bool,
    user: Option<String>,
    ttl: Option<u64>,
    collapse: Option<String>,
    private: bool,
    dry_run: bool,
    message_id: Option<String>,
    json: bool,
) -> Result<()> {
    if !daemon_running() {
        eprintln!("daemon is not running");
        std::process::exit(1);
    }
    let target = if let Some(app) = app {
        Some(raemote::push::envelope::NotifyTarget::App {
            name: app,
            path: path.unwrap_or_else(|| "/".to_string()),
        })
    } else if ssh {
        Some(raemote::push::envelope::NotifyTarget::Ssh { user })
    } else {
        None
    };
    if all {
        let request = Request::NotifyAll {
            title,
            content,
            target,
            ttl_secs: ttl,
            collapse,
            private,
            dry_run,
        };
        return match ipc_request(request).await? {
            Response::NotifyAll(outcome) => {
                if json {
                    println!("{}", serde_json::to_string_pretty(&outcome)?);
                    return Ok(());
                }
                for result in &outcome.results {
                    if result.ok {
                        println!(
                            "sent {} to {} ({}){}",
                            result.id.as_deref().unwrap_or("?"),
                            result.name,
                            result.device,
                            result
                                .remaining
                                .map(|r| format!(", {r} left today"))
                                .unwrap_or_default()
                        );
                    } else {
                        println!(
                            "failed {} ({}): {}",
                            result.name,
                            result.device,
                            result.error.as_deref().unwrap_or("unknown error")
                        );
                    }
                }
                println!("{} delivered, {} failed", outcome.delivered, outcome.failed);
                Ok(())
            }
            Response::Error(message) => Err(anyhow::anyhow!("{message}")),
            resp => Err(anyhow::anyhow!("unexpected response: {resp:?}")),
        };
    }
    let device_id = device_id.unwrap_or_default();
    let request = Request::Notify {
        device_id,
        title,
        content,
        target,
        ttl_secs: ttl,
        collapse,
        private,
        dry_run,
        message_id,
    };
    match ipc_request(request).await? {
        Response::Notify(outcome) => {
            if json {
                println!("{}", serde_json::to_string_pretty(&outcome)?);
                return Ok(());
            }
            if outcome.dry_run {
                println!(
                    "dry run: id {}, {} bytes, expires in {}s; relay not contacted",
                    outcome.id,
                    outcome.payload_size,
                    outcome.exp.saturating_sub(unix_now())
                );
            } else {
                println!(
                    "sent notification {} to device {} ({} bytes){}",
                    outcome.id,
                    outcome.device_id,
                    outcome.payload_size,
                    outcome
                        .remaining
                        .map(|r| format!(", {r} left today"))
                        .unwrap_or_default()
                );
            }
            Ok(())
        }
        Response::Error(message) => Err(anyhow::anyhow!("{message}")),
        resp => Err(anyhow::anyhow!("unexpected response: {resp:?}")),
    }
}

// ---------------------------------------------------------------------------
// Webhook commands
// ---------------------------------------------------------------------------

async fn cmd_webhook_enable(lan: bool, bind: Option<String>) -> Result<()> {
    let path = config::config_path(None)?;
    let mut cfg = config::load(&path)?;
    let generated = cfg.webhook.token.is_empty();
    if generated {
        cfg.webhook.token = (0..32)
            .map(|_| format!("{:02x}", rand::random::<u8>()))
            .collect();
    }
    if lan {
        cfg.webhook.bind = "0.0.0.0:7789".to_string();
    } else if let Some(bind) = bind {
        cfg.webhook.bind = bind.trim().to_string();
    }
    cfg.webhook.enabled = true;
    config::validate(&cfg)?;
    config::save(&cfg, &path)?;
    if generated {
        println!("generated a webhook token (view it with `raemote webhook token`)");
    }
    println!("webhook enabled on {}", cfg.webhook.bind);
    if cfg
        .webhook
        .bind
        .parse::<std::net::SocketAddr>()
        .is_ok_and(|addr| !addr.ip().is_loopback())
    {
        println!("note: listening beyond loopback; the bearer token is the only gate");
    }
    if daemon_running() {
        println!("restarting daemon to apply...");
        cmd_restart().await?;
    }
    Ok(())
}

async fn cmd_webhook_disable() -> Result<()> {
    let path = config::config_path(None)?;
    let mut cfg = config::load(&path)?;
    cfg.webhook.enabled = false;
    config::validate(&cfg)?;
    config::save(&cfg, &path)?;
    println!("webhook disabled");
    if daemon_running() {
        println!("restarting daemon to apply...");
        cmd_restart().await?;
    }
    Ok(())
}

fn cmd_webhook_token() -> Result<()> {
    let path = config::config_path(None)?;
    let cfg = config::load(&path)?;
    if cfg.webhook.token.is_empty() {
        return Err(anyhow::anyhow!(
            "no webhook token set; run `raemote webhook enable` first"
        ));
    }
    println!("{}", cfg.webhook.token);
    Ok(())
}

async fn cmd_webhook_status(json: bool) -> Result<()> {
    let path = config::config_path(None)?;
    let cfg = config::load(&path)?;
    let daemon = daemon_running();
    let listening = if daemon && cfg.webhook.enabled {
        match cfg.webhook.bind.parse::<std::net::SocketAddr>() {
            Ok(addr) => {
                let probe_ip = if addr.ip().is_unspecified() {
                    if addr.is_ipv4() {
                        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
                    } else {
                        std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
                    }
                } else {
                    addr.ip()
                };
                let probe = std::net::SocketAddr::new(probe_ip, addr.port());
                tokio::time::timeout(
                    Duration::from_millis(500),
                    tokio::net::TcpStream::connect(probe),
                )
                .await
                .is_ok_and(|result| result.is_ok())
            }
            Err(_) => false,
        }
    } else {
        false
    };
    let url = format!("http://{}/v1/notify", cfg.webhook.bind);
    if json {
        let value = serde_json::json!({
            "enabled": cfg.webhook.enabled,
            "bind": cfg.webhook.bind,
            "url": url,
            "token_set": !cfg.webhook.token.is_empty(),
            "daemon_running": daemon,
            "listening": listening,
        });
        println!("{}", serde_json::to_string_pretty(&value)?);
        return Ok(());
    }
    println!(
        "webhook  : {}",
        if cfg.webhook.enabled {
            "enabled"
        } else {
            "disabled"
        }
    );
    println!("bind     : {}", cfg.webhook.bind);
    println!("url      : {url}");
    println!(
        "token    : {}",
        if cfg.webhook.token.is_empty() {
            "unset"
        } else {
            "set"
        }
    );
    println!(
        "listener : {}",
        if !cfg.webhook.enabled {
            "off"
        } else if !daemon {
            "daemon not running"
        } else if listening {
            "listening"
        } else {
            "not reachable (restart the daemon?)"
        }
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Alerts commands
// ---------------------------------------------------------------------------

async fn reload_after_config_change() -> Result<()> {
    if daemon_running()
        && let Ok(Response::Reload(reloaded)) = ipc_request(Request::Reload).await
        && !reloaded.restart_required.is_empty()
    {
        println!(
            "note: restart required for: {}",
            reloaded.restart_required.join(", ")
        );
    }
    Ok(())
}

async fn cmd_alerts_deadline_add(name: &str, date: &str) -> Result<()> {
    let name = name.trim();
    if name.is_empty() {
        return Err(anyhow::anyhow!("deadline name must not be empty"));
    }
    raemote::alerts::parse_date(date.trim()).map_err(|err| anyhow::anyhow!("{err}"))?;
    let path = config::config_path(None)?;
    let mut cfg = config::load(&path)?;
    let deadline = config::DeadlineConfig {
        name: name.to_string(),
        date: date.trim().to_string(),
    };
    if let Some(existing) = cfg
        .alerts
        .deadlines
        .iter_mut()
        .find(|deadline| deadline.name == name)
    {
        existing.date = deadline.date.clone();
    } else {
        cfg.alerts.deadlines.push(deadline.clone());
    }
    config::validate(&cfg)?;
    config::save(&cfg, &path)?;
    println!("deadline {name} set for {}", deadline.date);
    reload_after_config_change().await
}

async fn cmd_alerts_deadline_remove(name: &str) -> Result<()> {
    let name = name.trim();
    let path = config::config_path(None)?;
    let mut cfg = config::load(&path)?;
    let before = cfg.alerts.deadlines.len();
    cfg.alerts
        .deadlines
        .retain(|deadline| deadline.name != name);
    if cfg.alerts.deadlines.len() == before {
        return Err(anyhow::anyhow!("no deadline named \"{name}\""));
    }
    config::validate(&cfg)?;
    config::save(&cfg, &path)?;
    println!("removed deadline {name}");
    reload_after_config_change().await
}

fn cmd_alerts_deadline_list(json: bool) -> Result<()> {
    let path = config::config_path(None)?;
    let cfg = config::load(&path)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&cfg.alerts.deadlines)?);
        return Ok(());
    }
    if cfg.alerts.deadlines.is_empty() {
        println!("no deadlines configured");
        println!("Add one with `raemote alerts deadline add Backup --date 2027-01-01`.");
    } else {
        for deadline in &cfg.alerts.deadlines {
            println!("{:<24} {}", deadline.name, deadline.date);
        }
    }
    Ok(())
}

fn cmd_alerts_status(json: bool) -> Result<()> {
    let path = config::config_path(None)?;
    let cfg = config::load(&path)?;
    let state = raemote::alerts::default_state_path()
        .ok()
        .map(|path| raemote::alerts::load_state(&path).unwrap_or_default())
        .unwrap_or_default();
    if json {
        let value = serde_json::json!({
            "enabled": cfg.alerts.enabled,
            "disk_path": cfg.alerts.disk_path,
            "disk_percent": cfg.alerts.disk_percent,
            "deadlines": cfg.alerts.deadlines,
            "state": state,
        });
        println!("{}", serde_json::to_string_pretty(&value)?);
        return Ok(());
    }
    println!(
        "alerts   : {}",
        if cfg.alerts.enabled {
            "enabled"
        } else {
            "disabled"
        }
    );
    println!(
        "disk     : alert at {}% used on {}",
        cfg.alerts.disk_percent,
        cfg.alerts
            .disk_path
            .as_ref()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| "the raemote data directory".to_string())
    );
    println!("deadlines: {}", cfg.alerts.deadlines.len());
    for deadline in &cfg.alerts.deadlines {
        println!("  {:<24} {}", deadline.name, deadline.date);
    }
    println!(
        "state    : disk {}{}",
        if state.disk_high { "high" } else { "ok" },
        state
            .update_latest_version
            .as_deref()
            .map(|version| format!(", latest update {version}"))
            .unwrap_or_default()
    );
    Ok(())
}

/// Show the daemon log, optionally following it.
async fn cmd_logs(lines: usize, follow: bool) -> Result<()> {
    let dir = raemote::identity::data_dir()?;
    let Some(path) = raemote::logs::latest_log_file(&dir) else {
        eprintln!("no daemon log yet in {}", dir.display());
        return Ok(());
    };

    for line in raemote::logs::tail_lines(&path, lines)? {
        println!("{line}");
    }

    if follow {
        follow_log(&dir).await?;
    }
    Ok(())
}

/// Follow the newest daemon log, switching files if it rotates.
async fn follow_log(dir: &std::path::Path) -> Result<()> {
    use std::io::{Read, Seek, SeekFrom, Write};

    let mut current: Option<std::path::PathBuf> = None;
    let mut offset: u64 = 0;

    loop {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;

        let Some(path) = raemote::logs::latest_log_file(dir) else {
            continue;
        };
        if current.as_deref() != Some(path.as_path()) {
            // A new file appeared (rotation): start from its beginning.
            current = Some(path.clone());
            offset = 0;
        }
        let Ok(len) = std::fs::metadata(&path).map(|m| m.len()) else {
            continue;
        };
        if len < offset {
            // File was truncated/replaced.
            offset = 0;
        }
        if len == offset {
            continue;
        }
        let Ok(mut file) = std::fs::File::open(&path) else {
            continue;
        };
        if file.seek(SeekFrom::Start(offset)).is_err() {
            continue;
        }
        let mut buf = Vec::new();
        if file.read_to_end(&mut buf).is_ok() {
            let text = String::from_utf8_lossy(&buf);
            print!("{}", raemote::logs::strip_ansi(&text));
            let _ = std::io::stdout().flush();
        }
        offset = len;
    }
}

// ---------------------------------------------------------------------------
// Doctor
// ---------------------------------------------------------------------------

/// Result of a single health check.
#[derive(Clone, Copy, serde::Serialize)]
#[serde(rename_all = "lowercase")]
enum CheckStatus {
    Ok,
    Warn,
    Fail,
}

/// A single health check.
#[derive(serde::Serialize)]
struct Check {
    name: String,
    status: CheckStatus,
    detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    hint: Option<String>,
}

impl Check {
    fn new(name: &str, status: CheckStatus, detail: impl Into<String>) -> Self {
        Self {
            name: name.to_string(),
            status,
            detail: detail.into(),
            hint: None,
        }
    }
    fn ok(name: &str, detail: impl Into<String>) -> Self {
        Self::new(name, CheckStatus::Ok, detail)
    }
    fn warn(name: &str, detail: impl Into<String>) -> Self {
        Self::new(name, CheckStatus::Warn, detail)
    }
    fn fail(name: &str, detail: impl Into<String>) -> Self {
        Self::new(name, CheckStatus::Fail, detail)
    }
    fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }
}

/// The unix permission bits of a path, or `None` if it cannot be stat'd.
#[cfg(unix)]
fn file_mode(path: &std::path::Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .ok()
        .map(|m| m.permissions().mode() & 0o777)
}

/// Resolve and TCP-connect to a URL's host and port; returns the address that
/// answered. Used for relay and proxy reachability.
async fn probe_tcp_url(url_str: &str, timeout: Duration) -> Result<String> {
    let parsed = url::Url::parse(url_str).with_context(|| format!("invalid URL: {url_str}"))?;
    let host = parsed.host_str().context("URL has no host")?.to_string();
    let port = parsed.port_or_known_default().context("URL has no port")?;

    let addrs = tokio::net::lookup_host((host.as_str(), port))
        .await
        .with_context(|| format!("could not resolve {host}"))?;

    let mut last_err = None;
    for addr in addrs {
        match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr)).await {
            Ok(Ok(_)) => return Ok(addr.to_string()),
            Ok(Err(e)) => last_err = Some(e.to_string()),
            Err(_) => last_err = Some(format!("timed out after {}s", timeout.as_secs())),
        }
    }
    Err(anyhow::anyhow!(
        last_err.unwrap_or_else(|| "no addresses resolved".into())
    ))
}

async fn cmd_doctor(json: bool, verbose: bool) -> Result<()> {
    let mut checks: Vec<Check> = Vec::new();
    let mut status: Option<StatusResponse> = None;

    // The configured outbound proxy, if any (changes what "reachable" means).
    let proxy: Option<String> = config::config_path(None)
        .ok()
        .and_then(|p| config::load(&p).ok())
        .and_then(|c| c.network.proxy);

    // Daemon reachability (also gives us the counts used below).
    if daemon_running() {
        match ipc_request(Request::Status).await? {
            Response::Status(mut s) => {
                if s.version.is_empty() {
                    s.version = running_daemon_version().unwrap_or_default();
                }
                checks.push(Check::ok("daemon", "running"));
                status = Some(*s);
            }
            other => checks.push(Check::fail(
                "daemon",
                format!("unexpected response: {other:?}"),
            )),
        }
    } else {
        checks.push(Check::fail("daemon", "not running").with_hint(
            "start it with `raemote start`, or install the service: `raemote service install`",
        ));
    }

    // Data directory + identity key.
    match raemote::identity::data_dir() {
        Ok(dir) if dir.exists() => {
            #[cfg(unix)]
            match file_mode(&dir) {
                Some(0o700) => {
                    checks.push(Check::ok("data dir", format!("{} (0700)", dir.display())))
                }
                Some(mode) => checks.push(
                    Check::warn(
                        "data dir",
                        format!("{} has mode {mode:o} (expected 0700)", dir.display()),
                    )
                    .with_hint(format!("chmod 700 {}", dir.display())),
                ),
                None => checks.push(Check::warn(
                    "data dir",
                    format!("could not stat {}", dir.display()),
                )),
            }
            #[cfg(not(unix))]
            checks.push(Check::ok("data dir", dir.display().to_string()));

            let key = dir.join("secret.key");
            if key.exists() {
                #[cfg(unix)]
                match file_mode(&key) {
                    Some(0o600) => checks.push(Check::ok("identity", "secret.key present (0600)")),
                    Some(mode) => checks.push(
                        Check::warn(
                            "identity",
                            format!("secret.key has mode {mode:o} (expected 0600)"),
                        )
                        .with_hint(format!("chmod 600 {}", key.display())),
                    ),
                    None => checks.push(Check::warn("identity", "could not stat secret.key")),
                }
                #[cfg(not(unix))]
                checks.push(Check::ok("identity", "secret.key present"));
            } else {
                checks.push(Check::ok("identity", "no key yet (created on first start)"));
            }
        }
        Ok(dir) => checks.push(
            Check::fail("data dir", format!("{} does not exist", dir.display()))
                .with_hint("run `raemote config init`"),
        ),
        Err(e) => checks.push(Check::fail("data dir", e.to_string())),
    }

    // Config file.
    match config::config_path(None) {
        Ok(path) if path.exists() => {
            match config::load(&path).and_then(|cfg| config::validate(&cfg).map(|_| cfg)) {
                Ok(_) => {
                    #[cfg(unix)]
                    let perm_note = match file_mode(&path) {
                        Some(0o600) | None => String::new(),
                        Some(mode) => format!(" (mode {mode:o}, expected 0600)"),
                    };
                    #[cfg(not(unix))]
                    let perm_note = String::new();

                    if perm_note.is_empty() {
                        checks.push(Check::ok("config", format!("{} is valid", path.display())));
                    } else {
                        checks.push(Check::warn(
                            "config",
                            format!("{}{perm_note}", path.display()),
                        ));
                    }
                }
                Err(e) => checks.push(
                    Check::fail("config", format!("invalid: {e}"))
                        .with_hint("edit it with `raemote config edit`"),
                ),
            }
        }
        Ok(path) => checks.push(
            Check::warn("config", format!("{} not found", path.display()))
                .with_hint("run `raemote config init`"),
        ),
        Err(e) => checks.push(Check::fail("config", e.to_string())),
    }

    // Service.
    if raemote::service::is_installed() {
        checks.push(Check::ok("service", "installed"));
    } else {
        checks.push(
            Check::warn("service", "not installed")
                .with_hint("install it so it starts at login: `raemote service install`"),
        );
    }

    // Daemon-derived checks.
    if let Some(s) = &status {
        let binary_version = env!("CARGO_PKG_VERSION");
        if !s.version.is_empty() && s.version != binary_version {
            checks.push(
                Check::warn(
                    "version",
                    format!(
                        "daemon {} is running, {} is installed",
                        s.version, binary_version
                    ),
                )
                .with_hint(
                    "apply the update now with `raemote service restart`, or wait for it \
                     to activate when no device is connected",
                ),
            );
        }

        if s.authorized_count == 0 {
            checks.push(
                Check::warn("paired devices", "none yet")
                    .with_hint("pair a phone with `raemote pair`"),
            );
        } else {
            checks.push(Check::ok(
                "paired devices",
                format!("{} device(s)", s.authorized_count),
            ));
        }

        checks.push(Check::ok(
            "connected",
            format!("{} live connection(s)", s.active_connections),
        ));

        checks.push(Check::ok(
            "device state",
            format!(
                "{} cached limiter(s) for {} paired device(s)",
                s.cached_limiters, s.authorized_count
            ),
        ));

        // Endpoint health: the relay leg is what new clients need, and the
        // watchdog is what recovers it without a restart.
        match s.relay_connected {
            Some(true) => checks.push(Check::ok(
                "endpoint",
                format!(
                    "relay connected, up {}",
                    humanize_duration(s.endpoint_uptime_secs)
                ),
            )),
            Some(false) => checks.push(
                Check::warn(
                    "endpoint",
                    format!(
                        "no relay connection for the last {}",
                        humanize_duration(s.endpoint_uptime_secs)
                    ),
                )
                .with_hint(
                    "the watchdog rebuilds the endpoint if this lasts; check \
                     `raemote config get watchdog.offline_secs` and the relay/proxy",
                ),
            ),
            None => checks.push(Check::warn("endpoint", "no relay selected yet")),
        }

        match &s.endpoint_last_restart {
            Some(restart) => checks.push(Check::ok(
                "watchdog",
                format!(
                    "{} rebuild(s), last {} at {}",
                    s.endpoint_restarts,
                    restart.reason,
                    humanize_unix(restart.at_unix)
                ),
            )),
            None => checks.push(Check::ok(
                "watchdog",
                "no rebuilds needed (endpoint stable)",
            )),
        }

        if s.discovered_count == 0 {
            checks.push(Check::warn("discovery", "no web apps found").with_hint(
                "make sure your app is running on localhost, then run `raemote discover`",
            ));
        } else {
            checks.push(Check::ok(
                "discovery",
                format!("{} app(s) found", s.discovered_count),
            ));
        }

        // sshd forwarding is opt-in. When enabled, check that something
        // actually listens on the configured loopback port; an unreachable
        // sshd is a common setup mistake that would otherwise only surface as
        // a failed session.
        if s.sshd_enabled {
            match tokio::time::timeout(
                std::time::Duration::from_secs(1),
                tokio::net::TcpStream::connect(("127.0.0.1", s.sshd_port)),
            )
            .await
            {
                Ok(Ok(_)) => checks.push(Check::ok(
                    "sshd",
                    format!("enabled, 127.0.0.1:{} reachable", s.sshd_port),
                )),
                Ok(Err(err)) => checks.push(
                    Check::warn(
                        "sshd",
                        format!(
                            "enabled but 127.0.0.1:{} refused the connection: {err}",
                            s.sshd_port
                        ),
                    )
                    .with_hint("start sshd, or fix `raemote config set sshd.port`"),
                ),
                Err(_) => checks.push(
                    Check::warn(
                        "sshd",
                        format!("enabled but 127.0.0.1:{} timed out", s.sshd_port),
                    )
                    .with_hint("check the loopback SSH server and any local firewall"),
                ),
            }
        } else {
            checks.push(Check::ok("sshd", "disabled"));
        }

        if s.push_enabled {
            if s.push_credentials.is_empty() {
                checks.push(
                    Check::fail("push", "enabled but no phone has installed a push credential")
                        .with_hint(
                            "turn on Notifications in the Raemote app on a paired phone, or run `raemote push install` for a self-hosted relay",
                        ),
                );
            } else if s.push_registered_count == 0 {
                checks.push(
                    Check::warn("push", "enabled but no device has registered")
                        .with_hint("enable notifications on the phone, then retry"),
                );
            } else {
                let relays: Vec<&str> = s
                    .push_credentials
                    .iter()
                    .map(|credential| credential.relay_url.as_str())
                    .collect();
                checks.push(Check::ok(
                    "push",
                    format!(
                        "enabled via {} ({} credential(s), {} registered device(s))",
                        relays.join(", "),
                        s.push_credentials.len(),
                        s.push_registered_count
                    ),
                ));
            }
            for credential in &s.push_credentials {
                match &credential.entitlement {
                    Some(snapshot) => checks.push(Check::ok(
                        "push plan",
                        format!(
                            "{}: {} / {}, {} notifications/day (checked {}s ago)",
                            credential.server_id,
                            snapshot.entitlement.plan,
                            snapshot.entitlement.status,
                            snapshot.entitlement.limits.push_per_day,
                            unix_now().saturating_sub(snapshot.fetched_at)
                        ),
                    )),
                    None if credential.entitlement_error.is_some() => {
                        checks.push(Check::warn(
                            "push plan",
                            format!(
                                "{}: {}",
                                credential.server_id,
                                credential
                                    .entitlement_error
                                    .clone()
                                    .unwrap_or_default()
                            ),
                        ));
                    }
                    None => checks.push(Check::warn(
                        "push plan",
                        format!("{}: no entitlement snapshot yet", credential.server_id),
                    )),
                }
            }
            if let Some(error) = &s.push_last_error {
                checks.push(Check::warn("push relay", error));
            }
        } else {
            checks.push(Check::ok("push", "disabled"));
        }

        match s.token_expires_at_unix {
            Some(exp) if exp > unix_now() => checks.push(Check::ok(
                "pairing token",
                format!("active, expires in {}", humanize_duration(exp - unix_now())),
            )),
            _ => checks.push(Check::ok(
                "pairing token",
                "none active (mint one with `raemote pair`)",
            )),
        }

        // Outbound relay reachability. Skipped when a proxy is configured,
        // because the daemon reaches the relay through the proxy.
        if proxy.is_some() {
            checks.push(Check::ok(
                "relay",
                "direct probe skipped (outbound proxy configured)",
            ));
        } else {
            match s.relay_urls.first() {
                Some(relay) => match probe_tcp_url(relay, Duration::from_secs(3)).await {
                    Ok(addr) => checks.push(Check::ok("relay", format!("reachable via {addr}"))),
                    Err(e) => {
                        checks.push(Check::fail("relay", format!("unreachable: {e}")).with_hint(
                            "if your network blocks iroh, set an outbound proxy: \
                             `raemote config set network.proxy http://host:port`",
                        ))
                    }
                },
                None => checks.push(Check::warn("relay", "no relay URL configured")),
            }
        }
    }

    // Outbound proxy reachability, when configured.
    if let Some(proxy) = proxy.as_deref() {
        match probe_tcp_url(proxy, Duration::from_secs(3)).await {
            Ok(addr) => checks.push(Check::ok("proxy", format!("reachable via {addr}"))),
            Err(e) => checks.push(Check::fail("proxy", format!("unreachable: {e}"))),
        }
    }

    let failed = checks
        .iter()
        .filter(|c| matches!(c.status, CheckStatus::Fail))
        .count();

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": failed == 0,
                "checks": &checks,
            }))?
        );
    } else {
        for c in &checks {
            let marker = match c.status {
                CheckStatus::Ok => "ok  ",
                CheckStatus::Warn => "warn",
                CheckStatus::Fail => "FAIL",
            };
            println!("[{marker}] {:<15} {}", c.name, c.detail);
            if let Some(hint) = &c.hint {
                println!("       {:<15} hint: {hint}", "");
            }
        }
        if verbose && let Some(s) = &status {
            println!();
            println!("relays  : {}", s.relay_urls.join(", "));
            println!("sockets : {}", s.bound_sockets.join(", "));
            println!(
                "watchdog: {} rebuild(s), endpoint up {}",
                s.endpoint_restarts,
                humanize_duration(s.endpoint_uptime_secs)
            );
            println!("config  : {}", s.config_path);
        }
        println!();
        if failed == 0 {
            println!("all checks passed");
        } else {
            println!("{failed} check(s) failed");
        }
    }

    if failed > 0 {
        std::process::exit(1);
    }
    Ok(())
}

fn cmd_service_install() -> Result<()> {
    raemote::service::install()
}

fn cmd_service_restart() -> Result<()> {
    raemote::service::restart()
}

fn cmd_service_uninstall() -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        raemote::service::launchd::uninstall()
    }
    #[cfg(target_os = "linux")]
    {
        raemote::service::systemd::uninstall()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        Err(anyhow::anyhow!(
            "service uninstall is only supported on macOS and Linux"
        ))
    }
}

fn cmd_service_status() -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        raemote::service::launchd::status()
    }
    #[cfg(target_os = "linux")]
    {
        raemote::service::systemd::status()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        Err(anyhow::anyhow!(
            "service status is only supported on macOS and Linux"
        ))
    }
}

/// How long the activation worker waits for the restarted daemon to answer.
const ACTIVATE_TIMEOUT: Duration = Duration::from_secs(60);

/// Last modified time of the running CLI file. A second install that replaces
/// the binaries changes this, which lets the older worker step aside instead
/// of restarting (or rolling back) the newer install.
fn binary_stamp() -> Option<String> {
    let exe = std::env::current_exe().ok()?;
    let meta = std::fs::metadata(exe).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(format!(
            "{}:{}:{:?}",
            meta.dev(),
            meta.ino(),
            meta.modified().ok()
        ))
    }
    #[cfg(not(unix))]
    {
        meta.modified().ok().map(|t| format!("{t:?}"))
    }
}

fn binary_replaced(stamp: &Option<String>) -> bool {
    binary_stamp() != *stamp
}

/// Wait for the in-process update lock. Re-running the installer while an
/// earlier update is still waiting is normal; the newer worker must not fight
/// the older one for the same daemon.
async fn acquire_update_lock(
    path: &Path,
    stamp: &Option<String>,
) -> Result<Option<raemote::lock::InstanceLock>> {
    const MAX_WAIT: Duration = Duration::from_secs(1800);
    let start = Instant::now();
    let mut announced = false;
    loop {
        if binary_replaced(stamp) {
            eprintln!(
                "  a newer install replaced the binaries while waiting for the update lock; \
                 leaving activation to it"
            );
            return Ok(None);
        }
        if let Some(lock) = raemote::lock::acquire_at(path)? {
            return Ok(Some(lock));
        }
        if start.elapsed() >= MAX_WAIT {
            anyhow::bail!(
                "another raemote update is still in progress after 30 minutes; \
                 check ~/.raemote/update.log"
            );
        }
        if !announced {
            eprintln!("  another update worker is active; waiting for it to finish");
            announced = true;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// What the activation worker saw at the end of its wait.
enum ActivationOutcome {
    Ready(String),
    WrongVersion(String),
    Superseded,
    Down,
}

/// State captured while waiting for live sessions to end.
struct IdleWait {
    active: usize,
    forced: bool,
    waited: Duration,
    superseded: bool,
}

/// Everything a failed activation needs to report and roll back.
struct ActivationFailure<'a> {
    status_path: &'a Path,
    installed_version: &'a str,
    previous_version: Option<&'a str>,
    started_at: u64,
    wait: &'a IdleWait,
    backup_dir: Option<&'a Path>,
    binary_stamp: &'a Option<String>,
}

/// Activate newly installed binaries: wait for live sessions to end, restart
/// the service, verify the new daemon is running, and roll back if it is not.
///
/// `install.sh` runs this detached when an upgrade would otherwise cut the SSH
/// session that started it. The wait is the key part: the old daemon keeps
/// serving until every device has disconnected, so the install completes with
/// no interruption; the restart then happens afterwards. A grace period
/// bounds the wait in case a device stays connected (the CLI default is 15
/// minutes; `--grace-secs 0` restarts immediately).
async fn cmd_service_activate(grace_secs: u64, backup_dir: Option<PathBuf>) -> Result<()> {
    let stamp = binary_stamp();
    let data_dir = raemote::identity::ensure_data_dir()?;
    let lock_path = data_dir.join("update.lock");
    let Some(_lock) = acquire_update_lock(&lock_path, &stamp).await? else {
        return Ok(());
    };

    let installed_version = env!("CARGO_PKG_VERSION").to_string();
    let status_path = data_dir.join("update-status.json");
    // A crashed worker must not leave an old success behind: a stale file would
    // make the next install look like it completed.
    let _ = std::fs::remove_file(&status_path);
    let started_at = unix_now();

    let previous_version = if daemon_running() {
        running_daemon_version()
    } else {
        None
    };

    eprintln!("raemote update: activating {installed_version}");
    if let Some(previous) = &previous_version
        && previous != &installed_version
    {
        eprintln!("  running daemon: {previous}");
    }

    let wait = wait_for_idle(Duration::from_secs(grace_secs), &stamp).await;
    if wait.superseded {
        eprintln!(
            "  a newer install replaced the binaries while this worker waited; leaving activation to it"
        );
        write_superseded_status(
            &status_path,
            &installed_version,
            previous_version.as_deref(),
            started_at,
            &wait,
        );
        return Ok(());
    }
    if wait.forced {
        eprintln!(
            "  {} live session(s) still connected after {}; restarting anyway",
            wait.active,
            humanize_duration(wait.waited.as_secs())
        );
    } else if wait.waited.as_secs() > 0 {
        eprintln!(
            "  live sessions ended after {}",
            humanize_duration(wait.waited.as_secs())
        );
    }

    let failure = ActivationFailure {
        status_path: &status_path,
        installed_version: &installed_version,
        previous_version: previous_version.as_deref(),
        started_at,
        wait: &wait,
        backup_dir: backup_dir.as_deref(),
        binary_stamp: &stamp,
    };

    // Someone may have applied the update while we waited (for example with
    // `raemote service restart`). Do not restart a second time in that case.
    if daemon_running()
        && running_daemon_version().as_deref() == Some(installed_version.as_str())
        && raemote::service::is_active()
    {
        eprintln!("  daemon is already running {installed_version}");
        write_update_status(
            &status_path,
            &serde_json::json!({
                "ok": true,
                "version": installed_version,
                "previous_version": previous_version,
                "started_at_unix": started_at,
                "activated_at_unix": unix_now(),
                "waited_secs": wait.waited.as_secs(),
                "active_connections": wait.active,
                "forced": wait.forced,
                "rolled_back": false,
                "message": format!("daemon {installed_version} is already running"),
            }),
        );
        return Ok(());
    }

    // A daemon started by hand is not owned by launchd/systemd. Stop it first
    // so the service manager can start its own instance instead of losing the
    // single-instance lock race and retrying forever.
    if daemon_running() && !raemote::service::is_active() {
        eprintln!("  stopping the unmanaged daemon ...");
        if let Err(err) = ipc_request(Request::Shutdown).await {
            eprintln!("  warning: could not ask the daemon to stop: {err:#}");
        }
        if !wait_until_stopped(Duration::from_secs(10)).await {
            return fail_activation(
                &failure,
                "the unmanaged daemon did not stop; refusing to install the service underneath it"
                    .to_string(),
                false,
            )
            .await;
        }
    }

    eprintln!("  installing/restarting the service ...");
    let outcome = match raemote::service::install() {
        Ok(()) => wait_for_activation(&installed_version, ACTIVATE_TIMEOUT, &stamp).await,
        Err(err) => {
            eprintln!("  service install failed: {err:#}");
            ActivationOutcome::Down
        }
    };

    match outcome {
        ActivationOutcome::Ready(version) => {
            write_update_status(
                &status_path,
                &serde_json::json!({
                    "ok": true,
                    "version": version,
                    "previous_version": previous_version,
                    "started_at_unix": started_at,
                    "activated_at_unix": unix_now(),
                    "waited_secs": wait.waited.as_secs(),
                    "active_connections": wait.active,
                    "forced": wait.forced,
                    "rolled_back": false,
                    "message": format!("daemon {version} is running"),
                }),
            );
            eprintln!("  daemon {version} is running");
            Ok(())
        }
        ActivationOutcome::WrongVersion(version) => {
            let message = format!(
                "the service restarted, but the daemon reports {version} instead of {installed_version}; \
                 another raemoted may already be running"
            );
            fail_activation(&failure, message, true).await
        }
        ActivationOutcome::Superseded => {
            eprintln!("  a newer install replaced the binaries; not restarting this one");
            write_superseded_status(
                &status_path,
                &installed_version,
                previous_version.as_deref(),
                started_at,
                &wait,
            );
            Ok(())
        }
        ActivationOutcome::Down => {
            let message = format!(
                "the daemon did not come up within {}s",
                ACTIVATE_TIMEOUT.as_secs()
            );
            fail_activation(&failure, message, true).await
        }
    }
}

/// Poll the daemon until no live session is connected, or the grace expires.
async fn wait_for_idle(grace: Duration, stamp: &Option<String>) -> IdleWait {
    let start = Instant::now();
    let deadline = start + grace;
    let mut last_active = usize::MAX;

    loop {
        if binary_replaced(stamp) {
            return IdleWait {
                active: 0,
                forced: false,
                waited: start.elapsed(),
                superseded: true,
            };
        }
        if !daemon_running() {
            return IdleWait {
                active: 0,
                forced: false,
                waited: start.elapsed(),
                superseded: false,
            };
        }

        let active = match tokio::time::timeout(
            Duration::from_secs(2),
            ipc_request(Request::Status),
        )
        .await
        {
            Ok(Ok(Response::Status(status))) => status.active_connections,
            // A hung IPC server cannot be protecting a live session; treating
            // it as idle lets the update repair the daemon.
            _ => 0,
        };

        if active == 0 {
            return IdleWait {
                active,
                forced: false,
                waited: start.elapsed(),
                superseded: false,
            };
        }
        if active != last_active && !grace.is_zero() {
            eprintln!(
                "  waiting for {active} live session(s) to end (up to {})",
                humanize_duration(grace.as_secs())
            );
            last_active = active;
        }
        if Instant::now() >= deadline {
            return IdleWait {
                active,
                forced: true,
                waited: start.elapsed(),
                superseded: false,
            };
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Wait until the restarted daemon reports `expected`, or the timeout expires.
async fn wait_for_activation(
    expected: &str,
    timeout: Duration,
    stamp: &Option<String>,
) -> ActivationOutcome {
    let deadline = Instant::now() + timeout;
    let mut last_seen = None;

    loop {
        if binary_replaced(stamp) {
            return ActivationOutcome::Superseded;
        }
        if daemon_running()
            && let Some(version) = running_daemon_version()
        {
            if version == expected {
                return ActivationOutcome::Ready(version);
            }
            last_seen = Some(version);
        }
        if Instant::now() >= deadline {
            return match last_seen {
                Some(version) if daemon_running() => ActivationOutcome::WrongVersion(version),
                _ => ActivationOutcome::Down,
            };
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// Wait until the daemon's IPC socket stops answering.
async fn wait_until_stopped(timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if !daemon_running() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Record the outcome of an activation attempt (best effort; the log is the
/// authoritative trace).
fn write_update_status(path: &Path, value: &serde_json::Value) {
    let tmp = path.with_extension("tmp");
    if let Ok(text) = serde_json::to_string_pretty(value)
        && std::fs::write(&tmp, text).is_ok()
    {
        raemote::identity::restrict(&tmp, 0o600);
        let _ = std::fs::rename(&tmp, path);
    }
}

fn write_superseded_status(
    path: &Path,
    installed_version: &str,
    previous_version: Option<&str>,
    started_at: u64,
    wait: &IdleWait,
) {
    write_update_status(
        path,
        &serde_json::json!({
            "ok": false,
            "superseded": true,
            "version": installed_version,
            "previous_version": previous_version,
            "started_at_unix": started_at,
            "activated_at_unix": null,
            "waited_secs": wait.waited.as_secs(),
            "active_connections": wait.active,
            "forced": wait.forced,
            "rolled_back": false,
            "message": "a newer install replaced the binaries; its worker will activate them",
        }),
    );
}

/// Report a failed activation, restore the previous binaries when possible,
/// and return a non-zero result for the installer.
async fn fail_activation(
    failure: &ActivationFailure<'_>,
    message: String,
    restart_service: bool,
) -> Result<()> {
    eprintln!("  error: {message}");
    if binary_replaced(failure.binary_stamp) {
        eprintln!("  a newer install replaced the binaries; not rolling back this one");
        write_superseded_status(
            failure.status_path,
            failure.installed_version,
            failure.previous_version,
            failure.started_at,
            failure.wait,
        );
        return Ok(());
    }
    let mut rolled_back = false;

    if let Some(dir) = failure.backup_dir
        && dir.join("raemote").is_file()
        && dir.join("raemoted").is_file()
    {
        eprintln!("  restoring the previous binaries ...");
        match restore_binaries(dir, restart_service).await {
            Ok(()) => {
                rolled_back = true;
                eprintln!("  previous binaries restored; the daemon is running again");
            }
            Err(err) => eprintln!("  rollback failed: {err:#}"),
        }
    }

    let final_message = if rolled_back {
        format!("{message}; rolled back to the previous version")
    } else {
        message
    };
    write_update_status(
        failure.status_path,
        &serde_json::json!({
            "ok": false,
            "version": failure.installed_version,
            "previous_version": failure.previous_version,
            "started_at_unix": failure.started_at,
            "activated_at_unix": null,
            "waited_secs": failure.wait.waited.as_secs(),
            "active_connections": failure.wait.active,
            "forced": failure.wait.forced,
            "rolled_back": rolled_back,
            "message": final_message,
        }),
    );
    anyhow::bail!("{final_message}")
}

/// Copy the previous binaries back over the installed ones.
async fn restore_binaries(backup_dir: &Path, restart_service: bool) -> Result<()> {
    let exe = std::env::current_exe().context("failed to find the current executable")?;
    let bin_dir = exe
        .parent()
        .context("failed to find the installer directory")?;

    copy_binaries(backup_dir, bin_dir)?;

    if restart_service {
        raemote::service::install()?;
        if !wait_for_daemon(Duration::from_secs(60)).await {
            anyhow::bail!("the previous version was restored but the daemon did not start");
        }
    }
    Ok(())
}

/// Atomically replace both installed binaries from a backup directory.
fn copy_binaries(backup_dir: &Path, bin_dir: &Path) -> Result<()> {
    // Stage both copies before replacing either, so a failure cannot leave a
    // mismatched CLI/daemon pair.
    for bin in ["raemote", "raemoted"] {
        let src = backup_dir.join(bin);
        if !src.is_file() {
            anyhow::bail!("backup is missing {}", src.display());
        }
        let tmp = bin_dir.join(format!(".{bin}.rollback"));
        std::fs::copy(&src, &tmp)
            .with_context(|| format!("failed to copy {} to {}", src.display(), tmp.display()))?;
        raemote::identity::restrict(&tmp, 0o755);
    }
    for bin in ["raemote", "raemoted"] {
        let tmp = bin_dir.join(format!(".{bin}.rollback"));
        std::fs::rename(&tmp, bin_dir.join(bin))
            .with_context(|| format!("failed to replace {}", bin_dir.join(bin).display()))?;
    }
    Ok(())
}

/// Wait for any daemon (regardless of version) to answer.
async fn wait_for_daemon(timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if daemon_running() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

fn cmd_start() -> Result<()> {
    // Check if already running: either the IPC socket answers, or the instance
    // lock is held by a daemon whose socket isn't (e.g. still starting/hung).
    if daemon_running() || raemote::lock::is_held() {
        eprintln!("raemoted is already running");
        std::process::exit(1);
    }

    // Find the raemoted binary next to this CLI binary
    let exe = std::env::current_exe().context("failed to find current exe")?;
    let dir = exe.parent().context("failed to get exe parent")?;
    let raemoted = dir.join("raemoted");

    if !raemoted.exists() {
        eprintln!("raemoted not found at {}", raemoted.display());
        eprintln!("install raemoted or run it directly");
        std::process::exit(1);
    }

    // Spawn as a background process
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let err = std::process::Command::new(&raemoted)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .process_group(0)
            .spawn()?;
        println!("daemon started (pid {})", err.id());
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let child = std::process::Command::new(&raemoted)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()?;
        println!("daemon started (pid {})", child.id());
        Ok(())
    }
}

async fn cmd_stop() -> Result<()> {
    if !daemon_running() {
        eprintln!("daemon is not running");
        std::process::exit(1);
    }
    match ipc_request(Request::Shutdown).await? {
        Response::Ok => {
            println!("daemon stopped");
            Ok(())
        }
        resp => Err(anyhow::anyhow!("unexpected response: {resp:?}")),
    }
}

async fn cmd_restart() -> Result<()> {
    // When the service manager owns the daemon, restart it through the service
    // manager. A graceful IPC stop followed by a bare `raemoted` would leave
    // the unit stopped and produce an unmanaged process (and, on macOS,
    // launchd would later start a second one).
    if raemote::service::is_installed() {
        if daemon_running() && !raemote::service::is_active() {
            // A manually started daemon is holding the single-instance lock.
            let _ = cmd_stop().await;
            let _ = wait_until_stopped(Duration::from_secs(10)).await;
        }
        return raemote::service::restart();
    }

    let _ = cmd_stop().await;
    // Wait a bit for the socket to be cleaned up
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    cmd_start()
}

// ---------------------------------------------------------------------------
// Push credential command
// ---------------------------------------------------------------------------

async fn cmd_push_install(
    relay_url: String,
    server_id: String,
    devices: Vec<String>,
    json: bool,
) -> Result<()> {
    use std::io::{IsTerminal as _, Read as _};
    use raemote::push::credentials::{PushCredentialsStore, ServerCredential};

    let config_path = config::config_path(None)?;
    let mut cfg = config::load(&config_path)?;
    let relay_url = raemote::push::client::validate_relay_url(
        relay_url.trim(),
        cfg.push.allow_insecure_loopback,
    )
    .map_err(|err| anyhow::anyhow!("{err:#}"))?;
    if std::io::stdin().is_terminal() {
        anyhow::bail!(
            "pipe the server token on stdin, e.g. printf '%s' \"$SERVER_TOKEN\" | raemote push install ..."
        );
    }
    let mut token = String::new();
    std::io::stdin().read_to_string(&mut token)?;
    let credential = ServerCredential {
        server_id: server_id.trim().to_string(),
        server_token: token.trim().to_string(),
        relay_url,
    };
    credential.validate()?;

    let auth = raemote::auth::AuthState::load(300)?;
    let nodes: Vec<_> = devices
        .iter()
        .map(|device| raemote::push::resolve_device(&auth, device))
        .collect::<Result<Vec<_>>>()?;
    let store = PushCredentialsStore::open_default()?;
    for node in &nodes {
        store.remember(*node, credential.clone())?;
    }

    cfg.push.enabled = true;
    config::validate(&cfg)?;
    config::save(&cfg, &config_path)?;
    if daemon_running()
        && let Ok(Response::Reload(r)) = ipc_request(Request::Reload).await
        && !r.restart_required.is_empty()
    {
        println!(
            "note: restart required for: {}",
            r.restart_required.join(", ")
        );
    }

    let device_ids: Vec<String> = nodes.iter().map(|node| node.to_string()).collect();
    if json {
        println!(
            "{}",
            serde_json::json!({
                "enabled": true,
                "relay_url": credential.relay_url,
                "server_id": credential.server_id,
                "devices": device_ids,
            })
        );
    } else {
        println!(
            "installed push credential for {} device(s) via {}",
            device_ids.len(),
            credential.relay_url
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Config commands
// ---------------------------------------------------------------------------

fn cmd_config_show() -> Result<()> {
    let path = config::config_path(None)?;
    let cfg = config::load(&path)?;
    let toml = toml::to_string_pretty(&config::redacted(&cfg))?;
    print!("{toml}");
    Ok(())
}

fn cmd_config_get(key: &str) -> Result<()> {
    let path = config::config_path(None)?;
    let cfg = config::load(&path)?;
    match cfg.get_key(key) {
        Some(value) => {
            println!("{value}");
            Ok(())
        }
        None => Err(anyhow::anyhow!("unknown key: {key}")),
    }
}

async fn cmd_config_set(key: &str, value: &str) -> Result<()> {
    let path = config::config_path(None)?;
    let mut cfg = config::load(&path)?;
    cfg.set_key(key, value)?;
    config::validate(&cfg)?;
    config::save(&cfg, &path)?;
    println!("set {key} = {value}");

    // Auto-reload if daemon is running
    if daemon_running()
        && let Ok(Response::Reload(r)) = ipc_request(Request::Reload).await
        && !r.restart_required.is_empty()
    {
        println!(
            "note: restart required for: {}",
            r.restart_required.join(", ")
        );
    }
    Ok(())
}

fn cmd_config_edit() -> Result<()> {
    let path = config::config_path(None)?;
    if !path.exists() {
        let dir = config::ensure_config_dir()?;
        let config_path = dir.join("config.toml");
        std::fs::write(&config_path, config::default_toml())?;
        raemote::identity::restrict(&config_path, 0o600);
    }
    let editor = std::env::var("EDITOR").unwrap_or_else(|_| "vi".to_string());
    let status = std::process::Command::new(&editor)
        .arg(path)
        .status()
        .with_context(|| format!("failed to open editor: {editor}"))?;
    if !status.success() {
        eprintln!("editor exited with {status}");
    }
    Ok(())
}

fn cmd_config_init() -> Result<()> {
    let path = config::config_path(None)?;
    if path.exists() {
        eprintln!("config already exists at {}", path.display());
        eprintln!("delete it first or use `raemote config edit`");
        std::process::exit(1);
    }
    let dir = config::ensure_config_dir()?;
    let config_path = dir.join("config.toml");
    std::fs::write(&config_path, config::default_toml())?;
    raemote::identity::restrict(&config_path, 0o600);
    println!("wrote default config to {}", config_path.display());
    Ok(())
}

fn cmd_config_path() -> Result<()> {
    let path = config::config_path(None)?;
    println!("{}", path.display());
    Ok(())
}

// ---------------------------------------------------------------------------
// Apps commands
// ---------------------------------------------------------------------------

async fn cmd_apps_list() -> Result<()> {
    // Prefer the daemon's merged catalog (manual + discovered).
    if daemon_running() {
        match ipc_request(Request::ListApps).await? {
            Response::Apps(apps) => {
                print_apps(&apps);
                return Ok(());
            }
            resp => return Err(anyhow::anyhow!("unexpected response: {resp:?}")),
        }
    }
    // Daemon down: show manual apps from config only.
    let path = config::config_path(None)?;
    let cfg = config::load(&path)?;
    if cfg.apps.is_empty() {
        println!("no apps configured (daemon not running)");
    } else {
        for app in &cfg.apps {
            match &app.url {
                Some(url) => println!("{:<24} {:<10} {url}", app.name, "manual"),
                None => println!("{:<24} {:<10} port={}", app.name, "manual", app.port),
            }
        }
    }
    Ok(())
}

async fn cmd_discover(json: bool, verbose: bool) -> Result<()> {
    if !daemon_running() {
        eprintln!("daemon is not running");
        std::process::exit(1);
    }
    let request = if verbose {
        Request::DiscoverReport
    } else {
        Request::DiscoverNow
    };
    match ipc_request(request).await? {
        Response::Apps(apps) => {
            if json {
                println!("{}", serde_json::to_string_pretty(&apps)?);
            } else {
                print_apps(&apps);
            }
            Ok(())
        }
        Response::DiscoverReport(report) => {
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_apps(&report.apps);
                print_skipped(&report.skipped);
            }
            Ok(())
        }
        resp => Err(anyhow::anyhow!("unexpected response: {resp:?}")),
    }
}

/// Print why listening sockets did not become apps.
///
/// Sockets below `discovery.min_port` are included on purpose: "my app is on
/// port 80" is exactly the kind of thing this report is for.
fn print_skipped(skipped: &[Skipped]) {
    const LIMIT: usize = 50;

    if skipped.is_empty() {
        println!("nothing skipped: every listening socket became an app");
        return;
    }
    println!();
    println!("{} listening socket(s) skipped:", skipped.len());
    for entry in skipped.iter().take(LIMIT) {
        println!(
            "  {:<22} {:<16} {}",
            entry.origin,
            entry.process.as_deref().unwrap_or("-"),
            entry.reason.describe()
        );
    }
    if skipped.len() > LIMIT {
        println!("  ... and {} more", skipped.len() - LIMIT);
    }
    println!();
    println!("hint: an app behind a reverse-proxy vhost or on another port can be added with:");
    println!("  raemote expose https://<host>[:port] --name <name>");
}

fn print_apps(apps: &[AppInfoResponse]) {
    if apps.is_empty() {
        println!("no apps");
        return;
    }
    for app in apps {
        let title = app.title.as_deref().unwrap_or("-");
        let process = app.process.as_deref().unwrap_or("-");
        let icon = app.icon.as_deref().unwrap_or("-");
        println!(
            "{:<24} {:<10} {}://{}:{}  title={}  icon={}  process={}",
            app.name, app.source, app.scheme, app.host, app.port, title, icon, process
        );
    }
}

async fn cmd_apps_add(name: &str, port: u16) -> Result<()> {
    let path = config::config_path(None)?;
    let mut cfg = config::load(&path)?;
    if cfg.apps.iter().any(|a| a.name == name) {
        eprintln!("app '{name}' already exists");
        std::process::exit(1);
    }
    cfg.apps.push(AppConfig::from_port(name, port));
    config::validate(&cfg)?;
    save_and_wait(&cfg, |apps| apps.iter().any(|a| a.name == name)).await?;
    println!("added app {name} on port {port}");
    Ok(())
}

async fn cmd_apps_remove(name: &str) -> Result<()> {
    let path = config::config_path(None)?;
    let mut cfg = config::load(&path)?;
    let before = cfg.apps.len();
    cfg.apps.retain(|a| a.name != name);
    if cfg.apps.len() == before {
        eprintln!("app '{name}' not found");
        std::process::exit(1);
    }
    save_and_wait(&cfg, |apps| !apps.iter().any(|a| a.name == name)).await?;
    println!("removed app {name}");
    Ok(())
}

async fn cmd_expose(
    target: &str,
    name: Option<&str>,
    insecure: bool,
    ttl: Option<u64>,
    persist: bool,
    json: bool,
) -> Result<()> {
    let target = target.trim();
    let (origin, persist_url, persist_port) = if target.contains("://") {
        let origin = Origin::parse_url(target, insecure)?;
        let url = format!("{}://{}/", origin.scheme.as_str(), origin.authority());
        (origin, Some(url), 0u16)
    } else {
        let port = target.parse::<u16>().with_context(|| {
            format!("expected a port number or an http(s):// URL, got '{target}'")
        })?;
        if port == 0 {
            anyhow::bail!("port must be > 0");
        }
        (Origin::http("127.0.0.1", port), None, port)
    };

    let result = probe::probe_origin(&origin, Duration::from_secs(3))
        .await
        .ok_or_else(|| {
            anyhow::anyhow!(
                "could not reach {}://{} (is the app running? for a local HTTPS certificate try --insecure)",
                origin.scheme.as_str(),
                origin.authority()
            )
        })?;
    if !raemote::discovery::is_credible(&result) {
        anyhow::bail!(
            "{}://{} answered HTTP {} but does not look like a web app (wrong Host/vhost or an error page)",
            origin.scheme.as_str(),
            origin.authority(),
            result.status
        );
    }

    let requested = name
        .map(slugify)
        .filter(|n| !n.is_empty())
        .or_else(|| {
            result
                .title
                .as_deref()
                .map(slugify)
                .filter(|n| !n.is_empty())
        })
        .unwrap_or_else(|| format!("app-{}", origin.port));
    let url = format!("{}://{}", origin.scheme.as_str(), origin.authority());

    if persist {
        let path = config::config_path(None)?;
        let mut cfg = config::load(&path)?;
        if cfg.apps.iter().any(|a| a.name == requested) {
            anyhow::bail!("app '{requested}' already exists in config; remove it first");
        }
        cfg.apps.push(AppConfig {
            name: requested.clone(),
            port: persist_port,
            url: persist_url,
            insecure: matches!(origin.scheme, raemote::discovery::model::Scheme::Https) && insecure,
        });
        config::validate(&cfg)?;
        if daemon_running() {
            let _ = ipc_request(Request::Unexpose {
                name: requested.clone(),
            })
            .await;
        }
        save_and_wait(&cfg, |apps| {
            apps.iter()
                .any(|a| a.name == requested && a.source == "manual")
        })
        .await?;
    } else {
        if !daemon_running() {
            anyhow::bail!("daemon is not running; start it or use `raemote expose --persist`");
        }
        match ipc_request(Request::Expose {
            name: requested.clone(),
            url: url.clone(),
            insecure: origin.insecure,
            ttl_secs: ttl,
            title: result.title.clone(),
            icon: result.icon.clone(),
        })
        .await?
        {
            Response::Ok => {}
            Response::Error(err) => anyhow::bail!("{err}"),
            resp => anyhow::bail!("unexpected response: {resp:?}"),
        }
    }

    if json {
        println!(
            "{}",
            serde_json::json!({
                "name": requested,
                "url": url,
                "source": if persist { "manual" } else { "exposed" },
                "persistent": persist,
                "expires_in_secs": ttl,
            })
        );
    } else if persist {
        println!("configured app {requested} -> {url}");
    } else if let Some(secs) = ttl {
        println!("exposed app {requested} -> {url} (runtime, expires in {secs}s)");
    } else {
        println!(
            "exposed app {requested} -> {url} (runtime; remove with `raemote unexpose {requested}`)"
        );
    }
    Ok(())
}

async fn cmd_unexpose(name: &str) -> Result<()> {
    if !daemon_running() {
        anyhow::bail!("daemon is not running");
    }
    match ipc_request(Request::Unexpose {
        name: name.to_string(),
    })
    .await?
    {
        Response::Ok => {
            println!("unexposed {name}");
            Ok(())
        }
        Response::Error(err) => anyhow::bail!("{err}"),
        resp => anyhow::bail!("unexpected response: {resp:?}"),
    }
}

/// Resolve a CLI argument to an origin: `host:port`, a bare loopback port, or a
/// catalog app name.
async fn resolve_origin(target: &str) -> Result<Origin> {
    let target = target.trim();
    if let Some(origin) = Origin::parse_authority(target) {
        return Ok(origin);
    }
    if let Ok(port) = target.parse::<u16>() {
        return Ok(Origin::http("127.0.0.1", port));
    }

    if daemon_running() {
        if let Response::Apps(apps) = ipc_request(Request::ListApps).await?
            && let Some(app) = apps.iter().find(|a| a.name == target)
        {
            return Ok(Origin::http(app.host.clone(), app.port));
        }
    } else {
        let path = config::config_path(None)?;
        let cfg = config::load(&path)?;
        if cfg.apps.iter().any(|a| a.name == target) {
            return Err(anyhow::anyhow!(
                "'{target}' is a manual app; remove it with `raemote apps remove {target}`"
            ));
        }
    }
    Err(anyhow::anyhow!(
        "no app or origin named '{target}' (try `raemote apps list`)"
    ))
}

/// Persist a config change, then hot-reload the daemon and wait until the
/// catalog reflects it.
///
/// A plain reload only *triggers* a rescan, so an immediate `apps list` can
/// still be stale (and a scan already in flight may have started with the old
/// config). Polling until `check` passes gives deterministic CLI output.
async fn save_and_wait(
    cfg: &config::Config,
    check: impl Fn(&[AppInfoResponse]) -> bool,
) -> Result<()> {
    let dir = config::ensure_config_dir()?;
    config::save(cfg, &dir.join("config.toml"))?;
    if !daemon_running() {
        return Ok(());
    }

    let _ = ipc_request(Request::Reload).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    loop {
        if let Ok(Response::Apps(apps)) = ipc_request(Request::ListApps).await
            && check(&apps)
        {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn cmd_apps_hide(target: &str) -> Result<()> {
    let origin = resolve_origin(target).await?;
    let key = origin.authority();

    let path = config::config_path(None)?;
    let mut cfg = config::load(&path)?;
    let already = cfg.discovery.exclude_origins.iter().any(|s| {
        Origin::parse_authority(s)
            .map(|o| o.authority() == key)
            .unwrap_or(false)
    });
    if already {
        println!("already hidden: {key}");
        return Ok(());
    }

    cfg.discovery.exclude_origins.push(key.clone());
    let (host, port) = (origin.host.clone(), origin.port);
    save_and_wait(&cfg, |apps| {
        !apps.iter().any(|a| a.host == host && a.port == port)
    })
    .await?;
    println!("hid the app at {key}");
    Ok(())
}

async fn cmd_apps_unhide(target: &str) -> Result<()> {
    let origin = Origin::parse_authority(target)
        .or_else(|| {
            target
                .trim()
                .parse::<u16>()
                .ok()
                .map(|p| Origin::http("127.0.0.1", p))
        })
        .with_context(|| format!("'{target}' is not a host:port or port"))?;
    let key = origin.authority();

    let path = config::config_path(None)?;
    let mut cfg = config::load(&path)?;
    let before = cfg.discovery.exclude_origins.len();
    cfg.discovery.exclude_origins.retain(|s| {
        Origin::parse_authority(s)
            .map(|o| o.authority() != key)
            .unwrap_or(true)
    });
    if cfg.discovery.exclude_origins.len() == before {
        eprintln!("{key} was not hidden");
        std::process::exit(1);
    }

    let (host, port) = (origin.host.clone(), origin.port);
    save_and_wait(&cfg, |apps| {
        apps.iter().any(|a| a.host == host && a.port == port)
    })
    .await?;
    println!("unhid {key}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_config_add_parses_target_and_alias() {
        let cli = Cli::parse_from([
            "raemote",
            "ssh-config",
            "add",
            "leo@mymachine_1",
            "--alias",
            "box",
        ]);
        match cli.command {
            Commands::SshConfig {
                command: SshConfigCommands::Add { target, alias },
            } => {
                assert_eq!(target, "leo@mymachine_1");
                assert_eq!(alias.as_deref(), Some("box"));
            }
            _ => panic!("expected `ssh-config add`"),
        }
    }

    #[test]
    fn ssh_config_remove_and_list_parse() {
        let cli = Cli::parse_from(["raemote", "ssh-config", "remove", "box"]);
        assert!(matches!(
            cli.command,
            Commands::SshConfig {
                command: SshConfigCommands::Remove { .. }
            }
        ));
        let cli = Cli::parse_from(["raemote", "ssh-config", "list", "--json"]);
        assert!(matches!(
            cli.command,
            Commands::SshConfig {
                command: SshConfigCommands::List { json: true }
            }
        ));
    }

    #[test]
    fn ssh_accepts_a_proxy_flag() {
        let cli = Cli::parse_from(["raemote", "ssh", "--proxy", "node-id"]);
        match cli.command {
            Commands::Ssh { target, proxy } => {
                assert_eq!(target, "node-id");
                assert!(proxy);
            }
            _ => panic!("expected the ssh command"),
        }
    }

    #[test]
    fn ssh_proxy_defaults_to_off() {
        let cli = Cli::parse_from(["raemote", "ssh", "node-id"]);
        match cli.command {
            Commands::Ssh { proxy, .. } => assert!(!proxy),
            _ => panic!("expected the ssh command"),
        }
    }

    #[test]
    fn servers_nickname_is_an_alias_for_rename() {
        let cli = Cli::parse_from(["raemote", "servers", "nickname", "23f2", "mymachine_1"]);
        match cli.command {
            Commands::Servers {
                command: ServersCommands::Rename { target, nickname },
            } => {
                assert_eq!(target, "23f2");
                assert_eq!(nickname, "mymachine_1");
            }
            _ => panic!("expected `servers rename`"),
        }
    }

    #[test]
    fn service_restart_parses() {
        let cli = Cli::parse_from(["raemote", "service", "restart"]);
        assert!(matches!(
            cli.command,
            Commands::Service {
                command: ServiceCommands::Restart
            }
        ));
    }

    #[test]
    fn update_parses_check_and_source() {
        let cli = Cli::parse_from([
            "raemote", "update", "--check", "--json", "--source", "github",
        ]);
        match cli.command {
            Commands::Update {
                check,
                json,
                source,
                tag,
                restart_now,
                no_confirm,
            } => {
                assert!(check);
                assert!(json);
                assert_eq!(source, "github");
                assert_eq!(tag, None);
                assert!(!restart_now);
                assert!(!no_confirm);
            }
            _ => panic!("expected `update`"),
        }
    }

    #[test]
    fn update_accepts_no_confirm() {
        let cli = Cli::parse_from(["raemote", "update", "--no-confirm"]);
        match cli.command {
            Commands::Update {
                no_confirm, check, ..
            } => {
                assert!(no_confirm);
                assert!(!check);
            }
            _ => panic!("expected `update`"),
        }
    }

    #[test]
    fn default_bin_dir_comparison_is_exact() {
        let home = tempfile::tempdir().unwrap();
        let default = home.path().join(".local").join("bin");
        let custom = home.path().join("custom");
        std::fs::create_dir_all(&default).unwrap();
        std::fs::create_dir_all(&custom).unwrap();

        assert!(is_default_bin_dir_with_home(&default, Some(home.path())));
        assert!(!is_default_bin_dir_with_home(&custom, Some(home.path())));
        assert!(!is_default_bin_dir_with_home(&default, None));
    }

    #[test]
    fn write_probe_detects_a_writable_directory() {
        let dir = tempfile::tempdir().unwrap();
        assert!(dir_is_writable(dir.path()));
        assert!(!dir_is_writable(&dir.path().join("does-not-exist")));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
            if unsafe { libc::geteuid() } != 0 {
                assert!(!dir_is_writable(dir.path()));
            }
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }

    #[test]
    fn service_activate_parses_grace_and_backup() {
        let cli = Cli::parse_from([
            "raemote",
            "service",
            "activate",
            "--grace-secs",
            "5",
            "--backup-dir",
            "/tmp/raemote-backup",
        ]);
        match cli.command {
            Commands::Service {
                command:
                    ServiceCommands::Activate {
                        grace_secs,
                        backup_dir,
                        daemonize,
                    },
            } => {
                assert_eq!(grace_secs, 5);
                assert_eq!(backup_dir, Some(PathBuf::from("/tmp/raemote-backup")));
                assert!(!daemonize);
            }
            _ => panic!("expected `service activate`"),
        }
    }

    #[test]
    fn activating_an_upgrade_defaults_to_a_bounded_idle_wait() {
        let cli = Cli::parse_from(["raemote", "service", "activate"]);
        match cli.command {
            Commands::Service {
                command: ServiceCommands::Activate { grace_secs, .. },
            } => assert_eq!(grace_secs, 900),
            _ => panic!("expected `service activate`"),
        }
    }

    #[test]
    fn copy_binaries_replaces_both_and_marks_them_executable() {
        let backup = tempfile::tempdir().unwrap();
        let bin = tempfile::tempdir().unwrap();
        std::fs::write(backup.path().join("raemote"), b"old-cli").unwrap();
        std::fs::write(backup.path().join("raemoted"), b"old-daemon").unwrap();
        std::fs::write(bin.path().join("raemote"), b"new-cli").unwrap();
        std::fs::write(bin.path().join("raemoted"), b"new-daemon").unwrap();

        copy_binaries(backup.path(), bin.path()).unwrap();

        assert_eq!(
            std::fs::read(bin.path().join("raemote")).unwrap(),
            b"old-cli"
        );
        assert_eq!(
            std::fs::read(bin.path().join("raemoted")).unwrap(),
            b"old-daemon"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(bin.path().join("raemote"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o755);
        }
    }

    #[test]
    fn update_status_roundtrips_as_private_json() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("update-status.json");
        write_update_status(&path, &serde_json::json!({"ok": true, "version": "1.2.3"}));
        let text = std::fs::read_to_string(&path).unwrap();
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["ok"], true);
        assert_eq!(value["version"], "1.2.3");
    }
}
