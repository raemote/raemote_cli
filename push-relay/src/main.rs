//! Raemote push relay and entitlement service.
//!
//! This binary deliberately shares no code with Bark. The cryptographic and
//! wire helpers live in this workspace and are checked against the frozen
//! vectors in the design document.

mod admin;
mod apns;
mod auth;
mod crypto;
mod db;
mod entitlement;
mod error;
mod protocol;
mod server;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use apns::{ApnsSender, MockApns, RealApns, parse_environment};
use clap::{Args, Parser, Subcommand};
use crypto::MasterKey;
use db::Database;
use entitlement::{AppleNotificationVerifier, ConfiguredAppleVerifier, UnconfiguredAppleVerifier};

/// Push relay and entitlement service.
#[derive(Debug, Parser)]
#[command(name = "raemote-push-relay", version, about)]
struct Cli {
    /// Optional maintenance subcommand. With no subcommand, serve.
    #[command(subcommand)]
    command: Option<Command>,

    #[command(flatten)]
    serve: ServeArgs,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Local-only account and server administration.
    Admin {
        #[command(subcommand)]
        command: AdminCommand,
    },
}

#[derive(Debug, Args)]
struct ServeArgs {
    /// Address to listen on.
    #[arg(long, default_value = "127.0.0.1:8787")]
    listen: SocketAddr,

    /// SQLite database path.
    #[arg(long, default_value = "./raemote-push-relay.sqlite")]
    database: PathBuf,

    /// 32-byte master key as 64 lowercase hex characters.
    #[arg(
        long,
        env = "RAEMOTE_RELAY_MASTER_KEY",
        conflicts_with = "master_key_file"
    )]
    master_key: Option<String>,

    /// File containing the master key. Created with mode 0600 when absent.
    #[arg(long)]
    master_key_file: Option<PathBuf>,

    /// APNs environment: development or production.
    #[arg(long, default_value = "development")]
    apns_env: String,

    /// APNs .p8 provider key. Required unless --mock-apns is used.
    #[arg(long)]
    apns_key: Option<PathBuf>,

    /// APNs key id. Required unless --mock-apns is used.
    #[arg(long)]
    apns_key_id: Option<String>,

    /// Apple Developer Team ID. Required unless --mock-apns is used.
    #[arg(long)]
    apns_team_id: Option<String>,

    /// Allowed APNs topic/bundle id. Repeat for more than one build.
    /// The same list is used as the App Store notification bundle allowlist.
    #[arg(long = "apns-topic", default_value = "top.raemote.connector")]
    apns_topics: Vec<String>,

    /// Auto-renewable subscription product id. Repeat or comma-separate.
    /// When omitted, App Store notification verification stays disabled.
    #[arg(
        long = "apple-product-id",
        env = "RAEMOTE_RELAY_APPLE_PRODUCT_IDS",
        value_delimiter = ','
    )]
    apple_product_ids: Vec<String>,

    /// Write APNs requests to this JSONL file instead of contacting Apple.
    #[arg(long, conflicts_with_all = ["apns_key", "apns_key_id", "apns_team_id"])]
    mock_apns: Option<PathBuf>,

    /// HTTP status the mock APNs returns (200, 400, 410, 413, 429, 500, ...).
    #[arg(long, default_value_t = 200)]
    mock_apns_status: u16,

    /// APNs reason used by the mock (for example BadDeviceToken).
    #[arg(long)]
    mock_apns_reason: Option<String>,

    /// Bootstrap this server token for local development. Requires --dev-server-node.
    #[arg(long, requires = "dev_server_node")]
    dev_server_token: Option<String>,

    /// Bootstrap this server node id for --dev-server-token.
    #[arg(long, requires = "dev_server_token")]
    dev_server_node: Option<String>,

    /// Account id used by the local development bootstrap.
    #[arg(long, default_value = "00000000-0000-4000-8000-000000000001")]
    dev_account_id: String,
}

#[derive(Debug, Subcommand)]
enum AdminCommand {
    /// Create an anonymous account and print its bearer verifier once.
    CreateAccount {
        /// Stable account UUID. Generated when omitted.
        #[arg(long)]
        account_id: Option<String>,
    },

    /// Create or rotate a server token for one iroh node id.
    EnrollServer {
        #[arg(long)]
        account_id: String,
        /// 64-character lowercase hex Ed25519 public key.
        #[arg(long)]
        node: String,
        /// Stable server UUID. Generated when omitted.
        #[arg(long)]
        server_id: Option<String>,
    },

    /// Set a local plan/status snapshot.
    SetPlan {
        #[arg(long)]
        account_id: String,
        /// free or premium.
        #[arg(long)]
        plan: String,
        /// active, grace, expired, refunded, or suspended.
        #[arg(long, default_value = "active")]
        status: String,
        /// Unix expiry. Required for a premium plan.
        #[arg(long)]
        valid_until: Option<u64>,
    },

    /// Suspend (or unsuspend) an account for abuse handling.
    SetSuspended {
        #[arg(long)]
        account_id: String,
        #[arg(long)]
        suspended: bool,
    },

    /// Revoke one server credential.
    RevokeServer {
        #[arg(long)]
        server_id: String,
    },

    /// Delete an account and all of its relay state.
    DeleteAccount {
        #[arg(long)]
        account_id: String,
    },

    /// Print account, server, device, and usage counts.
    ShowAccount {
        #[arg(long)]
        account_id: String,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "raemote_push_relay=info,info".into()),
        )
        .with_target(false)
        .init();

    let cli = Cli::parse();
    match cli.command {
        Some(Command::Admin { command }) => {
            let db = Database::open(&cli.serve.database).await?;
            admin::run(&db, command).await
        }
        None => serve(cli.serve).await,
    }
}

async fn serve(args: ServeArgs) -> Result<()> {
    if !args.listen.ip().is_loopback() && args.mock_apns.is_some() {
        bail!("--mock-apns is only allowed on a loopback listener");
    }
    if !args.listen.ip().is_loopback() && args.dev_server_token.is_some() {
        bail!("--dev-server-token is only allowed on a loopback listener");
    }
    let environment = parse_environment(&args.apns_env)?;
    let topics = validated_topics(&args.apns_topics)?;
    let master = load_master_key(&args)?;
    let db = Database::open(&args.database).await?;

    if let (Some(token), Some(node)) = (&args.dev_server_token, &args.dev_server_node) {
        admin::bootstrap_dev_server(
            &db,
            &args.dev_account_id,
            node,
            token,
            "00000000-0000-4000-8000-000000000002",
        )
        .await?;
        tracing::warn!(
            account = %args.dev_account_id,
            node = %node,
            "local development server credential installed"
        );
    }

    let apns: Arc<dyn ApnsSender> = match &args.mock_apns {
        Some(path) => Arc::new(MockApns::new(
            path.clone(),
            args.mock_apns_status,
            args.mock_apns_reason.clone(),
        )),
        None => {
            let key = args
                .apns_key
                .as_deref()
                .context("--apns-key is required unless --mock-apns is used")?;
            let key_id = args
                .apns_key_id
                .clone()
                .context("--apns-key-id is required unless --mock-apns is used")?;
            let team_id = args
                .apns_team_id
                .clone()
                .context("--apns-team-id is required unless --mock-apns is used")?;
            Arc::new(RealApns::new(key, key_id, team_id, environment)?)
        }
    };

    let apple: Arc<dyn AppleNotificationVerifier> = if args.apple_product_ids.is_empty() {
        tracing::warn!(
            "no --apple-product-id configured; App Store notification verification is disabled"
        );
        Arc::new(UnconfiguredAppleVerifier)
    } else {
        Arc::new(ConfiguredAppleVerifier::new(
            topics.clone(),
            args.apple_product_ids.clone(),
            environment,
        )?)
    };

    let state = server::AppState::new(db, apns, master, topics, environment, apple);
    let app = server::router(state);
    let listener = tokio::net::TcpListener::bind(args.listen)
        .await
        .with_context(|| format!("listen on {}", args.listen))?;
    tracing::info!(
        listen = %args.listen,
        apns_env = environment.as_str(),
        mock_apns = args.mock_apns.is_some(),
        "raemote push relay started"
    );
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("serve push relay")
}

fn validated_topics(values: &[String]) -> Result<Vec<String>> {
    if values.is_empty() {
        bail!("at least one --apns-topic is required");
    }
    let mut topics = Vec::new();
    for value in values {
        protocol::validate_topic(value)?;
        if !topics.iter().any(|existing| existing == value) {
            topics.push(value.clone());
        }
    }
    Ok(topics)
}

fn load_master_key(args: &ServeArgs) -> Result<MasterKey> {
    if let Some(value) = &args.master_key {
        return MasterKey::from_hex(value);
    }
    let path = args
        .master_key_file
        .clone()
        .unwrap_or_else(|| database_sidecar(&args.database));
    match std::fs::read_to_string(&path) {
        Ok(value) => MasterKey::from_hex(value.trim()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let key = MasterKey::random();
            std::fs::write(&path, format!("{}\n", key.to_hex()))
                .with_context(|| format!("write master key {}", path.display()))?;
            restrict_file(&path)?;
            tracing::warn!(
                path = %path.display(),
                "generated a new relay master key; back it up before production use"
            );
            Ok(key)
        }
        Err(err) => Err(err).with_context(|| format!("read master key {}", path.display())),
    }
}

fn database_sidecar(database: &Path) -> PathBuf {
    let mut name = database.as_os_str().to_os_string();
    name.push(".master-key");
    PathBuf::from(name)
}

fn restrict_file(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("chmod 0600 {}", path.display()))?;
    }
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
    tracing::info!("shutdown requested");
}
