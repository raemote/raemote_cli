//! Push notification orchestration for `raemoted`.
//!
//! V1 only supports `raemoted → iOS client`. A CLI client has no APNs token and
//! therefore receives a clear `push_not_registered` error instead of a silent
//! local fallback.

pub mod client;
pub mod credentials;
pub mod envelope;
pub mod registry;

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Result, bail};
use iroh::{EndpointId, SecretKey};
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

use crate::auth::AuthState;
use crate::catalog::Catalog;
use crate::config::Config;

use self::client::{Entitlement, RelayClient, RelayError, Usage};
use self::credentials::{PushCredentialsStore, ServerCredential};
use self::envelope::{
    DEFAULT_TTL_SECS, Envelope, EnvelopeAad, MAX_APNS_PAYLOAD_BYTES, MAX_TTL_SECS, MIN_TTL_SECS,
    NotifyTarget, Plaintext, PushEnvironment, b64_decode, b64_encode, decode_key,
    enrollment_canonical, estimated_apns_payload_size, new_message_id, new_nonce, unix_now,
    validate_app_path, validate_collapse, validate_key_id, validate_username,
};
use self::registry::{PushKey, PushRegistration, PushRegistry};

/// Body of `PUT /_hub/push`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterRequest {
    /// APNs token, hex. Opaque to the server; forwarded to the relay once.
    pub apns_token: String,
    /// Which APNs host the token belongs to.
    pub environment: PushEnvironment,
    /// Bundle id of the app that registered the token.
    pub topic: String,
    /// Eight random bytes as lowercase hex.
    pub key_id: String,
    /// 32-byte AES key, base64url without padding.
    pub key: String,
}

/// Public view of one device's push state. Never contains key material.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushRegistrationView {
    /// Whether outbound push is enabled on the server.
    pub enabled: bool,
    /// Whether this device has a registration.
    pub registered: bool,
    /// Relay device id, when registered.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    /// Current key id, when registered.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    /// APNs environment, when registered.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub environment: Option<PushEnvironment>,
    /// APNs topic, when registered.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub topic: Option<String>,
    /// Configured relay base URL (not a secret).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub relay_url: String,
}

/// One server credential installed by a paired phone over the iroh channel.
///
/// This is the v1 self-serve path: the phone obtains a server-scoped token from
/// the entitlement service, then sends it here. The credential never travels
/// through an unauthenticated channel.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallCredentialRequest {
    /// Entitlement-service server id.
    pub server_id: String,
    /// Server-scoped bearer token.
    pub server_token: String,
    /// Push relay base URL.
    pub relay_url: String,
}

/// Public view of an installed server credential (never the token).
#[derive(Debug, Clone, Serialize)]
pub struct InstalledCredentialView {
    /// Whether push is enabled after the install.
    pub enabled: bool,
    /// The installed server id.
    pub server_id: String,
    /// The normalized relay URL.
    pub relay_url: String,
}

/// Proof that this server holds the private key for its iroh node id.
///
/// The phone forwards this to the entitlement service when it asks for a
/// server-scoped credential, so knowing a public node id is not enough to
/// pre-enroll (and squat) someone else's server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollmentProof {
    /// 64-character lowercase hex node id.
    pub node: String,
    /// Unix seconds.
    pub timestamp: u64,
    /// 16 random bytes, base64url without padding.
    pub nonce: String,
    /// Ed25519 signature over [`envelope::enrollment_canonical`].
    pub signature: String,
}

/// Diagnostics for one installed server credential.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushCredentialStatus {
    /// Entitlement-service server id (not a secret).
    pub server_id: String,
    /// Relay base URL.
    pub relay_url: String,
    /// The last entitlement snapshot for this credential, when fetched.
    pub entitlement: Option<EntitlementSnapshot>,
    /// Why the last entitlement refresh failed, if it did.
    pub entitlement_error: Option<String>,
}

/// Diagnostics for `raemote status` / `doctor`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushStatus {
    /// Whether outbound push is enabled.
    pub enabled: bool,
    /// Installed server credentials, sorted by server id.
    pub credentials: Vec<PushCredentialStatus>,
    /// Number of local device registrations.
    pub registered_devices: usize,
    /// Last relay/notify error, if any.
    pub last_error: Option<String>,
}

/// A server entitlement snapshot plus when it was fetched.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntitlementSnapshot {
    /// The relay's effective plan view.
    #[serde(flatten)]
    pub entitlement: Entitlement,
    /// Unix time the snapshot was fetched.
    pub fetched_at: u64,
}

/// How often the daemon refreshes its entitlement snapshot.
///
/// The relay remains the source of truth, so this cache is only for UI and
/// diagnostics. A stale snapshot never authorizes a push.
pub const ENTITLEMENT_REFRESH_SECS: u64 = 10 * 60;

/// One notify request. The daemon resolves `device_id` before filling this in.
#[derive(Debug, Clone)]
pub struct NotifyRequest {
    /// Resolved phone node id.
    pub node: EndpointId,
    /// Notification title.
    pub title: String,
    /// Notification body.
    pub content: String,
    /// Tap destination.
    pub target: Option<NotifyTarget>,
    /// Time to live in seconds.
    pub ttl_secs: Option<u64>,
    /// Optional collapse id.
    pub collapse: Option<String>,
    /// Hide the lock-screen preview.
    pub private: bool,
    /// Encrypt and validate but do not contact the relay.
    pub dry_run: bool,
    /// Reuse a message id after a failed attempt.
    pub message_id: Option<String>,
}

/// One notify request fanned out server-side (no device selected).
#[derive(Debug, Clone)]
pub struct NotifyAllRequest {
    /// Notification title.
    pub title: String,
    /// Notification body.
    pub content: String,
    /// Tap destination.
    pub target: Option<NotifyTarget>,
    /// Time to live in seconds.
    pub ttl_secs: Option<u64>,
    /// Optional collapse id.
    pub collapse: Option<String>,
    /// Hide the lock-screen preview.
    pub private: bool,
    /// Encrypt and validate but do not contact the relay.
    pub dry_run: bool,
}

/// Per-device result of a fan-out notification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceNotifyResult {
    /// Phone node id.
    pub device: String,
    /// Display name of the device.
    pub name: String,
    /// Whether this device's notification succeeded.
    pub ok: bool,
    /// Message id on success.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Remaining daily quota reported by the relay, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining: Option<u64>,
    /// Whether this was a dry run.
    pub dry_run: bool,
    /// Failure message on error.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Result of notifying every authorized, registered device.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FanoutOutcome {
    /// Number of notifications accepted (or validated for a dry run).
    pub delivered: usize,
    /// Number of devices that failed.
    pub failed: usize,
    /// Per-device details, in registry order.
    pub results: Vec<DeviceNotifyResult>,
}

/// Result of an encryption/relay attempt.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotifyOutcome {
    /// Whether the notification was accepted (or would be, for a dry run).
    pub ok: bool,
    /// Message id, also the retry/idempotency key.
    pub id: String,
    /// Relay device id.
    pub device_id: String,
    /// AES key id.
    pub key_id: String,
    /// Unix expiry.
    pub exp: u64,
    /// Estimated APNs payload size.
    pub payload_size: usize,
    /// APNs id, when the relay reached APNs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub apns_id: Option<String>,
    /// Remaining daily quota, when reported.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining: Option<u64>,
    /// True when the relay was not contacted.
    pub dry_run: bool,
}

/// Machine-readable category of a push failure.
///
/// The HTTP layer maps this to a status/code once, instead of re-guessing from
/// error message text (which turned every wording change into an API change).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushErrorKind {
    /// Push is off in config.
    Disabled,
    /// The target device has no local push registration.
    NotRegistered,
    /// The requested target app does not exist or is not shared with the device.
    InvalidTarget,
    /// The target is SSH but the server has SSH forwarding disabled.
    SshDisabled,
    /// A validated field or the encrypted payload is too large.
    PayloadTooLarge,
    /// The relay reported the daily quota is exhausted.
    QuotaExceeded,
    /// The relay reported the device's APNs token is no longer valid.
    DeviceGone,
    /// The relay could not be reached or answered malformed.
    Relay,
    /// Any other invalid request.
    Invalid,
}

/// A push-subsystem error: a category for callers plus the original
/// human-readable message (used by the CLI and HTTP `error` field).
#[derive(Debug, Clone)]
pub struct PushError {
    kind: PushErrorKind,
    message: String,
}

impl PushError {
    /// Build an error with an explicit category.
    pub fn new(kind: PushErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    /// The category callers branch on.
    pub fn kind(&self) -> PushErrorKind {
        self.kind
    }

    /// Classify and wrap a relay-client error.
    pub fn relay(err: RelayError) -> Self {
        let kind = match err.code.as_str() {
            "quota_exceeded" => PushErrorKind::QuotaExceeded,
            "device_gone" => PushErrorKind::DeviceGone,
            "payload_too_large" => PushErrorKind::PayloadTooLarge,
            "relay_timeout"
            | "relay_unreachable"
            | "relay_read_error"
            | "invalid_response"
            | "push_not_configured" => PushErrorKind::Relay,
            _ => PushErrorKind::Invalid,
        };
        Self {
            kind,
            message: err.to_string(),
        }
    }

    fn invalid(message: impl Into<String>) -> Self {
        Self::new(PushErrorKind::Invalid, message)
    }
}

impl std::fmt::Display for PushError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for PushError {}

/// Result of removing a device's registration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnregisterOutcome {
    /// Whether a local registration was removed.
    pub removed: bool,
    /// Whether the relay was asked to remove its binding.
    pub relay_notified: bool,
    /// A non-fatal relay error.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

/// The push subsystem shared by the HTTP API, IPC, and daemon lifecycle.
pub struct PushService {
    config: Arc<RwLock<Config>>,
    catalog: Arc<RwLock<Catalog>>,
    registry: PushRegistry,
    credentials: PushCredentialsStore,
    secret: SecretKey,
    node_id: EndpointId,
    last_error: Arc<RwLock<Option<String>>>,
    entitlements: Arc<RwLock<BTreeMap<String, EntitlementSnapshot>>>,
    entitlement_errors: Arc<RwLock<BTreeMap<String, String>>>,
}

impl std::fmt::Debug for PushService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushService")
            .field("node_id", &self.node_id)
            .field("registry", &self.registry.dir())
            .finish_non_exhaustive()
    }
}

impl PushService {
    /// Build the service. `secret` is the server's persistent iroh key.
    pub fn new(
        config: Arc<RwLock<Config>>,
        catalog: Arc<RwLock<Catalog>>,
        secret: SecretKey,
        node_id: EndpointId,
    ) -> Result<Self> {
        Ok(Self::with_registry(
            config,
            catalog,
            secret,
            node_id,
            PushRegistry::open_default()?,
        ))
    }

    /// Build the service with an explicit registry directory (tests).
    pub fn with_registry(
        config: Arc<RwLock<Config>>,
        catalog: Arc<RwLock<Catalog>>,
        secret: SecretKey,
        node_id: EndpointId,
        registry: PushRegistry,
    ) -> Self {
        let credentials = PushCredentialsStore::new(registry.dir().join("credentials.json"));
        Self {
            config,
            catalog,
            registry,
            credentials,
            secret,
            node_id,
            last_error: Arc::new(RwLock::new(None)),
            entitlements: Arc::new(RwLock::new(BTreeMap::new())),
            entitlement_errors: Arc::new(RwLock::new(BTreeMap::new())),
        }
    }

    /// The local registry (used by status and tests).
    pub fn registry(&self) -> &PushRegistry {
        &self.registry
    }

    /// Build a short-lived proof that this server owns its node key.
    ///
    /// Only a paired device can call the HTTP route that exposes this; the
    /// signature is useless without the server's private key.
    pub fn enrollment_proof(&self) -> EnrollmentProof {
        let node = self.node_id.to_string();
        let timestamp = unix_now();
        let nonce = b64_encode(&rand::random::<[u8; 16]>());
        let canonical = enrollment_canonical(&node, timestamp, &nonce);
        let signature = b64_encode(&self.secret.sign(canonical.as_bytes()).to_bytes());
        EnrollmentProof {
            node,
            timestamp,
            nonce,
            signature,
        }
    }

    /// Build a relay client from one installed credential.
    fn relay_client(&self, credential: &ServerCredential) -> std::result::Result<RelayClient, PushError> {
        let (timeout, allow_insecure) = {
            let cfg = self.config.read().expect("config poisoned");
            (
                cfg.push.request_timeout_secs,
                cfg.push.allow_insecure_loopback,
            )
        };
        RelayClient::new(
            &credential.relay_url,
            &credential.server_token,
            Duration::from_secs(timeout),
            allow_insecure,
            self.secret.clone(),
            self.node_id,
        )
        .map_err(|err| {
            PushError::relay(RelayError {
                status: None,
                code: "push_not_configured".into(),
                message: err.to_string(),
                retry_after: None,
            })
        })
    }

    /// Build a relay client for one phone from the credential its account
    /// installed over the authenticated iroh channel.
    fn client_for_node(&self, node: EndpointId) -> std::result::Result<RelayClient, PushError> {
        let enabled = self.config.read().expect("config poisoned").push.enabled;
        if !enabled {
            return Err(PushError::new(
                PushErrorKind::Disabled,
                "push is disabled (set push.enabled = true)",
            ));
        }
        let credential = self.credentials.credential_for(node).map_err(invalid_anyhow)?;
        let Some(credential) = credential else {
            return Err(PushError::new(
                PushErrorKind::Disabled,
                "no push credential is installed for this device; enable notifications from the paired phone",
            ));
        };
        self.relay_client(&credential)
    }

    /// Store a server credential installed by one paired phone and associate
    /// that phone with it.
    pub fn remember_credential(
        &self,
        node: EndpointId,
        credential: ServerCredential,
    ) -> Result<()> {
        self.credentials.remember(node, credential)
    }

    /// Register or replace one device's APNs token and key.
    pub async fn register(
        &self,
        node: EndpointId,
        request: RegisterRequest,
    ) -> std::result::Result<PushRegistrationView, PushError> {
        let client = self.client_for_node(node)?;
        validate_key_id(&request.key_id).map_err(invalid_error)?;
        decode_key(&request.key).map_err(invalid_error)?;
        validate_topic(&request.topic)?;
        let apns_token = normalize_apns_token(&request.apns_token)?;
        let previous = self.registry.load(node).map_err(invalid_anyhow)?;
        let previous_device_id = previous.as_ref().map(|r| r.device_id.as_str());
        let registered = client
            .register_device(
                &apns_token,
                request.environment,
                &request.topic,
                previous_device_id,
            )
            .await
            .map_err(PushError::relay)?;
        let now = unix_now();
        let mut registration = PushRegistration {
            device_id: registered.device_id,
            environment: request.environment,
            topic: request.topic,
            keys: Vec::new(),
            updated_at: now,
        };
        if let Some(previous) = previous {
            registration.keys = previous.keys;
        }
        registration.upsert_key(&request.key_id, &request.key, now);
        self.registry
            .save(node, &registration)
            .map_err(invalid_anyhow)?;
        *self.last_error.write().expect("last_error poisoned") = None;
        Ok(self.view_for(node, Some(registration)))
    }

    /// Remove a device's local registration and best-effort delete its binding.
    pub async fn unregister(
        &self,
        node: EndpointId,
    ) -> std::result::Result<UnregisterOutcome, PushError> {
        let Some(registration) = self.registry.load(node).map_err(invalid_anyhow)? else {
            return Ok(UnregisterOutcome {
                removed: false,
                relay_notified: false,
                warning: None,
            });
        };
        let mut warning = None;
        let mut relay_notified = false;
        if let Ok(client) = self.client_for_node(node) {
            match client.delete_device(&registration.device_id).await {
                Ok(()) => relay_notified = true,
                Err(err) => warning = Some(err.to_string()),
            }
        }
        let removed = self.registry.remove(node).map_err(invalid_anyhow)?;
        let _ = self.credentials.forget_device(node);
        if let Some(warning) = &warning {
            self.record_error(warning.clone());
        }
        Ok(UnregisterOutcome {
            removed,
            relay_notified,
            warning,
        })
    }

    /// Today's notification quota usage for the calling phone's account.
    pub async fn usage(&self, node: EndpointId) -> std::result::Result<Usage, PushError> {
        let client = self.client_for_node(node)?;
        client.usage().await.map_err(PushError::relay)
    }

    /// Public view of one device's registration.
    pub fn view(&self, node: EndpointId) -> std::result::Result<PushRegistrationView, PushError> {
        let registration = self.registry.load(node).map_err(invalid_anyhow)?;
        Ok(self.view_for(node, registration))
    }

    fn view_for(
        &self,
        node: EndpointId,
        registration: Option<PushRegistration>,
    ) -> PushRegistrationView {
        let enabled = {
            let cfg = self.config.read().expect("config poisoned");
            cfg.push.enabled
        };
        let relay_url = self
            .credentials
            .credential_for(node)
            .ok()
            .flatten()
            .map(|credential| credential.relay_url)
            .unwrap_or_default();
        match registration {
            Some(registration) => {
                let key_id = registration.current_key().map(|k| k.key_id.clone());
                PushRegistrationView {
                    enabled,
                    registered: true,
                    device_id: Some(registration.device_id),
                    key_id,
                    environment: Some(registration.environment),
                    topic: Some(registration.topic),
                    relay_url,
                }
            }
            None => PushRegistrationView {
                enabled,
                registered: false,
                device_id: None,
                key_id: None,
                environment: None,
                topic: None,
                relay_url,
            },
        }
    }

    /// Server-wide push diagnostics.
    pub fn status(&self) -> PushStatus {
        let enabled = self.config.read().expect("config poisoned").push.enabled;
        let entitlements = self.entitlements.read().expect("entitlements poisoned");
        let errors = self
            .entitlement_errors
            .read()
            .expect("entitlement_errors poisoned");
        let credentials = self
            .credentials
            .all()
            .unwrap_or_default()
            .into_iter()
            .map(|credential| PushCredentialStatus {
                entitlement: entitlements.get(&credential.server_id).cloned(),
                entitlement_error: errors.get(&credential.server_id).cloned(),
                server_id: credential.server_id,
                relay_url: credential.relay_url,
            })
            .collect();
        PushStatus {
            enabled,
            credentials,
            registered_devices: self.registry.count(),
            last_error: self.last_error.read().expect("last_error poisoned").clone(),
        }
    }

    /// The cached entitlement snapshot for the credential owning `node`.
    pub fn entitlement_for(&self, node: EndpointId) -> Option<EntitlementSnapshot> {
        let credential = self.credentials.credential_for(node).ok().flatten()?;
        self.entitlements
            .read()
            .expect("entitlements poisoned")
            .get(&credential.server_id)
            .cloned()
    }

    /// Refresh every installed credential's entitlement snapshot from its relay.
    ///
    /// This is deliberately advisory: push authorization and quota are still
    /// enforced by the relay on every request. A failed refresh keeps the
    /// previous snapshot and records the error for `status`/`doctor`.
    pub async fn refresh_entitlement(&self) -> Result<()> {
        let enabled = self.config.read().expect("config poisoned").push.enabled;
        if !enabled {
            self.entitlement_errors
                .write()
                .expect("entitlement_errors poisoned")
                .clear();
            return Ok(());
        }
        let credentials = self.credentials.all()?;
        let current: std::collections::BTreeSet<&str> = credentials
            .iter()
            .map(|credential| credential.server_id.as_str())
            .collect();
        let mut snapshots = self.entitlements.read().expect("entitlements poisoned").clone();
        snapshots.retain(|server_id, _| current.contains(server_id.as_str()));
        let mut errors = BTreeMap::new();
        for credential in &credentials {
            match self.relay_client(credential) {
                Ok(client) => match client.entitlement(&credential.server_id).await {
                    Ok(entitlement) => {
                        snapshots.insert(
                            credential.server_id.clone(),
                            EntitlementSnapshot {
                                entitlement,
                                fetched_at: unix_now(),
                            },
                        );
                    }
                    Err(err) => {
                        errors.insert(credential.server_id.clone(), err.to_string());
                    }
                },
                Err(err) => {
                    errors.insert(credential.server_id.clone(), err.to_string());
                }
            }
        }
        *self.entitlements.write().expect("entitlements poisoned") = snapshots;
        *self
            .entitlement_errors
            .write()
            .expect("entitlement_errors poisoned") = errors.clone();
        if !errors.is_empty() {
            bail!(
                "{}",
                errors
                    .into_values()
                    .collect::<Vec<_>>()
                    .join("; ")
            );
        }
        Ok(())
    }

    /// Refresh immediately, then every [`ENTITLEMENT_REFRESH_SECS`] until
    /// shutdown. Each pass reads the installed credentials, so a phone that
    /// installs or rotates one needs no config reload.
    pub async fn refresh_entitlement_until_shutdown(&self, shutdown: Arc<Notify>) {
        loop {
            match self.refresh_entitlement().await {
                Ok(()) => tracing::debug!("push entitlement snapshots refreshed"),
                Err(error) => tracing::warn!("push entitlement refresh failed: {error:#}"),
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(ENTITLEMENT_REFRESH_SECS)) => {}
                _ = shutdown.notified() => break,
            }
        }
    }

    /// Whether a device has a local push registration.
    pub fn is_registered(&self, node: EndpointId) -> bool {
        self.registry.load(node).ok().flatten().is_some()
    }

    /// Encrypt and (unless `dry_run`) send one notification.
    pub async fn notify(
        &self,
        auth: &AuthState,
        request: NotifyRequest,
    ) -> std::result::Result<NotifyOutcome, PushError> {
        validate_title(&request.title)?;
        if request.content.len() > 8192 {
            return Err(PushError::new(
                PushErrorKind::PayloadTooLarge,
                "content is too long",
            ));
        }
        let registration = self
            .registry
            .load(request.node)
            .map_err(invalid_anyhow)?
            .ok_or_else(|| {
                PushError::new(
                    PushErrorKind::NotRegistered,
                    "push_not_registered: this device has no push registration. V1 only \
                     supports raemoted → iOS; a CLI-only client cannot receive notifications",
                )
            })?;
        let key = registration
            .current_key()
            .ok_or_else(|| PushError::invalid("push registration has no key"))?;
        let key_bytes = decode_key(&key.key).map_err(invalid_error)?;
        self.validate_target(auth, request.node, request.target.as_ref())?;

        let ttl = request.ttl_secs.unwrap_or(DEFAULT_TTL_SECS);
        if ttl < MIN_TTL_SECS {
            return Err(PushError::invalid(format!(
                "ttl must be at least {MIN_TTL_SECS} seconds"
            )));
        }
        if ttl > MAX_TTL_SECS {
            return Err(PushError::invalid(format!(
                "ttl must be at most {MAX_TTL_SECS} seconds (7 days)"
            )));
        }
        if let Some(collapse) = &request.collapse {
            validate_collapse(collapse).map_err(invalid_error)?;
        }
        let now = unix_now();
        let exp = now.saturating_add(ttl);
        let id = match request.message_id {
            Some(value) => uuid::Uuid::parse_str(&value)
                .map(|id| id.to_string())
                .map_err(|_| PushError::invalid("message id must be a UUID"))?,
            None => new_message_id(),
        };
        let nonce = new_nonce();
        // The envelope's node field is the server that authored the message:
        // the relay copies its authenticated server node into the APNs payload,
        // and the phone binds that same value into the AES-GCM AAD. Using the
        // target phone's node id here makes every notification fail
        // authentication on the phone.
        let node = self.node_id.to_string();
        let aad = EnvelopeAad {
            id: &id,
            node: &node,
            device_id: &registration.device_id,
            key_id: &key.key_id,
            nonce: &nonce,
            exp,
        };
        let plaintext = Plaintext {
            v: envelope::PROTOCOL_VERSION,
            title: request.title,
            content: request.content,
            created_at: now,
            private: request.private,
            target: request.target,
        };
        let ciphertext = envelope::encrypt(&key_bytes, &aad, &plaintext).map_err(invalid_error)?;
        let envelope = Envelope {
            v: envelope::PROTOCOL_VERSION,
            id: id.clone(),
            device_id: registration.device_id.clone(),
            key_id: key.key_id.clone(),
            nonce,
            ct: b64_encode(&ciphertext),
            exp,
            collapse: request.collapse,
            priority: "normal".into(),
        };
        let payload_size = estimated_apns_payload_size(&node, &envelope);
        if payload_size > MAX_APNS_PAYLOAD_BYTES {
            return Err(PushError::new(
                PushErrorKind::PayloadTooLarge,
                format!(
                    "notification is too large for APNs ({} bytes, limit {}); \
                     shorten the title/content/path",
                    payload_size, MAX_APNS_PAYLOAD_BYTES
                ),
            ));
        }
        let mut outcome = NotifyOutcome {
            ok: true,
            id,
            device_id: registration.device_id.clone(),
            key_id: key.key_id.clone(),
            exp,
            payload_size,
            apns_id: None,
            remaining: None,
            dry_run: request.dry_run,
        };
        if request.dry_run {
            return Ok(outcome);
        }
        let client = self.client_for_node(request.node)?;
        match client.push(&envelope).await {
            Ok(receipt) => {
                outcome.apns_id = receipt.apns_id;
                outcome.remaining = Some(receipt.remaining);
                *self.last_error.write().expect("last_error poisoned") = None;
                Ok(outcome)
            }
            Err(err) => {
                self.record_error(err.to_string());
                let kind = PushError::relay(err.clone()).kind();
                Err(PushError::new(
                    kind,
                    format!(
                        "{err} (message id {} — reuse it with --id to retry safely)",
                        outcome.id
                    ),
                ))
            }
        }
    }

    /// Encrypt and (unless `dry_run`) notify every authorized device that has
    /// a local push registration. Unregistered or revoked devices are skipped.
    pub async fn notify_all(&self, auth: &AuthState, request: NotifyAllRequest) -> FanoutOutcome {
        let names: std::collections::HashMap<EndpointId, String> = auth
            .device_infos()
            .into_iter()
            .map(|device| (device.node_id, device.name))
            .collect();
        let nodes: Vec<EndpointId> = self
            .registry
            .list()
            .into_iter()
            .map(|(node, _)| node)
            .filter(|node| auth.is_authorized(*node))
            .collect();
        let mut results = Vec::with_capacity(nodes.len());
        for node in nodes {
            let name = names
                .get(&node)
                .cloned()
                .unwrap_or_else(|| crate::auth::default_device_name(node));
            let outcome = self
                .notify(
                    auth,
                    NotifyRequest {
                        node,
                        title: request.title.clone(),
                        content: request.content.clone(),
                        target: request.target.clone(),
                        ttl_secs: request.ttl_secs,
                        collapse: request.collapse.clone(),
                        private: request.private,
                        dry_run: request.dry_run,
                        message_id: None,
                    },
                )
                .await;
            let result = match outcome {
                Ok(outcome) => DeviceNotifyResult {
                    device: node.to_string(),
                    name,
                    ok: true,
                    id: Some(outcome.id),
                    remaining: outcome.remaining,
                    dry_run: outcome.dry_run,
                    error: None,
                },
                Err(err) => DeviceNotifyResult {
                    device: node.to_string(),
                    name,
                    ok: false,
                    id: None,
                    remaining: None,
                    dry_run: request.dry_run,
                    error: Some(err.to_string()),
                },
            };
            results.push(result);
        }
        let delivered = results.iter().filter(|result| result.ok).count();
        let failed = results.len().saturating_sub(delivered);
        FanoutOutcome {
            delivered,
            failed,
            results,
        }
    }

    fn validate_target(
        &self,
        auth: &AuthState,
        node: EndpointId,
        target: Option<&NotifyTarget>,
    ) -> std::result::Result<(), PushError> {
        match target {
            None | Some(NotifyTarget::Server) => Ok(()),
            Some(NotifyTarget::App { name, path }) => {
                validate_app_path(path).map_err(invalid_error)?;
                let origin = {
                    let catalog = self.catalog.read().expect("catalog poisoned");
                    catalog.find(name).map(|app| app.origin.clone())
                };
                let Some(origin) = origin else {
                    return Err(PushError::new(
                        PushErrorKind::InvalidTarget,
                        format!("unknown app \"{name}\" in the current catalog"),
                    ));
                };
                if !auth.can_access_port(node, origin.port) {
                    return Err(PushError::new(
                        PushErrorKind::InvalidTarget,
                        format!("app \"{name}\" is not shared with this device"),
                    ));
                }
                Ok(())
            }
            Some(NotifyTarget::Ssh { user }) => {
                if let Some(user) = user {
                    validate_username(user).map_err(invalid_error)?;
                }
                let sshd = self.config.read().expect("config poisoned").sshd.enabled;
                if !sshd {
                    return Err(PushError::new(
                        PushErrorKind::SshDisabled,
                        "SSH forwarding is disabled (set sshd.enabled = true)",
                    ));
                }
                Ok(())
            }
        }
    }

    fn record_error(&self, error: String) {
        *self.last_error.write().expect("last_error poisoned") = Some(error);
    }
}

impl Clone for PushService {
    fn clone(&self) -> Self {
        Self {
            config: self.config.clone(),
            catalog: self.catalog.clone(),
            registry: self.registry.clone(),
            credentials: self.credentials.clone(),
            secret: self.secret.clone(),
            node_id: self.node_id,
            last_error: self.last_error.clone(),
            entitlements: self.entitlements.clone(),
            entitlement_errors: self.entitlement_errors.clone(),
        }
    }
}

/// Resolve `needle` against the authorized device set.
///
/// A full node id always wins. A unique prefix, or an exact (case-insensitive)
/// display name, is accepted for convenience. Ambiguity is an error.
pub fn resolve_device(auth: &AuthState, needle: &str) -> Result<EndpointId> {
    let needle = needle.trim();
    if needle.is_empty() {
        bail!("no device id given");
    }
    let devices = auth.device_infos();
    if let Ok(id) = needle.parse::<EndpointId>()
        && devices.iter().any(|d| d.node_id == id)
    {
        return Ok(id);
    }
    let lower = needle.to_ascii_lowercase();
    let prefix_matches: Vec<EndpointId> = devices
        .iter()
        .filter(|d| {
            d.node_id
                .to_string()
                .to_ascii_lowercase()
                .starts_with(&lower)
        })
        .map(|d| d.node_id)
        .collect();
    if prefix_matches.len() == 1 {
        return Ok(prefix_matches[0]);
    }
    if prefix_matches.len() > 1 {
        bail!("device id prefix is ambiguous");
    }
    let name_matches: Vec<EndpointId> = devices
        .iter()
        .filter(|d| d.name.eq_ignore_ascii_case(needle))
        .map(|d| d.node_id)
        .collect();
    match name_matches.len() {
        1 => Ok(name_matches[0]),
        0 => bail!("no paired device matches \"{needle}\""),
        _ => bail!("device name is ambiguous; use a node id"),
    }
}

/// Convert an anyhow error from the registry/file layer into the generic
/// "invalid request" push category (matching the old message-based fallback).
fn invalid_anyhow(err: anyhow::Error) -> PushError {
    PushError::invalid(err.to_string())
}

fn invalid_error(err: impl std::fmt::Display) -> PushError {
    PushError::invalid(err.to_string())
}

fn validate_title(title: &str) -> std::result::Result<(), PushError> {
    if title.trim().is_empty() {
        return Err(PushError::invalid("title must not be empty"));
    }
    if title.len() > 512 {
        return Err(PushError::new(
            PushErrorKind::PayloadTooLarge,
            "title is too long",
        ));
    }
    if title.chars().any(|c| c.is_control()) {
        return Err(PushError::invalid("title contains a control character"));
    }
    Ok(())
}

fn validate_topic(topic: &str) -> std::result::Result<(), PushError> {
    if topic.is_empty() || topic.len() > 255 {
        return Err(PushError::invalid("invalid APNs topic"));
    }
    if !topic
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(PushError::invalid("invalid APNs topic"));
    }
    Ok(())
}

fn normalize_apns_token(token: &str) -> std::result::Result<String, PushError> {
    let token = token.trim();
    if token.len() < 2 || token.len() > 400 || !token.len().is_multiple_of(2) {
        return Err(PushError::invalid(
            "APNs token must be hex and at most 200 bytes",
        ));
    }
    if !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PushError::invalid("APNs token must be hex"));
    }
    Ok(token.to_ascii_lowercase())
}

/// Validate a base64url nonce (used by HTTP route tests).
pub fn validate_nonce_b64(value: &str) -> Result<()> {
    let bytes = b64_decode(value)?;
    if bytes.len() != 12 {
        bail!("nonce must be 12 bytes");
    }
    Ok(())
}

/// Validate a base64url key (used by HTTP route tests).
pub fn validate_key_b64(value: &str) -> Result<()> {
    decode_key(value).map(|_| ())
}

/// A key id from a registration, for diagnostics that must not log the key.
pub fn key_id_of(registration: &PushRegistration) -> Option<&str> {
    registration
        .current_key()
        .map(|k: &PushKey| k.key_id.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    #[test]
    fn resolves_full_ids_prefixes_and_names() {
        let auth = AuthState::load(3).unwrap();
        let a = iroh::SecretKey::from_bytes(&[1; 32]).public();
        let b = iroh::SecretKey::from_bytes(&[2; 32]).public();
        let token = auth.mint_token(Duration::from_secs(60)).token_hex;
        assert!(auth.authenticate(a, &token).is_allowed());
        assert!(auth.authenticate(b, &token).is_allowed());
        assert_eq!(resolve_device(&auth, &a.to_string()).unwrap(), a);
        let prefix = &a.to_string()[..8];
        assert_eq!(resolve_device(&auth, prefix).unwrap(), a);
        let name = crate::auth::default_device_name(b);
        assert_eq!(resolve_device(&auth, &name).unwrap(), b);
        assert!(resolve_device(&auth, "not-a-device").is_err());
    }

    #[test]
    fn push_errors_carry_an_explicit_kind() {
        let relay = |code: &str| RelayError {
            status: Some(429),
            code: code.into(),
            message: "relay said no".into(),
            retry_after: None,
        };
        assert_eq!(
            PushError::relay(relay("quota_exceeded")).kind(),
            PushErrorKind::QuotaExceeded
        );
        assert_eq!(
            PushError::relay(relay("device_gone")).kind(),
            PushErrorKind::DeviceGone
        );
        assert_eq!(
            PushError::relay(relay("payload_too_large")).kind(),
            PushErrorKind::PayloadTooLarge
        );
        assert_eq!(
            PushError::relay(relay("relay_timeout")).kind(),
            PushErrorKind::Relay
        );
        assert_eq!(
            PushError::relay(relay("bad_signature")).kind(),
            PushErrorKind::Invalid
        );
        assert_eq!(
            validate_title(&"x".repeat(513)).unwrap_err().kind(),
            PushErrorKind::PayloadTooLarge
        );
        assert_eq!(
            validate_title("ok\n").unwrap_err().kind(),
            PushErrorKind::Invalid
        );
        assert_eq!(
            normalize_apns_token("zz").unwrap_err().kind(),
            PushErrorKind::Invalid
        );
    }

    #[test]
    fn validates_apns_tokens_without_assuming_a_fixed_length() {
        assert_eq!(normalize_apns_token("AABBCC").unwrap(), "aabbcc");
        assert!(normalize_apns_token("abc").is_err());
        assert!(normalize_apns_token("zz").is_err());
    }

    #[test]
    fn enrollment_proof_can_only_be_made_by_the_server_key() {
        let mut config = Config::default();
        config.push.enabled = false;
        let secret = SecretKey::from_bytes(&[9; 32]);
        let service = PushService::new(
            Arc::new(RwLock::new(config)),
            Arc::new(RwLock::new(Catalog::empty())),
            secret.clone(),
            secret.public(),
        )
        .unwrap();
        let proof = service.enrollment_proof();
        assert_eq!(proof.node, secret.public().to_string());
        assert_eq!(b64_decode(&proof.nonce).unwrap().len(), 16);
        let public = ed25519_dalek::VerifyingKey::from_bytes(
            &envelope::decode_lower_hex(&proof.node)
                .unwrap()
                .try_into()
                .unwrap(),
        )
        .unwrap();
        let canonical = enrollment_canonical(&proof.node, proof.timestamp, &proof.nonce);
        let signature: [u8; 64] = b64_decode(&proof.signature).unwrap().try_into().unwrap();
        public
            .verify_strict(
                canonical.as_bytes(),
                &ed25519_dalek::Signature::from_bytes(&signature),
            )
            .unwrap();
    }

    #[tokio::test]
    async fn refreshes_and_caches_the_entitlement_snapshot() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_id = "22222222-2222-4222-8222-222222222222";
        let response = serde_json::json!({
            "account_id": "11111111-1111-4111-8111-111111111111",
            "plan": "pro",
            "status": "active",
            "valid_until": unix_now() + 3600,
            "limits": { "push_per_day": 5000, "devices": 20, "servers": 10 }
        })
        .to_string();
        let expected_path = format!("/v1/servers/{server_id}/entitlement");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = vec![0; 16 * 1024];
            let n = stream.read(&mut request).await.unwrap();
            let request = String::from_utf8_lossy(&request[..n]);
            assert!(request.starts_with("POST /v1/servers/"));
            assert!(request.contains(&expected_path));
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                response.len(),
                response
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        });

        let dir = tempfile::tempdir().unwrap();
        let registry = PushRegistry::new(dir.path().join("push"));
        let mut config = Config::default();
        config.push.enabled = true;
        config.push.allow_insecure_loopback = true;
        let secret = SecretKey::from_bytes(&[5; 32]);
        let service = PushService::with_registry(
            Arc::new(RwLock::new(config)),
            Arc::new(RwLock::new(Catalog::empty())),
            secret.clone(),
            secret.public(),
            registry,
        );
        let phone = SecretKey::from_bytes(&[15; 32]).public();
        service
            .remember_credential(
                phone,
                ServerCredential {
                    server_id: server_id.into(),
                    server_token: "local-dev-server-token".into(),
                    relay_url: format!("http://{addr}"),
                },
            )
            .unwrap();

        service.refresh_entitlement().await.unwrap();
        let snapshot = service.entitlement_for(phone).unwrap();
        assert_eq!(snapshot.entitlement.plan, "pro");
        assert_eq!(snapshot.entitlement.limits.push_per_day, 5000);
        let status = service.status();
        let credential = &status.credentials[0];
        assert_eq!(credential.server_id, server_id);
        assert_eq!(
            credential.entitlement.as_ref().unwrap().entitlement.status,
            "active"
        );
        assert!(credential.entitlement_error.is_none());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn a_failed_entitlement_refresh_is_visible_in_status() {
        let dir = tempfile::tempdir().unwrap();
        let registry = PushRegistry::new(dir.path().join("push"));
        let mut config = Config::default();
        config.push.enabled = true;
        config.push.allow_insecure_loopback = true;
        config.push.request_timeout_secs = 1;
        let secret = SecretKey::from_bytes(&[6; 32]);
        let service = PushService::with_registry(
            Arc::new(RwLock::new(config)),
            Arc::new(RwLock::new(Catalog::empty())),
            secret.clone(),
            secret.public(),
            registry,
        );
        let phone = SecretKey::from_bytes(&[16; 32]).public();
        service
            .remember_credential(
                phone,
                ServerCredential {
                    server_id: "22222222-2222-4222-8222-222222222222".into(),
                    server_token: "local-dev-server-token".into(),
                    relay_url: "http://127.0.0.1:9".into(),
                },
            )
            .unwrap();

        assert!(service.refresh_entitlement().await.is_err());
        let status = service.status();
        let credential = &status.credentials[0];
        assert!(credential.entitlement.is_none());
        assert!(credential.entitlement_error.is_some());
    }

    #[tokio::test]
    async fn notify_all_filters_to_authorized_registered_devices() {
        let dir = tempfile::tempdir().unwrap();
        let registry = PushRegistry::new(dir.path().join("push"));
        let auth = AuthState::load(3).unwrap();
        let authorized = SecretKey::from_bytes(&[11; 32]).public();
        let revoked = SecretKey::from_bytes(&[12; 32]).public();
        let token = auth.mint_token(Duration::from_secs(60)).token_hex;
        assert!(auth.authenticate(authorized, &token).is_allowed());
        for (index, node) in [authorized, revoked].into_iter().enumerate() {
            let registration = PushRegistration {
                device_id: format!("8b0d6b1e-4a2f-4f5b-9b3e-2a5c1f7d9e1{index}"),
                environment: PushEnvironment::Development,
                topic: "top.raemote.connector".into(),
                keys: vec![PushKey {
                    key_id: format!("a1b2c3d4e5f6070{index}"),
                    key: b64_encode(&[7u8 + index as u8; 32]),
                    created_at: 1_760_000_000,
                }],
                updated_at: 1_760_000_000,
            };
            registry.save(node, &registration).unwrap();
        }
        let mut config = Config::default();
        config.push.enabled = false;
        let secret = SecretKey::from_bytes(&[13; 32]);
        let service = PushService::with_registry(
            Arc::new(RwLock::new(config)),
            Arc::new(RwLock::new(Catalog::empty())),
            secret.clone(),
            secret.public(),
            registry,
        );
        let outcome = service
            .notify_all(
                &auth,
                NotifyAllRequest {
                    title: "Backup".into(),
                    content: "Done".into(),
                    target: None,
                    ttl_secs: None,
                    collapse: None,
                    private: false,
                    dry_run: true,
                },
            )
            .await;
        assert_eq!(outcome.delivered, 1);
        assert_eq!(outcome.failed, 0);
        assert_eq!(outcome.results.len(), 1);
        assert_eq!(outcome.results[0].device, authorized.to_string());
        assert!(outcome.results[0].ok);
        assert!(outcome.results[0].dry_run);
        assert!(outcome.results[0].id.is_some());
    }

    #[tokio::test]
    async fn notify_all_posts_two_encrypted_pushes_and_reports_partial_failure() {
        let dir = tempfile::tempdir().unwrap();
        let registry = PushRegistry::new(dir.path().join("push"));
        let auth = AuthState::load(3).unwrap();
        let node_a = SecretKey::from_bytes(&[21; 32]).public();
        let node_b = SecretKey::from_bytes(&[22; 32]).public();
        let token = auth.mint_token(Duration::from_secs(60)).token_hex;
        assert!(auth.authenticate(node_a, &token).is_allowed());
        assert!(auth.authenticate(node_b, &token).is_allowed());
        for (index, node) in [node_a, node_b].into_iter().enumerate() {
            let registration = PushRegistration {
                device_id: format!("8b0d6b1e-4a2f-4f5b-9b3e-2a5c1f7d9e2{index}"),
                environment: PushEnvironment::Development,
                topic: "top.raemote.connector".into(),
                keys: vec![PushKey {
                    key_id: format!("a1b2c3d4e5f6071{index}"),
                    key: b64_encode(&[9u8 + index as u8; 32]),
                    created_at: 1_760_000_000,
                }],
                updated_at: 1_760_000_000,
            };
            registry.save(node, &registration).unwrap();
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let relay = tokio::spawn(async move {
            let mut bodies = Vec::new();
            for index in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let (body_start, body_len) = loop {
                    let n = stream.read(&mut chunk).await.unwrap();
                    assert!(n > 0);
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let headers = String::from_utf8_lossy(&buf[..pos]).to_ascii_lowercase();
                        let len = headers
                            .lines()
                            .find_map(|line| {
                                line.strip_prefix("content-length:")
                                    .and_then(|value| value.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        if buf.len() >= pos + 4 + len {
                            break (pos + 4, len);
                        }
                    }
                };
                let body = &buf[body_start..body_start + body_len];
                let value: serde_json::Value = serde_json::from_slice(body).unwrap();
                let id = value["id"].as_str().unwrap().to_string();
                assert_eq!(value["v"], 1);
                assert!(value["ct"].is_string());
                assert!(value["device_id"].is_string());
                bodies.push(value);
                let (status, response) = if index == 0 {
                    (
                        "200 OK",
                        serde_json::json!({
                            "id": id,
                            "apns_id": "mock-apns-id",
                            "remaining": 49
                        }),
                    )
                } else {
                    (
                        "502 Bad Gateway",
                        serde_json::json!({"error":"push_failed","message":"mock failure"}),
                    )
                };
                let body = response.to_string();
                let response = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).await.unwrap();
            }
            bodies
        });

        let mut config = Config::default();
        config.push.enabled = true;
        config.push.allow_insecure_loopback = true;
        let secret = SecretKey::from_bytes(&[23; 32]);
        let service = PushService::with_registry(
            Arc::new(RwLock::new(config)),
            Arc::new(RwLock::new(Catalog::empty())),
            secret.clone(),
            secret.public(),
            registry,
        );
        for node in [node_a, node_b] {
            service
                .remember_credential(
                    node,
                    ServerCredential {
                        server_id: "22222222-2222-4222-8222-222222222222".into(),
                        server_token: "local-dev-server-token".into(),
                        relay_url: format!("http://{addr}"),
                    },
                )
                .unwrap();
        }
        let outcome = service
            .notify_all(
                &auth,
                NotifyAllRequest {
                    title: "Backup".into(),
                    content: "Done".into(),
                    target: None,
                    ttl_secs: None,
                    collapse: None,
                    private: false,
                    dry_run: false,
                },
            )
            .await;
        assert_eq!(outcome.delivered, 1);
        assert_eq!(outcome.failed, 1);
        assert_eq!(outcome.results.len(), 2);
        let ok = outcome.results.iter().find(|result| result.ok).unwrap();
        assert_eq!(ok.remaining, Some(49));
        let failed = outcome.results.iter().find(|result| !result.ok).unwrap();
        assert!(failed.error.as_deref().unwrap().contains("mock failure"));
        let bodies = relay.await.unwrap();
        assert_eq!(bodies.len(), 2);
        assert_ne!(bodies[0]["device_id"], bodies[1]["device_id"]);
        assert_ne!(bodies[0]["ct"], bodies[1]["ct"]);
    }

    #[tokio::test]
    async fn notify_all_uses_each_devices_account_credential() {
        let dir = tempfile::tempdir().unwrap();
        let registry = PushRegistry::new(dir.path().join("push"));
        let auth = AuthState::load(3).unwrap();
        let node_a = SecretKey::from_bytes(&[31; 32]).public();
        let node_b = SecretKey::from_bytes(&[32; 32]).public();
        let token = auth.mint_token(Duration::from_secs(60)).token_hex;
        assert!(auth.authenticate(node_a, &token).is_allowed());
        assert!(auth.authenticate(node_b, &token).is_allowed());
        let device_a = "8b0d6b1e-4a2f-4f5b-9b3e-2a5c1f7d9e31";
        let device_b = "8b0d6b1e-4a2f-4f5b-9b3e-2a5c1f7d9e32";
        for (index, (node, device_id)) in [(node_a, device_a), (node_b, device_b)]
            .into_iter()
            .enumerate()
        {
            let registration = PushRegistration {
                device_id: device_id.to_string(),
                environment: PushEnvironment::Development,
                topic: "top.raemote.connector".into(),
                keys: vec![PushKey {
                    key_id: format!("a1b2c3d4e5f6072{index}"),
                    key: b64_encode(&[11u8 + index as u8; 32]),
                    created_at: 1_760_000_000,
                }],
                updated_at: 1_760_000_000,
            };
            registry.save(node, &registration).unwrap();
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let relay = tokio::spawn(async move {
            let mut requests = Vec::new();
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let (body_start, body_len, headers) = loop {
                    let n = stream.read(&mut chunk).await.unwrap();
                    assert!(n > 0);
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let headers = String::from_utf8_lossy(&buf[..pos]).to_string();
                        let lower = headers.to_ascii_lowercase();
                        let len = lower
                            .lines()
                            .find_map(|line| {
                                line.strip_prefix("content-length:")
                                    .and_then(|value| value.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        if buf.len() >= pos + 4 + len {
                            break (pos + 4, len, headers);
                        }
                    }
                };
                let value: serde_json::Value =
                    serde_json::from_slice(&buf[body_start..body_start + body_len]).unwrap();
                let id = value["id"].as_str().unwrap().to_string();
                let auth_header = headers
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("authorization")
                            .then(|| value.trim().to_string())
                    })
                    .unwrap();
                requests.push((
                    value["device_id"].as_str().unwrap().to_string(),
                    auth_header,
                ));
                let response = serde_json::json!({
                    "id": id,
                    "apns_id": "mock-apns-id",
                    "remaining": 10
                });
                let body = response.to_string();
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).await.unwrap();
            }
            requests
        });

        let mut config = Config::default();
        config.push.enabled = true;
        config.push.allow_insecure_loopback = true;
        let secret = SecretKey::from_bytes(&[33; 32]);
        let service = PushService::with_registry(
            Arc::new(RwLock::new(config)),
            Arc::new(RwLock::new(Catalog::empty())),
            secret.clone(),
            secret.public(),
            registry,
        );
        service
            .remember_credential(
                node_a,
                ServerCredential {
                    server_id: "11111111-1111-4111-8111-111111111111".into(),
                    server_token: "account-a-token-012345".into(),
                    relay_url: format!("http://{addr}"),
                },
            )
            .unwrap();
        service
            .remember_credential(
                node_b,
                ServerCredential {
                    server_id: "33333333-3333-4333-8333-333333333333".into(),
                    server_token: "account-b-token-012345".into(),
                    relay_url: format!("http://{addr}"),
                },
            )
            .unwrap();

        let outcome = service
            .notify_all(
                &auth,
                NotifyAllRequest {
                    title: "Backup".into(),
                    content: "Done".into(),
                    target: None,
                    ttl_secs: None,
                    collapse: None,
                    private: false,
                    dry_run: false,
                },
            )
            .await;
        assert_eq!(outcome.delivered, 2);
        assert_eq!(outcome.failed, 0);
        let requests = relay.await.unwrap();
        let auth_for = |device_id: &str| {
            requests
                .iter()
                .find(|(id, _)| id == device_id)
                .map(|(_, header)| header.as_str())
                .unwrap()
        };
        assert_eq!(auth_for(device_a), "Bearer account-a-token-012345");
        assert_eq!(auth_for(device_b), "Bearer account-b-token-012345");
    }
}
