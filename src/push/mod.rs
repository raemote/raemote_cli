//! Push notification orchestration for `raemoted`.
//!
//! V1 only supports `raemoted → iOS client`. A CLI client has no APNs token and
//! therefore receives a clear `push_not_registered` error instead of a silent
//! local fallback.

pub mod client;
pub mod envelope;
pub mod registry;

use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Result, bail};
use iroh::{EndpointId, SecretKey};
use serde::{Deserialize, Serialize};

use crate::auth::AuthState;
use crate::catalog::Catalog;
use crate::config::Config;

use self::client::{RelayClient, RelayError};
use self::envelope::{
    DEFAULT_TTL_SECS, Envelope, EnvelopeAad, MAX_APNS_PAYLOAD_BYTES, MAX_TTL_SECS, MIN_TTL_SECS,
    NotifyTarget, Plaintext, PushEnvironment, b64_decode, b64_encode, decode_key,
    estimated_apns_payload_size, new_message_id, new_nonce, unix_now, validate_app_path,
    validate_collapse, validate_key_id, validate_username,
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

/// Diagnostics for `raemote status` / `doctor`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushStatus {
    /// Whether outbound push is enabled.
    pub enabled: bool,
    /// Whether a relay URL is configured.
    pub relay_configured: bool,
    /// Whether a server token is configured (never the value).
    pub token_set: bool,
    /// Relay base URL.
    pub relay_url: String,
    /// Number of local device registrations.
    pub registered_devices: usize,
    /// Last relay/notify error, if any.
    pub last_error: Option<String>,
}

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
    secret: SecretKey,
    node_id: EndpointId,
    last_error: Arc<RwLock<Option<String>>>,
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
        Ok(Self {
            config,
            catalog,
            registry: PushRegistry::open_default()?,
            secret,
            node_id,
            last_error: Arc::new(RwLock::new(None)),
        })
    }

    /// The local registry (used by status and tests).
    pub fn registry(&self) -> &PushRegistry {
        &self.registry
    }

    /// Build a relay client from the current config.
    pub fn client(&self) -> Result<Option<RelayClient>, RelayError> {
        let (enabled, relay_url, token, timeout, allow_insecure) = {
            let cfg = self.config.read().expect("config poisoned");
            (
                cfg.push.enabled,
                cfg.push.relay_url.clone(),
                cfg.push.server_token.clone(),
                cfg.push.request_timeout_secs,
                cfg.push.allow_insecure_loopback,
            )
        };
        if !enabled {
            return Ok(None);
        }
        RelayClient::new(
            &relay_url,
            &token,
            Duration::from_secs(timeout),
            allow_insecure,
            self.secret.clone(),
            self.node_id,
        )
        .map(Some)
        .map_err(|err| RelayError {
            status: None,
            code: "push_not_configured".into(),
            message: err.to_string(),
            retry_after: None,
        })
    }

    /// Register or replace one device's APNs token and key.
    pub async fn register(
        &self,
        node: EndpointId,
        request: RegisterRequest,
    ) -> Result<PushRegistrationView> {
        let client = self
            .client()
            .map_err(|err| anyhow::anyhow!("{err}"))?
            .ok_or_else(|| anyhow::anyhow!("push is disabled (set push.enabled = true)"))?;
        validate_key_id(&request.key_id)?;
        decode_key(&request.key)?;
        validate_topic(&request.topic)?;
        let apns_token = normalize_apns_token(&request.apns_token)?;
        let previous = self.registry.load(node)?;
        let previous_device_id = previous.as_ref().map(|r| r.device_id.as_str());
        let registered = client
            .register_device(
                &apns_token,
                request.environment,
                &request.topic,
                previous_device_id,
            )
            .await
            .map_err(relay_to_anyhow)?;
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
        self.registry.save(node, &registration)?;
        *self.last_error.write().expect("last_error poisoned") = None;
        Ok(self.view_for(node, Some(registration)))
    }

    /// Remove a device's local registration and best-effort delete its binding.
    pub async fn unregister(&self, node: EndpointId) -> Result<UnregisterOutcome> {
        let Some(registration) = self.registry.load(node)? else {
            return Ok(UnregisterOutcome {
                removed: false,
                relay_notified: false,
                warning: None,
            });
        };
        let mut warning = None;
        let mut relay_notified = false;
        if let Ok(Some(client)) = self.client() {
            match client.delete_device(&registration.device_id).await {
                Ok(()) => relay_notified = true,
                Err(err) => warning = Some(err.to_string()),
            }
        }
        let removed = self.registry.remove(node)?;
        if let Some(warning) = &warning {
            self.record_error(warning.clone());
        }
        Ok(UnregisterOutcome {
            removed,
            relay_notified,
            warning,
        })
    }

    /// Public view of one device's registration.
    pub fn view(&self, node: EndpointId) -> Result<PushRegistrationView> {
        let registration = self.registry.load(node)?;
        Ok(self.view_for(node, registration))
    }

    fn view_for(
        &self,
        _node: EndpointId,
        registration: Option<PushRegistration>,
    ) -> PushRegistrationView {
        let (enabled, relay_url) = {
            let cfg = self.config.read().expect("config poisoned");
            (cfg.push.enabled, cfg.push.relay_url.clone())
        };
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
        let cfg = self.config.read().expect("config poisoned");
        PushStatus {
            enabled: cfg.push.enabled,
            relay_configured: !cfg.push.relay_url.trim().is_empty(),
            token_set: !cfg.push.server_token.is_empty(),
            relay_url: cfg.push.relay_url.clone(),
            registered_devices: self.registry.count(),
            last_error: self.last_error.read().expect("last_error poisoned").clone(),
        }
    }

    /// Whether a device has a local push registration.
    pub fn is_registered(&self, node: EndpointId) -> bool {
        self.registry.load(node).ok().flatten().is_some()
    }

    /// Encrypt and (unless `dry_run`) send one notification.
    pub async fn notify(&self, auth: &AuthState, request: NotifyRequest) -> Result<NotifyOutcome> {
        validate_title(&request.title)?;
        if request.content.len() > 8192 {
            bail!("content is too long");
        }
        let registration = self.registry.load(request.node)?.ok_or_else(|| {
            anyhow::anyhow!(
                "push_not_registered: this device has no push registration. V1 only \
                     supports raemoted → iOS; a CLI-only client cannot receive notifications"
            )
        })?;
        let key = registration
            .current_key()
            .ok_or_else(|| anyhow::anyhow!("push registration has no key"))?;
        let key_bytes = decode_key(&key.key)?;
        self.validate_target(auth, request.node, request.target.as_ref())?;

        let ttl = request.ttl_secs.unwrap_or(DEFAULT_TTL_SECS);
        if ttl < MIN_TTL_SECS {
            bail!("ttl must be at least {MIN_TTL_SECS} seconds");
        }
        if ttl > MAX_TTL_SECS {
            bail!("ttl must be at most {MAX_TTL_SECS} seconds (7 days)");
        }
        if let Some(collapse) = &request.collapse {
            validate_collapse(collapse)?;
        }
        let now = unix_now();
        let exp = now.saturating_add(ttl);
        let id = match request.message_id {
            Some(value) => uuid::Uuid::parse_str(&value)
                .map(|id| id.to_string())
                .map_err(|_| anyhow::anyhow!("message id must be a UUID"))?,
            None => new_message_id(),
        };
        let nonce = new_nonce();
        let node = request.node.to_string();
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
        let ciphertext = envelope::encrypt(&key_bytes, &aad, &plaintext)?;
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
            bail!(
                "notification is too large for APNs ({} bytes, limit {}); \
                 shorten the title/content/path",
                payload_size,
                MAX_APNS_PAYLOAD_BYTES
            );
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
        let client = self
            .client()
            .map_err(|err| anyhow::anyhow!("{err}"))?
            .ok_or_else(|| anyhow::anyhow!("push is disabled (set push.enabled = true)"))?;
        match client.push(&envelope).await {
            Ok(receipt) => {
                outcome.apns_id = receipt.apns_id;
                outcome.remaining = Some(receipt.remaining);
                *self.last_error.write().expect("last_error poisoned") = None;
                Ok(outcome)
            }
            Err(err) => {
                self.record_error(err.to_string());
                Err(anyhow::anyhow!(
                    "{err} (message id {} — reuse it with --id to retry safely)",
                    outcome.id
                ))
            }
        }
    }

    fn validate_target(
        &self,
        auth: &AuthState,
        node: EndpointId,
        target: Option<&NotifyTarget>,
    ) -> Result<()> {
        match target {
            None | Some(NotifyTarget::Server) => Ok(()),
            Some(NotifyTarget::App { name, path }) => {
                validate_app_path(path)?;
                let origin = {
                    let catalog = self.catalog.read().expect("catalog poisoned");
                    catalog.find(name).map(|app| app.origin.clone())
                };
                let Some(origin) = origin else {
                    bail!("unknown app \"{name}\" in the current catalog");
                };
                if !auth.can_access_port(node, origin.port) {
                    bail!("app \"{name}\" is not shared with this device");
                }
                Ok(())
            }
            Some(NotifyTarget::Ssh { user }) => {
                if let Some(user) = user {
                    validate_username(user)?;
                }
                let sshd = self.config.read().expect("config poisoned").sshd.enabled;
                if !sshd {
                    bail!("SSH forwarding is disabled (set sshd.enabled = true)");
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
            secret: self.secret.clone(),
            node_id: self.node_id,
            last_error: self.last_error.clone(),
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

fn relay_to_anyhow(err: RelayError) -> anyhow::Error {
    anyhow::anyhow!("{err}")
}

fn validate_title(title: &str) -> Result<()> {
    if title.trim().is_empty() {
        bail!("title must not be empty");
    }
    if title.len() > 512 {
        bail!("title is too long");
    }
    if title.chars().any(|c| c.is_control()) {
        bail!("title contains a control character");
    }
    Ok(())
}

fn validate_topic(topic: &str) -> Result<()> {
    if topic.is_empty() || topic.len() > 255 {
        bail!("invalid APNs topic");
    }
    if !topic
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        bail!("invalid APNs topic");
    }
    Ok(())
}

fn normalize_apns_token(token: &str) -> Result<String> {
    let token = token.trim();
    if token.len() < 2 || token.len() > 400 || token.len() % 2 != 0 {
        bail!("APNs token must be hex and at most 200 bytes");
    }
    if !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("APNs token must be hex");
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
    fn validates_apns_tokens_without_assuming_a_fixed_length() {
        assert_eq!(normalize_apns_token("AABBCC").unwrap(), "aabbcc");
        assert!(normalize_apns_token("abc").is_err());
        assert!(normalize_apns_token("zz").is_err());
    }
}
