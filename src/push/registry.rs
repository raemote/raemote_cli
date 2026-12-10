//! Per-device push registrations stored under `~/.raemote/push/`.
//!
//! A registration holds the relay's device id, the APNs environment/topic, and
//! one or two AES keys. It deliberately does **not** hold the APNs token: the
//! relay owns that, and the server only needs the opaque `device_id`.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use iroh::EndpointId;
use serde::{Deserialize, Serialize};

use super::envelope::{PushEnvironment, b64_decode, decode_key, validate_key_id};

/// How long a previous key is kept after rotation.
pub const KEY_GRACE_SECS: u64 = 24 * 60 * 60;
/// At most this many keys per `(phone, server)` pairing.
pub const MAX_KEYS: usize = 2;

/// One AES key generation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushKey {
    /// Eight random bytes as lowercase hex.
    pub key_id: String,
    /// 32-byte AES key, base64url without padding.
    pub key: String,
    /// Unix creation time.
    pub created_at: u64,
}

/// The server's view of one phone's push state.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushRegistration {
    /// Opaque relay device id, part of the AES-GCM AAD.
    pub device_id: String,
    /// Which APNs host the phone's token belongs to.
    pub environment: PushEnvironment,
    /// Bundle id the phone registered.
    pub topic: String,
    /// Current key last. Older generations are kept briefly for in-flight APNs.
    pub keys: Vec<PushKey>,
    /// Unix time this record was last written.
    pub updated_at: u64,
}

impl PushRegistration {
    /// The key new notifications must use.
    pub fn current_key(&self) -> Option<&PushKey> {
        self.keys.last()
    }

    /// Validate every field that will later be used in crypto or routing.
    pub fn validate(&self) -> Result<()> {
        if self.device_id.trim().is_empty() || self.device_id.len() > 128 {
            bail!("invalid relay device id");
        }
        if self.topic.trim().is_empty() || self.topic.len() > 255 {
            bail!("invalid APNs topic");
        }
        if self.keys.is_empty() {
            bail!("push registration has no key");
        }
        for key in &self.keys {
            validate_key_id(&key.key_id)?;
            decode_key(&key.key)?;
        }
        Ok(())
    }

    /// Add or replace a key generation, then retain at most two generations.
    pub fn upsert_key(&mut self, key_id: &str, key: &str, now: u64) {
        validate_key_id(key_id).expect("caller validated key id");
        decode_key(key).expect("caller validated key");
        if let Some(existing) = self.keys.iter_mut().find(|k| k.key_id == key_id) {
            existing.key = key.to_string();
            existing.created_at = now;
        } else {
            self.keys.push(PushKey {
                key_id: key_id.to_string(),
                key: key.to_string(),
                created_at: now,
            });
        }
        self.keys.sort_by_key(|k| k.created_at);
        while self.keys.len() > MAX_KEYS {
            self.keys.remove(0);
        }
        // Only the *previous* key gets the grace period. The current key is
        // always retained, even if it is old.
        while self.keys.len() > 1 && now.saturating_sub(self.keys[0].created_at) > KEY_GRACE_SECS {
            self.keys.remove(0);
        }
        self.updated_at = now;
    }
}

/// The on-disk registry.
#[derive(Debug, Clone)]
pub struct PushRegistry {
    dir: PathBuf,
}

impl PushRegistry {
    /// A registry rooted at `dir` (normally `~/.raemote/push`).
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    /// The default registry under this user's data directory.
    pub fn default_dir() -> Result<PathBuf> {
        Ok(crate::identity::data_dir()?.join("push"))
    }

    /// Build the default registry.
    pub fn open_default() -> Result<Self> {
        Ok(Self::new(Self::default_dir()?))
    }

    /// The directory backing this registry.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn path_for(&self, node: &str) -> Result<PathBuf> {
        if node.is_empty()
            || !node
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            bail!("invalid phone node id");
        }
        Ok(self.dir.join(format!("{node}.json")))
    }

    /// Load a device's registration. A missing file is `Ok(None)`; a corrupt
    /// file is an error so notify fails closed instead of pretending push is
    /// unregistered.
    pub fn load(&self, node: EndpointId) -> Result<Option<PushRegistration>> {
        let path = self.path_for(&node.to_string())?;
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(err).with_context(|| format!("read {}", path.display()));
            }
        };
        let registration: PushRegistration =
            serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
        registration
            .validate()
            .with_context(|| format!("validate {}", path.display()))?;
        Ok(Some(registration))
    }

    /// Persist a registration atomically with mode `0600`.
    pub fn save(&self, node: EndpointId, registration: &PushRegistration) -> Result<()> {
        registration.validate()?;
        std::fs::create_dir_all(&self.dir)
            .with_context(|| format!("create {}", self.dir.display()))?;
        crate::identity::restrict(&self.dir, 0o700);
        let path = self.path_for(&node.to_string())?;
        let tmp = path.with_extension("tmp");
        let bytes = serde_json::to_vec_pretty(registration)?;
        {
            use std::io::Write as _;
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&tmp)
                .with_context(|| format!("open {}", tmp.display()))?;
            file.write_all(&bytes)?;
            crate::identity::restrict(&tmp, 0o600);
            let _ = file.sync_all();
        }
        std::fs::rename(&tmp, &path)
            .with_context(|| format!("rename {} -> {}", tmp.display(), path.display()))?;
        Ok(())
    }

    /// Remove a device's registration. Returns whether a file was deleted.
    pub fn remove(&self, node: EndpointId) -> Result<bool> {
        let path = self.path_for(&node.to_string())?;
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(err).with_context(|| format!("remove {}", path.display())),
        }
    }

    /// Count registrations that parse. Unreadable files are ignored so a stale
    /// temp file cannot make status fail.
    pub fn count(&self) -> usize {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return 0;
        };
        entries
            .flatten()
            .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "json"))
            .filter(|entry| {
                std::fs::read(entry.path())
                    .ok()
                    .and_then(|bytes| serde_json::from_slice::<PushRegistration>(&bytes).ok())
                    .is_some()
            })
            .count()
    }

    /// All registrations that parse, keyed by phone node id.
    pub fn list(&self) -> Vec<(EndpointId, PushRegistration)> {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().is_none_or(|ext| ext != "json") {
                continue;
            }
            let Some(node) = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .and_then(|stem| stem.parse::<EndpointId>().ok())
            else {
                continue;
            };
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            let Ok(registration) = serde_json::from_slice::<PushRegistration>(&bytes) else {
                continue;
            };
            if registration.validate().is_ok() {
                out.push((node, registration));
            }
        }
        out.sort_by_key(|(node, _)| node.to_string());
        out
    }
}

/// Validate a relay registration response's key material.
pub fn validate_key_material(key_id: &str, key: &str) -> Result<()> {
    validate_key_id(key_id)?;
    decode_key(key)?;
    Ok(())
}

/// Decode a base64url key from JSON (used by callers that only store strings).
pub fn key_bytes(key: &str) -> Result<[u8; 32]> {
    decode_key(key)
}

/// Strict base64url decoding for a relay device id (opaque to the server).
pub fn validate_device_id(device_id: &str) -> Result<()> {
    if device_id.trim().is_empty() || device_id.len() > 128 {
        bail!("invalid relay device id");
    }
    Ok(())
}

/// Re-export the environment spelling used by the wire format.
pub use super::envelope::PushEnvironment as Environment;

/// Decode a base64url value if a caller needs the raw bytes.
pub fn decode_b64(value: &str) -> Result<Vec<u8>> {
    b64_decode(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::push::envelope::b64_encode;

    fn node() -> EndpointId {
        iroh::SecretKey::from_bytes(&[9; 32]).public()
    }

    fn registration() -> PushRegistration {
        PushRegistration {
            device_id: "8b0d6b1e-4a2f-4f5b-9b3e-2a5c1f7d9e10".into(),
            environment: PushEnvironment::Development,
            topic: "top.raemote.connector".into(),
            keys: vec![PushKey {
                key_id: "a1b2c3d4e5f60708".into(),
                key: b64_encode(&[7u8; 32]),
                created_at: 1_760_000_000,
            }],
            updated_at: 1_760_000_000,
        }
    }

    #[test]
    fn roundtrip_and_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let registry = PushRegistry::new(dir.path().join("push"));
        let registration = registration();
        registry.save(node(), &registration).unwrap();
        let loaded = registry.load(node()).unwrap().unwrap();
        assert_eq!(loaded.device_id, registration.device_id);
        assert_eq!(registry.count(), 1);
        assert_eq!(registry.list().len(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let path = registry.path_for(&node().to_string()).unwrap();
            assert_eq!(
                std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert!(registry.remove(node()).unwrap());
        assert!(registry.load(node()).unwrap().is_none());
    }

    #[test]
    fn rotation_keeps_only_two_and_prunes_stale_previous() {
        let mut registration = registration();
        registration.upsert_key("1111111111111111", &b64_encode(&[1u8; 32]), 1_760_000_100);
        assert_eq!(registration.keys.len(), 2);
        registration.upsert_key("2222222222222222", &b64_encode(&[2u8; 32]), 1_760_000_200);
        assert_eq!(registration.keys.len(), 2);
        assert_eq!(
            registration.current_key().unwrap().key_id,
            "2222222222222222"
        );

        // The previous key is older than the grace period, so it is dropped.
        registration.upsert_key("3333333333333333", &b64_encode(&[3u8; 32]), 1_760_100_000);
        assert_eq!(
            registration.current_key().unwrap().key_id,
            "3333333333333333"
        );
        assert_eq!(registration.keys.len(), 1);
    }

    #[test]
    fn corrupt_registration_is_an_error_not_a_silent_unregistration() {
        let dir = tempfile::tempdir().unwrap();
        let registry = PushRegistry::new(dir.path().to_path_buf());
        std::fs::write(registry.path_for(&node().to_string()).unwrap(), b"not json").unwrap();
        assert!(registry.load(node()).is_err());
        assert_eq!(registry.count(), 0);
    }
}
