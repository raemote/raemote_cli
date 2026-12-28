//! Per-account server credentials installed by paired phones.
//!
//! A server node can be used by several Raemote accounts (for example a
//! household sharing one `raemoted`). Each account has its own `server_id` and
//! bearer token; each paired phone is mapped to the credential of the account
//! that enrolled it. Operations for a phone use that phone's credential, so
//! registration, pushes, and quota stay inside the right account.
//!
//! The file is stored next to the per-device registrations as
//! `push/credentials.json` with mode `0600`. Tokens are never logged.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail};
use iroh::EndpointId;
use serde::{Deserialize, Serialize};

/// One account's server-scoped relay credential.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServerCredential {
    /// Entitlement-service server id that owns the token.
    pub server_id: String,
    /// Server-scoped bearer token. Never logged or printed.
    pub server_token: String,
    /// Relay base URL for this credential.
    pub relay_url: String,
}

impl ServerCredential {
    /// Reject obviously malformed records before they reach the relay client.
    pub fn validate(&self) -> Result<()> {
        if uuid::Uuid::parse_str(self.server_id.trim()).is_err() {
            bail!("push credential server_id must be a UUID");
        }
        if self.server_id != self.server_id.trim() {
            bail!("push credential server_id contains surrounding whitespace");
        }
        if self.server_token.len() < 16 {
            bail!("push credential server_token is too short");
        }
        if self.server_token.len() > 512 {
            bail!("push credential server_token is too long");
        }
        if self
            .server_token
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
        {
            bail!("push credential server_token must not contain whitespace or control characters");
        }
        if self.relay_url.trim().is_empty() || self.relay_url != self.relay_url.trim() {
            bail!("push credential relay_url is invalid");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialsFile {
    #[serde(default)]
    credentials: BTreeMap<String, ServerCredential>,
    #[serde(default)]
    devices: BTreeMap<String, String>,
}

impl CredentialsFile {
    fn validate(&self) -> Result<()> {
        for (server_id, credential) in &self.credentials {
            credential
                .validate()
                .with_context(|| format!("validate push credential {server_id}"))?;
            if server_id != &credential.server_id {
                bail!("push credential key does not match server_id");
            }
        }
        for (node, server_id) in &self.devices {
            node.parse::<EndpointId>()
                .with_context(|| format!("invalid device node id {node}"))?;
            if !self.credentials.contains_key(server_id) {
                bail!("push device {node} references missing credential {server_id}");
            }
        }
        Ok(())
    }

    fn prune_unreferenced_credentials(&mut self) {
        let referenced: std::collections::BTreeSet<&str> =
            self.devices.values().map(String::as_str).collect();
        self.credentials
            .retain(|server_id, _| referenced.contains(server_id.as_str()));
    }
}

/// On-disk store of installed credentials and the phone-to-credential mapping.
#[derive(Debug, Clone)]
pub struct PushCredentialsStore {
    path: PathBuf,
    lock: Arc<Mutex<()>>,
}

impl PushCredentialsStore {
    /// Build a store rooted at `path` (normally `~/.raemote/push/credentials.json`).
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            lock: Arc::new(Mutex::new(())),
        }
    }

    /// The default store under this user's data directory.
    pub fn open_default() -> Result<Self> {
        Ok(Self::new(
            crate::identity::data_dir()?.join("push").join("credentials.json"),
        ))
    }

    /// The backing file path.
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    fn load_locked(&self) -> Result<CredentialsFile> {
        let bytes = match fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(CredentialsFile::default());
            }
            Err(err) => {
                return Err(err).with_context(|| format!("read {}", self.path.display()));
            }
        };
        let file: CredentialsFile = serde_json::from_slice(&bytes)
            .with_context(|| format!("parse {}", self.path.display()))?;
        file.validate()
            .with_context(|| format!("validate {}", self.path.display()))?;
        Ok(file)
    }

    fn save_locked(&self, file: &CredentialsFile) -> Result<()> {
        file.validate()?;
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
            crate::identity::restrict(parent, 0o700);
        }
        let tmp = self.path.with_extension("tmp");
        let bytes = serde_json::to_vec_pretty(file)?;
        {
            let mut out = fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&tmp)
                .with_context(|| format!("open {}", tmp.display()))?;
            out.write_all(&bytes)?;
            crate::identity::restrict(&tmp, 0o600);
            let _ = out.sync_all();
        }
        fs::rename(&tmp, &self.path)
            .with_context(|| format!("rename {} -> {}", tmp.display(), self.path.display()))?;
        Ok(())
    }

    /// Remember the credential installed by `node` and associate that phone
    /// with it. Re-installing the same `(node, server_id)` updates the token;
    /// switching a phone to another account moves its association.
    pub fn remember(&self, node: EndpointId, credential: ServerCredential) -> Result<()> {
        credential.validate()?;
        let _guard = self.lock.lock().expect("push credentials lock poisoned");
        let mut file = self.load_locked()?;
        let server_id = credential.server_id.clone();
        file.credentials.insert(server_id.clone(), credential);
        file.devices.insert(node.to_string(), server_id);
        file.prune_unreferenced_credentials();
        self.save_locked(&file)
    }

    /// Every installed credential, sorted by server id.
    pub fn all(&self) -> Result<Vec<ServerCredential>> {
        let _guard = self.lock.lock().expect("push credentials lock poisoned");
        let file = self.load_locked()?;
        Ok(file.credentials.into_values().collect())
    }

    /// The credential that owns `node`, if that phone installed one.
    pub fn credential_for(&self, node: EndpointId) -> Result<Option<ServerCredential>> {
        let _guard = self.lock.lock().expect("push credentials lock poisoned");
        let file = self.load_locked()?;
        let Some(server_id) = file.devices.get(&node.to_string()) else {
            return Ok(None);
        };
        Ok(file.credentials.get(server_id).cloned())
    }

    /// Drop a removed device's association and prune credentials no other
    /// phone references.
    pub fn forget_device(&self, node: EndpointId) -> Result<()> {
        let _guard = self.lock.lock().expect("push credentials lock poisoned");
        let mut file = self.load_locked()?;
        if file.devices.remove(&node.to_string()).is_some() {
            file.prune_unreferenced_credentials();
            self.save_locked(&file)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(byte: u8) -> EndpointId {
        iroh::SecretKey::from_bytes(&[byte; 32]).public()
    }

    fn credential(server_id: &str, token: &str) -> ServerCredential {
        ServerCredential {
            server_id: server_id.into(),
            server_token: token.into(),
            relay_url: "https://push.example.com".into(),
        }
    }

    #[test]
    fn remembers_each_phone_credential_and_prunes_orphans() {
        let dir = tempfile::tempdir().unwrap();
        let store = PushCredentialsStore::new(dir.path().join("push/credentials.json"));
        let phone_a = node(1);
        let phone_b = node(2);
        let cred_a = credential("11111111-1111-4111-8111-111111111111", "token-a-0123456789");
        let cred_b = credential("22222222-2222-4222-8222-222222222222", "token-b-0123456789");

        store.remember(phone_a, cred_a.clone()).unwrap();
        store.remember(phone_b, cred_b.clone()).unwrap();
        assert_eq!(store.credential_for(phone_a).unwrap(), Some(cred_a.clone()));
        assert_eq!(store.credential_for(phone_b).unwrap(), Some(cred_b.clone()));

        // Re-installing the same phone updates the token in place.
        let rotated = ServerCredential {
            server_token: "token-a-rotated-123".into(),
            ..cred_a
        };
        store.remember(phone_a, rotated.clone()).unwrap();
        assert_eq!(store.credential_for(phone_a).unwrap(), Some(rotated));

        // Removing one phone keeps the other phone's credential.
        store.forget_device(phone_b).unwrap();
        assert!(store.credential_for(phone_b).unwrap().is_none());
        assert!(store.credential_for(phone_a).unwrap().is_some());
        let file: serde_json::Value =
            serde_json::from_slice(&fs::read(store.path()).unwrap()).unwrap();
        assert_eq!(file["devices"].as_object().unwrap().len(), 1);
        assert_eq!(file["credentials"].as_object().unwrap().len(), 1);
    }

    #[test]
    fn rejects_corrupt_or_unknown_records() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("credentials.json");
        let store = PushCredentialsStore::new(path.clone());
        fs::write(&path, b"not json").unwrap();
        assert!(store.credential_for(node(3)).is_err());
        let bad = serde_json::json!({
            "credentials": {},
            "devices": { node(3).to_string(): "11111111-1111-4111-8111-111111111111" }
        });
        fs::write(&path, serde_json::to_vec(&bad).unwrap()).unwrap();
        assert!(store.credential_for(node(3)).is_err());
    }
}
