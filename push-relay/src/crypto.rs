//! At-rest protection for APNs tokens.
//!
//! The database stores `nonce || AES-256-GCM(token)` and an HMAC fingerprint.
//! A database backup therefore does not expose usable APNs tokens.

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use anyhow::{Context, Result, bail};
use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::protocol::{decode_lower_hex, hex_encode};

const TOKEN_AAD: &[u8] = b"raemote-apns-token-v1";

/// A 32-byte relay master key.
#[derive(Clone)]
pub struct MasterKey {
    bytes: [u8; 32],
}

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterKey(<redacted>)")
    }
}

impl MasterKey {
    /// Parse a 64-character lowercase hex key.
    pub fn from_hex(value: &str) -> Result<Self> {
        let bytes = decode_lower_hex(value.trim())?;
        if bytes.len() != 32 {
            bail!("relay master key must be 32 bytes (64 hex characters)");
        }
        Ok(Self {
            bytes: bytes.try_into().expect("length checked"),
        })
    }

    /// Generate a development key. Production must supply a persistent key.
    pub fn random() -> Self {
        Self {
            bytes: rand::random(),
        }
    }

    /// Lowercase hex form for a mode-0600 key file.
    pub fn to_hex(&self) -> String {
        hex_encode(&self.bytes)
    }

    /// Encrypt an APNs token for storage.
    pub fn encrypt_token(&self, token: &str) -> Result<Vec<u8>> {
        let cipher = Aes256Gcm::new_from_slice(&self.bytes).context("invalid master key")?;
        let nonce_bytes = rand::random::<[u8; 12]>();
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: token.as_bytes(),
                    aad: TOKEN_AAD,
                },
            )
            .map_err(|_| anyhow::anyhow!("APNs token encryption failed"))?;
        let mut out = Vec::with_capacity(12 + ciphertext.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Decrypt an APNs token from storage.
    pub fn decrypt_token(&self, stored: &[u8]) -> Result<String> {
        if stored.len() < 12 + 16 {
            bail!("stored APNs token is truncated");
        }
        let (nonce, ciphertext) = stored.split_at(12);
        let cipher = Aes256Gcm::new_from_slice(&self.bytes).context("invalid master key")?;
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: TOKEN_AAD,
                },
            )
            .map_err(|_| anyhow::anyhow!("stored APNs token failed authentication"))?;
        String::from_utf8(plaintext).context("stored APNs token is not UTF-8")
    }

    /// HMAC fingerprint used for account-scoped deduplication.
    pub fn fingerprint(&self, token: &str) -> String {
        let mut mac =
            <Hmac<Sha256> as Mac>::new_from_slice(&self.bytes).expect("HMAC accepts any key");
        mac.update(token.as_bytes());
        let bytes = mac.finalize().into_bytes();
        hex_encode(&bytes[..16])
    }
}
