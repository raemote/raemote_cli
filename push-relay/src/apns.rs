//! APNs transport with a real provider and a local mock.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde::Serialize;
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;

/// APNs host selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Environment {
    /// Sandbox.
    Development,
    /// Production.
    Production,
}

impl Environment {
    /// Wire spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Development => "development",
            Self::Production => "production",
        }
    }

    /// APNs host.
    pub fn host(self) -> &'static str {
        match self {
            Self::Development => "https://api.sandbox.push.apple.com",
            Self::Production => "https://api.push.apple.com",
        }
    }
}

/// One device's APNs destination.
#[derive(Debug, Clone)]
pub struct ApnsTarget {
    /// Decrypted APNs token.
    pub token: String,
    /// Bundle id.
    pub topic: String,
    /// Device environment (must match the relay).
    pub environment: Environment,
}

/// A successful APNs acceptance.
#[derive(Debug, Clone)]
pub struct ApnsReceipt {
    /// APNs id.
    pub apns_id: String,
}

/// APNs failure classes used to choose HTTP status and cleanup.
#[derive(Debug, Clone)]
pub enum ApnsFailure {
    /// Token is no longer valid (`400 BadDeviceToken`, `410 Unregistered`).
    InvalidToken {
        /// APNs reason.
        reason: String,
    },
    /// Payload exceeds 4096 bytes.
    PayloadTooLarge,
    /// Non-retryable rejection.
    Rejected {
        /// HTTP status.
        status: u16,
        /// APNs reason.
        reason: String,
    },
    /// Retryable/configuration failure.
    Unavailable {
        /// HTTP status.
        status: u16,
        /// APNs reason.
        reason: String,
        /// Retry delay, when APNs supplied one.
        retry_after: Option<u64>,
    },
}

/// Transport abstraction so tests and local development never need Apple.
#[async_trait]
pub trait ApnsSender: Send + Sync {
    /// Send one payload.
    async fn send(
        &self,
        target: &ApnsTarget,
        payload: &[u8],
        exp: u64,
        collapse: Option<&str>,
        apns_id: &str,
    ) -> Result<ApnsReceipt, ApnsFailure>;
}

/// Mock APNs: writes the outgoing request to a JSONL file and returns the
/// configured status.
pub struct MockApns {
    path: PathBuf,
    status: u16,
    reason: Option<String>,
}

impl MockApns {
    /// Build a mock sink. `status` 200 means success.
    pub fn new(path: PathBuf, status: u16, reason: Option<String>) -> Self {
        Self {
            path,
            status,
            reason,
        }
    }
}

#[derive(Serialize)]
struct MockRecord<'a> {
    topic: &'a str,
    environment: &'a str,
    apns_id: &'a str,
    exp: u64,
    collapse: Option<&'a str>,
    payload: serde_json::Value,
    status: u16,
    reason: Option<&'a str>,
}

#[async_trait]
impl ApnsSender for MockApns {
    async fn send(
        &self,
        target: &ApnsTarget,
        payload: &[u8],
        exp: u64,
        collapse: Option<&str>,
        apns_id: &str,
    ) -> Result<ApnsReceipt, ApnsFailure> {
        let record = MockRecord {
            topic: &target.topic,
            environment: target.environment.as_str(),
            apns_id,
            exp,
            collapse,
            payload: serde_json::from_slice(payload).unwrap_or(serde_json::Value::Null),
            status: self.status,
            reason: self.reason.as_deref(),
        };
        let mut line = serde_json::to_vec(&record).unwrap_or_default();
        line.push(b'\n');
        if let Err(err) = async {
            let mut file = tokio::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)
                .await?;
            file.write_all(&line).await?;
            file.flush().await?;
            Ok::<(), std::io::Error>(())
        }
        .await
        {
            tracing::error!(path = %self.path.display(), "mock APNs write failed: {err}");
        }
        match self.status {
            200 => Ok(ApnsReceipt {
                apns_id: apns_id.to_string(),
            }),
            410 => Err(ApnsFailure::InvalidToken {
                reason: self.reason.clone().unwrap_or_else(|| "Unregistered".into()),
            }),
            400 if self.reason.as_deref() == Some("BadDeviceToken") => {
                Err(ApnsFailure::InvalidToken {
                    reason: "BadDeviceToken".into(),
                })
            }
            413 => Err(ApnsFailure::PayloadTooLarge),
            429 | 500 | 502 | 503 | 504 => Err(ApnsFailure::Unavailable {
                status: self.status,
                reason: self
                    .reason
                    .clone()
                    .unwrap_or_else(|| "ServiceUnavailable".into()),
                retry_after: Some(5),
            }),
            status => Err(ApnsFailure::Rejected {
                status,
                reason: self.reason.clone().unwrap_or_else(|| "Rejected".into()),
            }),
        }
    }
}

/// Real APNs HTTP/2 provider.
pub struct RealApns {
    http: reqwest::Client,
    key: EncodingKey,
    key_id: String,
    team_id: String,
    environment: Environment,
    token: Mutex<Option<(String, Instant)>>,
}

impl RealApns {
    /// Build the provider from an APNs `.p8` file.
    pub fn new(
        key_path: &std::path::Path,
        key_id: String,
        team_id: String,
        environment: Environment,
    ) -> Result<Self> {
        let pem = std::fs::read(key_path)
            .with_context(|| format!("read APNs key {}", key_path.display()))?;
        let key = EncodingKey::from_ec_pem(&pem)
            .with_context(|| format!("parse APNs key {}", key_path.display()))?;
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .http2_adaptive_window(true)
            .build()
            .context("build APNs HTTP client")?;
        Ok(Self {
            http,
            key,
            key_id,
            team_id,
            environment,
            token: Mutex::new(None),
        })
    }

    async fn provider_token(&self, force_refresh: bool) -> Result<String> {
        let mut cache = self.token.lock().await;
        if !force_refresh
            && let Some((token, created)) = cache.as_ref()
            && created.elapsed() < Duration::from_secs(40 * 60)
        {
            return Ok(token.clone());
        }
        #[derive(Serialize)]
        struct Claims<'a> {
            iss: &'a str,
            iat: u64,
        }
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(self.key_id.clone());
        let claims = Claims {
            iss: &self.team_id,
            iat: crate::db::now_unix(),
        };
        let token = jsonwebtoken::encode(&header, &claims, &self.key)
            .context("sign APNs provider token")?;
        *cache = Some((token.clone(), Instant::now()));
        Ok(token)
    }
}

#[async_trait]
impl ApnsSender for RealApns {
    async fn send(
        &self,
        target: &ApnsTarget,
        payload: &[u8],
        exp: u64,
        collapse: Option<&str>,
        apns_id: &str,
    ) -> Result<ApnsReceipt, ApnsFailure> {
        if target.environment != self.environment {
            return Err(ApnsFailure::Unavailable {
                status: 0,
                reason: "device environment does not match this relay".into(),
                retry_after: None,
            });
        }
        let url = format!("{}/3/device/{}", self.environment.host(), target.token);
        let mut force_refresh = false;
        for attempt in 0..2 {
            let token = match self.provider_token(force_refresh).await {
                Ok(token) => token,
                Err(err) => {
                    tracing::error!("APNs provider token failed: {err:#}");
                    return Err(ApnsFailure::Unavailable {
                        status: 0,
                        reason: "provider token unavailable".into(),
                        retry_after: None,
                    });
                }
            };
            let mut request = self
                .http
                .post(&url)
                .header("authorization", format!("bearer {token}"))
                .header("apns-topic", &target.topic)
                .header("apns-push-type", "alert")
                .header("apns-priority", "10")
                .header("apns-expiration", exp.to_string())
                .header("apns-id", apns_id)
                .body(payload.to_vec());
            if let Some(collapse) = collapse {
                request = request.header("apns-collapse-id", collapse);
            }
            let response = match request.send().await {
                Ok(response) => response,
                Err(err) => {
                    return Err(ApnsFailure::Unavailable {
                        status: 0,
                        reason: err.to_string(),
                        retry_after: Some(5),
                    });
                }
            };
            let status = response.status().as_u16();
            let response_id = response
                .headers()
                .get("apns-id")
                .and_then(|value| value.to_str().ok())
                .unwrap_or(apns_id)
                .to_string();
            let retry_after = response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse::<u64>().ok());
            let body = response.bytes().await.unwrap_or_default();
            let reason = serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .and_then(|value| {
                    value
                        .get("reason")
                        .and_then(|v| v.as_str())
                        .map(str::to_string)
                })
                .unwrap_or_else(|| format!("HTTP {status}"));
            if status == 200 {
                return Ok(ApnsReceipt {
                    apns_id: response_id,
                });
            }
            if status == 403 && reason == "ExpiredProviderToken" && attempt == 0 {
                force_refresh = true;
                continue;
            }
            return Err(match status {
                410 => ApnsFailure::InvalidToken { reason },
                400 if reason == "BadDeviceToken" => ApnsFailure::InvalidToken { reason },
                413 => ApnsFailure::PayloadTooLarge,
                429 | 500 | 502 | 503 | 504 => ApnsFailure::Unavailable {
                    status,
                    reason,
                    retry_after,
                },
                403 => ApnsFailure::Unavailable {
                    status,
                    reason,
                    retry_after: None,
                },
                _ => ApnsFailure::Rejected { status, reason },
            });
        }
        Err(ApnsFailure::Unavailable {
            status: 0,
            reason: "APNs retry loop exhausted".into(),
            retry_after: None,
        })
    }
}

/// Parse `--apns-env`.
pub fn parse_environment(value: &str) -> Result<Environment> {
    match value {
        "development" | "sandbox" => Ok(Environment::Development),
        "production" => Ok(Environment::Production),
        other => bail!("expected development or production, got {other:?}"),
    }
}
