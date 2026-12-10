//! Signed HTTP client for the Raemote push relay.
//!
//! Every request except `/healthz` carries a server-scoped bearer token, the
//! server node id, a timestamp, a fresh nonce, and an Ed25519 signature over
//! the exact body bytes. Serialization happens once; the same bytes are hashed,
//! signed, and sent.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use iroh::{EndpointId, SecretKey};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use url::Url;

use super::envelope::{Envelope, PushEnvironment, request_canonical, unix_now};

/// A relay error with a stable machine-readable code.
#[derive(Debug, Clone)]
pub struct RelayError {
    /// HTTP status, when the relay answered.
    pub status: Option<u16>,
    /// Stable error code (`quota_exceeded`, `device_gone`, …).
    pub code: String,
    /// Human-readable message safe to show to the user.
    pub message: String,
    /// Seconds until a retry could succeed.
    pub retry_after: Option<u64>,
}

impl std::fmt::Display for RelayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.status {
            Some(status) => write!(f, "{} ({}): {}", self.code, status, self.message),
            None => write!(f, "{}: {}", self.code, self.message),
        }
    }
}

impl std::error::Error for RelayError {}

/// Result of registering an APNs token.
#[derive(Debug, Clone, Deserialize)]
pub struct DeviceRegistration {
    /// Stable relay device id.
    pub device_id: String,
    /// Remaining daily quota after this request.
    #[serde(default)]
    pub remaining: u64,
}

/// Result of a push request.
#[derive(Debug, Clone, Deserialize)]
pub struct PushReceipt {
    /// Message id echoed by the relay.
    pub id: String,
    /// APNs id, when APNs accepted the request.
    #[serde(default)]
    pub apns_id: Option<String>,
    /// Remaining daily quota.
    #[serde(default)]
    pub remaining: u64,
}

/// Today's quota usage.
#[derive(Debug, Clone, Deserialize)]
pub struct Usage {
    /// UTC day, `YYYY-MM-DD`.
    pub day: String,
    /// Notifications sent today.
    pub used: u64,
    /// Plan limit.
    pub limit: u64,
    /// Remaining notifications.
    pub remaining: u64,
    /// Unix time of the next UTC midnight.
    pub reset_at: u64,
}

/// Plan limits reported by the entitlement service.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PlanLimits {
    /// Push notifications per UTC day.
    #[serde(default)]
    pub push_per_day: u64,
    /// Registered devices.
    #[serde(default)]
    pub devices: u64,
    /// Registered servers.
    #[serde(default)]
    pub servers: u64,
}

/// A server's current entitlement snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entitlement {
    /// Owning account.
    pub account_id: String,
    /// `free` or `premium`.
    pub plan: String,
    /// `active`, `grace`, `expired`, `refunded`, or `suspended`.
    pub status: String,
    /// Unix time the current paid period ends, when applicable.
    #[serde(default)]
    pub valid_until: Option<u64>,
    /// Effective limits.
    #[serde(default)]
    pub limits: PlanLimits,
}

/// The relay client.
pub struct RelayClient {
    http: reqwest::Client,
    base_url: String,
    token: String,
    node: String,
    secret: SecretKey,
}

impl std::fmt::Debug for RelayClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayClient")
            .field("base_url", &self.base_url)
            .field("node", &self.node)
            .finish_non_exhaustive()
    }
}

impl RelayClient {
    /// Build a client after validating the URL and token.
    ///
    /// Plain HTTP is accepted only for an exact loopback host when
    /// `allow_insecure_loopback` is enabled. A hostname that merely resolves to
    /// loopback is not accepted, because DNS can change between validation and
    /// use.
    pub fn new(
        relay_url: &str,
        token: &str,
        timeout: Duration,
        allow_insecure_loopback: bool,
        secret: SecretKey,
        node: EndpointId,
    ) -> Result<Self> {
        let base = validate_relay_url(relay_url, allow_insecure_loopback)?;
        validate_token(token)?;
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .user_agent(concat!("raemote/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("build push relay HTTP client")?;
        Ok(Self {
            http,
            base_url: base,
            token: token.to_string(),
            node: node.to_string(),
            secret,
        })
    }

    /// The validated relay base URL.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Register (or replace) one APNs token for this server.
    pub async fn register_device(
        &self,
        apns_token: &str,
        environment: PushEnvironment,
        topic: &str,
        previous_device_id: Option<&str>,
    ) -> Result<DeviceRegistration, RelayError> {
        #[derive(Serialize)]
        struct Body<'a> {
            apns_token: &'a str,
            environment: PushEnvironment,
            topic: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            previous_device_id: Option<&'a str>,
        }
        let body = Body {
            apns_token,
            environment,
            topic,
            previous_device_id,
        };
        let bytes = serde_json::to_vec(&body).map_err(internal_error)?;
        let value = self
            .send_signed(Method::POST, "/v1/devices", &bytes)
            .await?;
        serde_json::from_value(value).map_err(|err| RelayError {
            status: Some(200),
            code: "invalid_response".into(),
            message: format!("relay returned an invalid device registration: {err}"),
            retry_after: None,
        })
    }

    /// Delete this server's binding to a relay device.
    pub async fn delete_device(&self, device_id: &str) -> Result<(), RelayError> {
        validate_path_component(device_id)?;
        let path = format!("/v1/devices/{device_id}");
        let _ = self.send_signed(Method::DELETE, &path, &[]).await?;
        Ok(())
    }

    /// Send one encrypted notification.
    pub async fn push(&self, envelope: &Envelope) -> Result<PushReceipt, RelayError> {
        let bytes = serde_json::to_vec(envelope).map_err(internal_error)?;
        let value = self.send_signed(Method::POST, "/v1/push", &bytes).await?;
        serde_json::from_value(value).map_err(|err| RelayError {
            status: Some(200),
            code: "invalid_response".into(),
            message: format!("relay returned an invalid push result: {err}"),
            retry_after: None,
        })
    }

    /// Fetch today's usage.
    pub async fn usage(&self) -> Result<Usage, RelayError> {
        let value = self.send_signed(Method::GET, "/v1/usage", &[]).await?;
        serde_json::from_value(value).map_err(|err| RelayError {
            status: Some(200),
            code: "invalid_response".into(),
            message: format!("relay returned invalid usage: {err}"),
            retry_after: None,
        })
    }

    /// Refresh this server's entitlement snapshot.
    pub async fn entitlement(&self, server_id: &str) -> Result<Entitlement, RelayError> {
        validate_path_component(server_id)?;
        let path = format!("/v1/servers/{server_id}/entitlement");
        let value = self.send_signed(Method::POST, &path, &[]).await?;
        serde_json::from_value(value).map_err(|err| RelayError {
            status: Some(200),
            code: "invalid_response".into(),
            message: format!("relay returned an invalid entitlement: {err}"),
            retry_after: None,
        })
    }

    async fn send_signed(
        &self,
        method: Method,
        path: &str,
        body: &[u8],
    ) -> Result<serde_json::Value, RelayError> {
        if !path.starts_with('/') || path.contains('?') || path.contains('#') {
            return Err(RelayError {
                status: None,
                code: "invalid_request".into(),
                message: "relay path must be absolute and query-free".into(),
                retry_after: None,
            });
        }
        let timestamp = unix_now();
        let mut nonce_bytes = [0u8; 16];
        for byte in &mut nonce_bytes {
            *byte = rand::random();
        }
        let nonce = URL_SAFE_NO_PAD.encode(nonce_bytes);
        let canonical =
            request_canonical(&self.node, method.as_str(), path, timestamp, &nonce, body);
        let signature = URL_SAFE_NO_PAD.encode(self.secret.sign(canonical.as_bytes()).to_bytes());
        let url = format!("{}{}", self.base_url, path);
        let mut request = self
            .http
            .request(method, url)
            .header("authorization", format!("Bearer {}", self.token))
            .header("x-raemote-node", &self.node)
            .header("x-raemote-timestamp", timestamp.to_string())
            .header("x-raemote-nonce", &nonce)
            .header("x-raemote-signature", signature);
        if !body.is_empty() {
            request = request
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body.to_vec());
        }
        let response = request.send().await.map_err(|err| RelayError {
            status: None,
            code: if err.is_timeout() {
                "relay_timeout".into()
            } else {
                "relay_unreachable".into()
            },
            message: err.to_string(),
            retry_after: None,
        })?;
        let status = response.status();
        let bytes = response.bytes().await.map_err(|err| RelayError {
            status: Some(status.as_u16()),
            code: "relay_read_error".into(),
            message: err.to_string(),
            retry_after: None,
        })?;
        if !status.is_success() {
            let parsed: Option<ErrorBody> = serde_json::from_slice(&bytes).ok();
            let parsed = parsed.unwrap_or(ErrorBody {
                error: "relay_error".into(),
                message: format!("relay returned HTTP {status}"),
                retry_after: None,
            });
            return Err(RelayError {
                status: Some(status.as_u16()),
                code: parsed.error,
                message: parsed.message,
                retry_after: parsed.retry_after,
            });
        }
        if bytes.is_empty() {
            return Ok(serde_json::json!({ "ok": true }));
        }
        serde_json::from_slice(&bytes).map_err(|err| RelayError {
            status: Some(status.as_u16()),
            code: "invalid_response".into(),
            message: format!("relay response is not valid JSON: {err}"),
            retry_after: None,
        })
    }
}

#[derive(Debug, Deserialize)]
struct ErrorBody {
    error: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    retry_after: Option<u64>,
}

fn internal_error(err: serde_json::Error) -> RelayError {
    RelayError {
        status: None,
        code: "invalid_request".into(),
        message: err.to_string(),
        retry_after: None,
    }
}

/// Validate the configured relay URL and return its normalized base form.
pub fn validate_relay_url(raw: &str, allow_insecure_loopback: bool) -> Result<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        bail!("push relay URL is not configured");
    }
    let url = Url::parse(raw).with_context(|| format!("invalid push relay URL: {raw}"))?;
    if url.username() != "" || url.password().is_some() {
        bail!("push relay URL must not contain credentials");
    }
    if url.query().is_some() || url.fragment().is_some() {
        bail!("push relay URL must not contain a query or fragment");
    }
    if url.path() != "/" && !url.path().is_empty() {
        bail!("push relay URL must not contain a path prefix");
    }
    let host = url
        .host_str()
        .context("push relay URL has no host")?
        .trim_start_matches('[')
        .trim_end_matches(']');
    match url.scheme() {
        "https" => {}
        "http" => {
            if !allow_insecure_loopback {
                bail!(
                    "plain HTTP push relay URLs are disabled; use HTTPS or set \
                     push.allow_insecure_loopback for a loopback relay"
                );
            }
            if !matches!(host, "127.0.0.1" | "::1" | "localhost") {
                bail!("plain HTTP is allowed only for an exact loopback host");
            }
        }
        other => bail!("unsupported push relay URL scheme: {other}"),
    }
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let mut normalized = format!("{}://{}", url.scheme(), host);
    if let Some(port) = url.port() {
        normalized.push(':');
        normalized.push_str(&port.to_string());
    }
    Ok(normalized)
}

fn validate_token(token: &str) -> Result<()> {
    if token.is_empty() {
        bail!("push server token is not configured");
    }
    if token.len() > 512 {
        bail!("push server token is too long");
    }
    if token.chars().any(|c| c.is_control() || c.is_whitespace()) {
        bail!("push server token contains whitespace or control characters");
    }
    Ok(())
}

fn validate_path_component(value: &str) -> Result<(), RelayError> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(RelayError {
            status: None,
            code: "invalid_request".into(),
            message: "invalid relay id".into(),
            retry_after: None,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn relay_url_rules() {
        assert_eq!(
            validate_relay_url("https://push.example.com/", false).unwrap(),
            "https://push.example.com"
        );
        assert!(validate_relay_url("http://127.0.0.1:8787", false).is_err());
        assert_eq!(
            validate_relay_url("http://127.0.0.1:8787", true).unwrap(),
            "http://127.0.0.1:8787"
        );
        assert!(validate_relay_url("http://192.168.1.2:8787", true).is_err());
        assert!(validate_relay_url("https://user:pass@example.com", false).is_err());
        assert!(validate_relay_url("https://example.com/prefix", false).is_err());
        assert!(validate_relay_url("ftp://example.com", false).is_err());
    }

    #[tokio::test]
    async fn signs_the_exact_body_and_maps_success() {
        let (addr, captured) = spawn_once(
            "200 OK",
            r#"{"ok":true,"device_id":"8b0d6b1e-4a2f-4f5b-9b3e-2a5c1f7d9e10","remaining":19}"#,
        )
        .await;
        let secret = SecretKey::from_bytes(&[3; 32]);
        let node = secret.public();
        let client = RelayClient::new(
            &format!("http://{addr}"),
            "dev-token",
            Duration::from_secs(5),
            true,
            secret.clone(),
            node,
        )
        .unwrap();
        let reg = client
            .register_device(
                "aabbcc",
                PushEnvironment::Development,
                "top.raemote.connector",
                None,
            )
            .await
            .unwrap();
        assert_eq!(reg.remaining, 19);

        let captured = captured.await.unwrap();
        assert_eq!(captured.method, "POST");
        assert_eq!(captured.path, "/v1/devices");
        assert_eq!(captured.headers["authorization"], "Bearer dev-token");
        assert_eq!(captured.headers["x-raemote-node"], node.to_string());
        let timestamp: u64 = captured.headers["x-raemote-timestamp"].parse().unwrap();
        let nonce = &captured.headers["x-raemote-nonce"];
        assert_eq!(URL_SAFE_NO_PAD.decode(nonce).unwrap().len(), 16);
        let canonical = request_canonical(
            &node.to_string(),
            "POST",
            "/v1/devices",
            timestamp,
            nonce,
            &captured.body,
        );
        let sig = URL_SAFE_NO_PAD
            .decode(&captured.headers["x-raemote-signature"])
            .unwrap();
        let sig: [u8; 64] = sig.try_into().unwrap();
        let verifying = ed25519_dalek::VerifyingKey::from_bytes(
            &super::super::envelope::decode_lower_hex(&node.to_string())
                .unwrap()
                .try_into()
                .unwrap(),
        )
        .unwrap();
        verifying
            .verify_strict(
                canonical.as_bytes(),
                &ed25519_dalek::Signature::from_bytes(&sig),
            )
            .unwrap();
        assert_eq!(
            std::str::from_utf8(&captured.body).unwrap(),
            r#"{"apns_token":"aabbcc","environment":"development","topic":"top.raemote.connector"}"#
        );
    }

    #[tokio::test]
    async fn maps_quota_errors_with_retry_after() {
        let (addr, _captured) = spawn_once(
            "429 Too Many Requests",
            r#"{"error":"quota_exceeded","message":"daily notification quota exhausted","retry_after":3600}"#,
        )
        .await;
        let secret = SecretKey::from_bytes(&[4; 32]);
        let client = RelayClient::new(
            &format!("http://{addr}"),
            "dev-token",
            Duration::from_secs(5),
            true,
            secret.clone(),
            secret.public(),
        )
        .unwrap();
        let err = client
            .push(&Envelope {
                v: 1,
                id: "7c0b83b2-9a1d-4b2e-8f3a-2f6d1f4b5c6e".into(),
                device_id: "8b0d6b1e-4a2f-4f5b-9b3e-2a5c1f7d9e10".into(),
                key_id: "a1b2c3d4e5f60708".into(),
                nonce: "EBESExQVFhcYGRob".into(),
                ct: "AAAA".into(),
                exp: unix_now() + 60,
                collapse: None,
                priority: "normal".into(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code, "quota_exceeded");
        assert_eq!(err.status, Some(429));
        assert_eq!(err.retry_after, Some(3600));
    }

    struct Captured {
        method: String,
        path: String,
        headers: HashMap<String, String>,
        body: Vec<u8>,
    }

    async fn spawn_once(
        status: &'static str,
        response_body: &'static str,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<Captured>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let header_end = loop {
                let mut chunk = [0u8; 1024];
                let n = socket.read(&mut chunk).await.unwrap();
                assert!(n > 0, "client closed before headers");
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let head = std::str::from_utf8(&buf[..header_end]).unwrap();
            let mut lines = head.split("\r\n");
            let request_line = lines.next().unwrap();
            let mut request_parts = request_line.split_whitespace();
            let method = request_parts.next().unwrap().to_string();
            let path = request_parts.next().unwrap().to_string();
            let mut headers = HashMap::new();
            for line in lines {
                if let Some((name, value)) = line.split_once(':') {
                    headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
                }
            }
            let content_length = headers
                .get("content-length")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(0);
            let mut body = buf[header_end..].to_vec();
            while body.len() < content_length {
                let mut chunk = vec![0u8; content_length - body.len()];
                let n = socket.read(&mut chunk).await.unwrap();
                assert!(n > 0, "client closed mid-body");
                body.extend_from_slice(&chunk[..n]);
            }
            let response = format!(
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{response_body}",
                response_body.len()
            );
            socket.write_all(response.as_bytes()).await.unwrap();
            let _ = socket.shutdown().await;
            Captured {
                method,
                path,
                headers,
                body,
            }
        });
        (addr, handle)
    }
}
