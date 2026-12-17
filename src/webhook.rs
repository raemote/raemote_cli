//! Local HTTP webhook for scripted push notifications.
//!
//! The listener is intentionally small: one `POST /v1/notify` route guarded by
//! a shared bearer token, a 16 KiB body cap, and a fixed per-minute request
//! budget. It binds loopback unless configured otherwise; the token protects
//! LAN exposure, and the docs steer users to a tailscale/SSH bridge instead of
//! router port-forwarding.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use tokio::net::TcpListener;
use tokio::sync::Notify;

use crate::auth::AuthState;
use crate::config::Config;
use crate::push::envelope::{
    MAX_TTL_SECS, MIN_TTL_SECS, NotifyTarget, validate_app_path, validate_collapse,
    validate_username,
};
use crate::push::{DeviceNotifyResult, NotifyAllRequest, NotifyRequest, PushService};

const MAX_BODY_BYTES: usize = 16 * 1024;
const RATE_LIMIT_PER_MINUTE: u32 = 30;
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(15);

/// Shared webhook handler state.
struct WebhookState {
    config: Arc<RwLock<Config>>,
    auth: Arc<AuthState>,
    push: Arc<PushService>,
    limiter: Mutex<FixedWindowLimiter>,
}

impl WebhookState {
    fn new(
        config: Arc<RwLock<Config>>,
        auth: Arc<AuthState>,
        push: Arc<PushService>,
    ) -> Self {
        Self {
            config,
            auth,
            push,
            limiter: Mutex::new(FixedWindowLimiter::new()),
        }
    }
}

/// Fixed-window request limiter (one window per minute).
struct FixedWindowLimiter {
    window_start: Instant,
    count: u32,
}

impl FixedWindowLimiter {
    fn new() -> Self {
        Self {
            window_start: Instant::now(),
            count: 0,
        }
    }

    fn allow_at(&mut self, now: Instant) -> bool {
        if now.duration_since(self.window_start) >= Duration::from_secs(60) {
            self.window_start = now;
            self.count = 0;
        }
        if self.count >= RATE_LIMIT_PER_MINUTE {
            false
        } else {
            self.count += 1;
            true
        }
    }

    fn allow(&mut self) -> bool {
        self.allow_at(Instant::now())
    }
}

/// Start the webhook listener until `shutdown` fires.
pub async fn serve(
    bind: SocketAddr,
    config: Arc<RwLock<Config>>,
    auth: Arc<AuthState>,
    push: Arc<PushService>,
    shutdown: Arc<Notify>,
) -> Result<()> {
    let listener = TcpListener::bind(bind)
        .await
        .with_context(|| format!("bind webhook listener on {bind}"))?;
    tracing::info!(%bind, "webhook listening");
    serve_listener(listener, config, auth, push, shutdown).await
}

async fn serve_listener(
    listener: TcpListener,
    config: Arc<RwLock<Config>>,
    auth: Arc<AuthState>,
    push: Arc<PushService>,
    shutdown: Arc<Notify>,
) -> Result<()> {
    let state = Arc::new(WebhookState::new(config, auth, push));
    loop {
        tokio::select! {
            _ = shutdown.notified() => break,
            accepted = listener.accept() => {
                let (stream, _peer) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        tracing::warn!("webhook accept failed: {err}");
                        continue;
                    }
                };
                let state = state.clone();
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let service = service_fn(move |req| handle_request(req, state.clone()));
                    let conn = http1::Builder::new()
                        .max_buf_size(64 * 1024)
                        .serve_connection(io, service);
                    if tokio::time::timeout(CONNECTION_TIMEOUT, conn).await.is_err() {
                        tracing::debug!("webhook connection timed out");
                    }
                });
            }
        }
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WebhookNotifyRequest {
    title: String,
    content: String,
    #[serde(default)]
    private: bool,
    #[serde(default)]
    collapse: Option<String>,
    #[serde(default, alias = "ttl")]
    ttl_secs: Option<u64>,
    #[serde(default)]
    device: Option<String>,
    #[serde(default)]
    app: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    ssh: bool,
    #[serde(default)]
    user: Option<String>,
}

async fn handle_request(
    req: Request<Incoming>,
    state: Arc<WebhookState>,
) -> std::result::Result<Response<Full<Bytes>>, Infallible> {
    Ok(handle_request_inner(req, &state).await)
}

async fn handle_request_inner(
    req: Request<Incoming>,
    state: &WebhookState,
) -> Response<Full<Bytes>> {
    let (enabled, token) = {
        let cfg = state.config.read().expect("config poisoned");
        (cfg.webhook.enabled, cfg.webhook.token.clone())
    };
    if !enabled || token.is_empty() {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "webhook_disabled",
            "the local webhook is disabled",
        );
    }
    if !authorized(req.headers(), &token) {
        return error_response(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "missing or invalid bearer token",
        );
    }
    if req.method() != Method::POST {
        let mut response = error_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "method_not_allowed",
            "use POST /v1/notify",
        );
        response
            .headers_mut()
            .insert(hyper::header::ALLOW, "POST".parse().expect("static"));
        return response;
    }
    if req.uri().path() != "/v1/notify" || req.uri().query().is_some() {
        return error_response(StatusCode::NOT_FOUND, "not_found", "unknown route");
    }
    let allowed = state
        .limiter
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .allow();
    if !allowed {
        let mut response = error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "too many webhook requests; retry later",
        );
        response
            .headers_mut()
            .insert(RETRY_AFTER, "60".parse().expect("static"));
        return response;
    }
    let is_json = req
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(';')
                .next()
                .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("application/json"))
        });
    if !is_json {
        return error_response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            "Content-Type must be application/json",
        );
    }
    let collected = match Limited::new(req.into_body(), MAX_BODY_BYTES).collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => {
            return error_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                "request body is too large (limit 16 KiB)",
            );
        }
    };
    let body: WebhookNotifyRequest = match serde_json::from_slice(&collected) {
        Ok(body) => body,
        Err(err) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                &format!("invalid JSON body: {err}"),
            );
        }
    };
    let template = match validate_payload(body) {
        Ok(template) => template,
        Err((status, code, message)) => return error_response(status, code, &message),
    };
    let Some(device) = template.device.clone() else {
        let outcome = state
            .push
            .notify_all(
                &state.auth,
                NotifyAllRequest {
                    title: template.title,
                    content: template.content,
                    target: template.target,
                    ttl_secs: template.ttl_secs,
                    collapse: template.collapse,
                    private: template.private,
                    dry_run: false,
                },
            )
            .await;
        if outcome.results.is_empty() {
            let push_enabled = state.config.read().expect("config poisoned").push.enabled;
            if !push_enabled {
                return error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "push_disabled",
                    "push is disabled (set push.enabled = true)",
                );
            }
            return error_response(
                StatusCode::CONFLICT,
                "no_push_devices",
                "no authorized device has a push registration",
            );
        }
        if outcome.delivered == 0 {
            let mut value = serde_json::to_value(&outcome).unwrap_or_default();
            if let Some(object) = value.as_object_mut() {
                object.insert("ok".into(), false.into());
                object.insert("code".into(), "delivery_failed".into());
                object.insert(
                    "error".into(),
                    "all targeted devices failed to accept the notification".into(),
                );
            }
            return json_response(StatusCode::BAD_GATEWAY, value);
        }
        let mut value = serde_json::to_value(&outcome).unwrap_or_default();
        if let Some(object) = value.as_object_mut() {
            object.insert("ok".into(), true.into());
        }
        return json_response(StatusCode::OK, value);
    };

    let node = match crate::push::resolve_device(&state.auth, &device) {
        Ok(node) => node,
        Err(err) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "unknown_device",
                &err.to_string(),
            );
        }
    };
    let name = state
        .auth
        .device_infos()
        .into_iter()
        .find(|info| info.node_id == node)
        .map(|info| info.name)
        .unwrap_or_else(|| crate::auth::default_device_name(node));
    match state
        .push
        .notify(
            &state.auth,
            NotifyRequest {
                node,
                title: template.title,
                content: template.content,
                target: template.target,
                ttl_secs: template.ttl_secs,
                collapse: template.collapse,
                private: template.private,
                dry_run: false,
                message_id: None,
            },
        )
        .await
    {
        Ok(outcome) => {
            let result = DeviceNotifyResult {
                device: node.to_string(),
                name,
                ok: true,
                id: Some(outcome.id),
                remaining: outcome.remaining,
                dry_run: outcome.dry_run,
                error: None,
            };
            let value = serde_json::json!({
                "ok": true,
                "delivered": 1,
                "failed": 0,
                "results": [result],
            });
            json_response(StatusCode::OK, value)
        }
        Err(err) => {
            let (status, code) = crate::http::push_error_status_code(err.kind());
            error_response(status, code, &err.to_string())
        }
    }
}

struct Template {
    title: String,
    content: String,
    private: bool,
    collapse: Option<String>,
    ttl_secs: Option<u64>,
    target: Option<NotifyTarget>,
    device: Option<String>,
}

type PayloadError = (StatusCode, &'static str, String);

fn validate_payload(body: WebhookNotifyRequest) -> std::result::Result<Template, PayloadError> {
    if body.title.trim().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "title must not be empty".into(),
        ));
    }
    if body.title.len() > 512 {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            "title is too long".into(),
        ));
    }
    if body.title.chars().any(|c| c.is_control()) {
        return Err((
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "title contains a control character".into(),
        ));
    }
    if body.content.len() > 8192 {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            "content is too long".into(),
        ));
    }
    if let Some(ttl) = body.ttl_secs
        && !(MIN_TTL_SECS..=MAX_TTL_SECS).contains(&ttl)
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "invalid_request",
            format!("ttl_secs must be between {MIN_TTL_SECS} and {MAX_TTL_SECS}"),
        ));
    }
    if let Some(collapse) = &body.collapse
        && let Err(err) = validate_collapse(collapse)
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "invalid_request",
            err.to_string(),
        ));
    }
    if body.app.is_some() && body.ssh {
        return Err((
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "app and ssh are mutually exclusive".into(),
        ));
    }
    if body.path.is_some() && body.app.is_none() {
        return Err((
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "path requires app".into(),
        ));
    }
    if body.user.is_some() && !body.ssh {
        return Err((
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "user requires ssh".into(),
        ));
    }
    if let Some(app) = body.app {
        let path = body.path.unwrap_or_else(|| "/".to_string());
        if let Err(err) = validate_app_path(&path) {
            return Err((
                StatusCode::BAD_REQUEST,
                "invalid_request",
                err.to_string(),
            ));
        }
        Ok(Template {
            title: body.title,
            content: body.content,
            private: body.private,
            collapse: body.collapse,
            ttl_secs: body.ttl_secs,
            target: Some(NotifyTarget::App { name: app, path }),
            device: body.device,
        })
    } else if body.ssh {
        if let Some(user) = &body.user
            && let Err(err) = validate_username(user)
        {
            return Err((
                StatusCode::BAD_REQUEST,
                "invalid_request",
                err.to_string(),
            ));
        }
        Ok(Template {
            title: body.title,
            content: body.content,
            private: body.private,
            collapse: body.collapse,
            ttl_secs: body.ttl_secs,
            target: Some(NotifyTarget::Ssh { user: body.user }),
            device: body.device,
        })
    } else {
        Ok(Template {
            title: body.title,
            content: body.content,
            private: body.private,
            collapse: body.collapse,
            ttl_secs: body.ttl_secs,
            target: None,
            device: body.device,
        })
    }
}

fn authorized(headers: &hyper::HeaderMap, token: &str) -> bool {
    let Some(value) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let expected = format!("Bearer {token}");
    constant_time_eq(value.as_bytes(), expected.as_bytes())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (left, right) in a.iter().zip(b.iter()) {
        diff |= left ^ right;
    }
    diff == 0
}

fn json_response(status: StatusCode, value: serde_json::Value) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(&value).unwrap_or_default();
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .header(hyper::header::CACHE_CONTROL, "no-store")
        .body(Full::new(Bytes::from(body)))
        .expect("static response is valid")
}

fn error_response(status: StatusCode, code: &str, message: &str) -> Response<Full<Bytes>> {
    json_response(
        status,
        serde_json::json!({ "ok": false, "code": code, "error": message }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    #[test]
    fn bearer_check_is_exact() {
        let mut headers = hyper::HeaderMap::new();
        headers.insert(AUTHORIZATION, "Bearer secret-token".parse().unwrap());
        assert!(authorized(&headers, "secret-token"));
        assert!(!authorized(&headers, "secret-toke"));
        assert!(!authorized(&headers, "other"));
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
    }

    #[test]
    fn rate_limiter_allows_thirty_per_minute() {
        let mut limiter = FixedWindowLimiter::new();
        let start = limiter.window_start;
        for _ in 0..RATE_LIMIT_PER_MINUTE {
            assert!(limiter.allow_at(start));
        }
        assert!(!limiter.allow_at(start));
        assert!(limiter.allow_at(start + Duration::from_secs(60)));
    }

    #[test]
    fn rejects_bad_target_combinations() {
        let body = WebhookNotifyRequest {
            title: "Hi".into(),
            content: "There".into(),
            private: false,
            collapse: None,
            ttl_secs: None,
            device: None,
            app: Some("notes".into()),
            path: None,
            ssh: true,
            user: None,
        };
        assert!(validate_payload(body).is_err());
        let body = WebhookNotifyRequest {
            title: "Hi".into(),
            content: "There".into(),
            private: false,
            collapse: None,
            ttl_secs: None,
            device: None,
            app: None,
            path: None,
            ssh: false,
            user: Some("root".into()),
        };
        assert!(validate_payload(body).is_err());
    }

    async fn send_http(addr: SocketAddr, request: &str) -> (u16, serde_json::Value) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf);
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        let status: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let value = serde_json::from_str(body).unwrap_or(serde_json::Value::Null);
        (status, value)
    }

    #[tokio::test]
    async fn webhook_http_auth_and_no_device_errors() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = Config::default();
        config.webhook.enabled = true;
        config.webhook.bind = "127.0.0.1:0".into();
        config.webhook.token = "0123456789abcdef0123456789abcdef".into();
        config.push.enabled = true;
        let config = Arc::new(RwLock::new(config));
        let auth = Arc::new(AuthState::load(3).unwrap());
        let catalog = Arc::new(RwLock::new(crate::catalog::Catalog::empty()));
        let secret = iroh::SecretKey::from_bytes(&[4; 32]);
        let registry = crate::push::registry::PushRegistry::new(dir.path().join("push"));
        let push = Arc::new(PushService::with_registry(
            config.clone(),
            catalog,
            secret.clone(),
            secret.public(),
            registry,
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let shutdown = Arc::new(Notify::new());
        let handle = tokio::spawn(serve_listener(
            listener,
            config.clone(),
            auth,
            push,
            shutdown.clone(),
        ));

        let (status, body) = send_http(
            addr,
            "POST /v1/notify HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        )
        .await;
        assert_eq!(status, 401);
        assert_eq!(body["code"], "unauthorized");

        let payload = r#"{"title":"Hi","content":"There"}"#;
        let (status, body) = send_http(
            addr,
            &format!(
                "POST /v1/notify HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer 0123456789abcdef0123456789abcdef\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                payload.len(),
                payload
            ),
        )
        .await;
        assert_eq!(status, 409);
        assert_eq!(body["code"], "no_push_devices");

        config.write().unwrap().push.enabled = false;
        let (status, body) = send_http(
            addr,
            &format!(
                "POST /v1/notify HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer 0123456789abcdef0123456789abcdef\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                payload.len(),
                payload
            ),
        )
        .await;
        assert_eq!(status, 503);
        assert_eq!(body["code"], "push_disabled");

        shutdown.notify_one();
        let _ = handle.await;
    }
}
