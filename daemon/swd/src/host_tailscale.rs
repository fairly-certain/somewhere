//! Host Tailscale LocalAPI adapter backing `/v1/host/tailscale/*`.
//!
//! Talks directly to the host's `tailscaled` LocalAPI (Linux Unix socket or macOS App
//! local TCP + same-user proof) via [`sw_federation::localapi::LocalApi`]. Never persists
//! ephemeral `AuthURL` login links to disk or the Operation journal.

mod setup;

use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::{Value, json};
use sw_compute::{Clock, SystemClock};
use sw_federation::localapi::{Endpoint, LocalApi, LocalApiError, Status};
use sw_kernel::{Code, EffectError, EffectFuture, Reason};
use sw_transport::HostTailscale;

const ADMIN_MACHINES_URL: &str = "https://login.tailscale.com/admin/machines";
const REAUTH_POLL_ATTEMPTS: usize = 25;
const REAUTH_POLL_INTERVAL: SignedDuration = SignedDuration::from_millis(200);

#[derive(Debug)]
struct LocalHostTailscale {
    federation: Option<Arc<sw_federation::Federation>>,
    endpoint_override: Option<Endpoint>,
    clock: Arc<dyn Clock>,
    poll_interval: SignedDuration,
    poll_attempts: usize,
}

pub(crate) fn adapter(federation: Arc<sw_federation::Federation>) -> Arc<dyn HostTailscale> {
    Arc::new(LocalHostTailscale {
        federation: (std::env::var("SOMEWHERE_NETWORK_SETUP").as_deref() != Ok("0"))
            .then_some(federation),
        endpoint_override: None,
        clock: Arc::new(SystemClock),
        poll_interval: REAUTH_POLL_INTERVAL,
        poll_attempts: REAUTH_POLL_ATTEMPTS,
    })
}

impl LocalHostTailscale {
    fn discover(&self) -> Result<LocalApi, EffectError> {
        let endpoint = match &self.endpoint_override {
            Some(ep) => ep.clone(),
            None => Endpoint::discover().map_err(map_localapi_error)?,
        };
        Ok(LocalApi::new(endpoint))
    }
}

fn effect_error(code: Code, reason: &'static str, message: impl Into<String>) -> EffectError {
    EffectError {
        code,
        reason: Reason::new(reason),
        message: message.into(),
        chain: Vec::new(),
        retryable: false,
    }
}

fn map_localapi_error(err: LocalApiError) -> EffectError {
    match err {
        LocalApiError::Status {
            status: 401 | 403,
            body,
            ..
        } => {
            let operator_hint = if cfg!(target_os = "macos") {
                "Run `tailscale up --force-reauth` or grant Tailscale access."
            } else {
                "Grant operator access once with `sudo tailscale set --operator=$USER`, or run `sudo tailscale up --force-reauth` in a terminal."
            };
            let detail = if body.is_empty() {
                format!(
                    "Tailscale LocalAPI denied login-interactive (permission required). {operator_hint}"
                )
            } else {
                format!("Tailscale LocalAPI denied login-interactive ({body}). {operator_hint}")
            };
            effect_error(
                Code::DecisionDenied,
                "SW_TAILSCALE_OPERATOR_REQUIRED",
                detail,
            )
        }
        LocalApiError::NotFound(msg) => effect_error(Code::Failed, "SW_TAILSCALE_UNAVAILABLE", msg),
        LocalApiError::Unreachable { message, .. } => effect_error(
            Code::Failed,
            "SW_TAILSCALE_UNAVAILABLE",
            format!("host tailscaled LocalAPI unreachable: {message}"),
        ),
        LocalApiError::Timeout(dur) => effect_error(
            Code::Failed,
            "SW_TAILSCALE_REAUTH_FAILED",
            format!(
                "host tailscaled LocalAPI timed out after {}s",
                dur.as_secs()
            ),
        ),
        other => effect_error(
            Code::Failed,
            "SW_TAILSCALE_REAUTH_FAILED",
            other.to_string(),
        ),
    }
}

fn normalized_key_expiry(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        return None;
    }
    let ts: jiff::Timestamp = trimmed.parse().ok()?;
    (ts.as_second() > 0).then(|| ts.to_string())
}

fn validated_https_url(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    trimmed.starts_with("https://").then_some(trimmed)
}

fn status_payload(status: &Status, auth_url: Option<&str>) -> Value {
    let this = status.this.as_ref();
    let dns_name = this.map(|n| n.name()).unwrap_or_default();
    let node_id = this.map(|n| n.id.as_str()).unwrap_or_default();
    let key_expiry = normalized_key_expiry(this.and_then(|n| n.key_expiry.as_deref()));
    let key_expiry_disabled = this.is_some() && key_expiry.is_none();

    let mut obj = serde_json::Map::new();
    obj.insert(
        "backend_state".into(),
        json!(status.backend_state.to_string()),
    );
    obj.insert("version".into(), json!(status.version));
    obj.insert("dns_name".into(), json!(dns_name));
    obj.insert("node_id".into(), json!(node_id));
    obj.insert("key_expiry".into(), json!(key_expiry));
    obj.insert("key_expiry_disabled".into(), json!(key_expiry_disabled));
    obj.insert("admin_machines_url".into(), json!(ADMIN_MACHINES_URL));
    if let Some(url) = auth_url.and_then(validated_https_url) {
        obj.insert("auth_url".into(), json!(url));
    }
    Value::Object(obj)
}

impl HostTailscale for LocalHostTailscale {
    fn status(
        &self,
        daemon: sw_core::Daemon,
        scope: sw_kernel::Scope,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async move {
            let api = self.discover()?;
            let status = api
                .status(self.federation.is_some())
                .await
                .map_err(map_localapi_error)?;
            let mut out = status_payload(&status, Some(&status.auth_url));
            if let Some(federation) = &self.federation {
                out["network_setup"] =
                    setup::observe(federation, &status, self.clock.now(), &daemon, &scope).await;
            }
            Ok(out)
        })
    }

    fn reauth(&self) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async move {
            let api = self.discover()?;
            api.login_interactive().await.map_err(map_localapi_error)?;

            let mut last_status: Option<Status> = None;
            for attempt in 0..self.poll_attempts {
                let status = api.status(false).await.map_err(map_localapi_error)?;
                let trimmed = status.auth_url.trim();
                if !trimmed.is_empty() {
                    let Some(valid_url) = validated_https_url(trimmed) else {
                        return Err(effect_error(
                            Code::Failed,
                            "SW_TAILSCALE_REAUTH_FAILED",
                            format!("tailscaled returned a non-https AuthURL: {trimmed:?}"),
                        ));
                    };
                    return Ok(status_payload(&status, Some(valid_url)));
                }
                last_status = Some(status);
                if attempt + 1 < self.poll_attempts {
                    self.clock.sleep(self.poll_interval).await;
                }
            }

            let state_hint = last_status
                .as_ref()
                .map(|s| s.backend_state.to_string())
                .unwrap_or_else(|| "unknown".to_owned());
            Err(effect_error(
                Code::Failed,
                "SW_TAILSCALE_REAUTH_FAILED",
                format!(
                    "tailscaled accepted login-interactive (state: {state_hint}) but did not publish an AuthURL within {}ms; run `sudo tailscale up --force-reauth` in a terminal.",
                    self.poll_interval.as_millis() * self.poll_attempts as i128
                ),
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    async fn spawn_mock_localapi(
        login_status: &'static str,
        auth_url: &'static str,
    ) -> (tempfile::TempDir, Endpoint, Arc<AtomicUsize>) {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock = dir.path().join("tailscaled.sock");
        let listener = UnixListener::bind(&sock).expect("bind");
        let login_hits = Arc::new(AtomicUsize::new(0));
        let hits = Arc::clone(&login_hits);

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let (status_line, body) =
                    if first_line.starts_with("POST /localapi/v0/login-interactive ") {
                        hits.fetch_add(1, Ordering::SeqCst);
                        (login_status, String::new())
                    } else if first_line.starts_with("GET /localapi/v0/status") {
                        let published = if hits.load(Ordering::SeqCst) > 0 {
                            auth_url
                        } else {
                            ""
                        };
                        let payload = json!({
                            "Version": "1.90.0",
                            "BackendState": "Running",
                            "AuthURL": published,
                            "Self": {
                                "ID": "nTest01",
                                "DNSName": "host.example.ts.net.",
                                "KeyExpiry": "2026-12-08T16:23:36Z"
                            }
                        });
                        ("HTTP/1.1 200 OK", payload.to_string())
                    } else {
                        ("HTTP/1.1 404 Not Found", "not found".into())
                    };
                let resp = format!(
                    "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        (dir, Endpoint::Socket(sock), login_hits)
    }

    #[tokio::test]
    async fn reauth_triggers_login_interactive_and_returns_https_auth_url() {
        let (_dir, ep, hits) = spawn_mock_localapi(
            "HTTP/1.1 204 No Content",
            "https://login.tailscale.com/a/xyz",
        )
        .await;
        let adapter = LocalHostTailscale {
            federation: None,
            endpoint_override: Some(ep),
            clock: Arc::new(SystemClock),
            poll_interval: SignedDuration::from_millis(5),
            poll_attempts: 4,
        };
        let out = adapter.reauth().await.expect("reauth ok");
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert_eq!(
            out.get("auth_url").and_then(Value::as_str),
            Some("https://login.tailscale.com/a/xyz")
        );
        assert_eq!(
            out.get("admin_machines_url").and_then(Value::as_str),
            Some(ADMIN_MACHINES_URL)
        );
        assert_eq!(
            out.get("key_expiry_disabled").and_then(Value::as_bool),
            Some(false)
        );
    }

    #[tokio::test]
    async fn reauth_maps_403_to_operator_required_and_rejects_non_https_url() {
        let (_dir1, ep1, _) = spawn_mock_localapi("HTTP/1.1 403 Forbidden", "").await;
        let denied = LocalHostTailscale {
            federation: None,
            endpoint_override: Some(ep1),
            clock: Arc::new(SystemClock),
            poll_interval: SignedDuration::from_millis(5),
            poll_attempts: 2,
        };
        let err = denied.reauth().await.expect_err("must deny");
        assert_eq!(err.reason.as_str(), "SW_TAILSCALE_OPERATOR_REQUIRED");

        let (_dir2, ep2, _) =
            spawn_mock_localapi("HTTP/1.1 204 No Content", "javascript:alert(1)").await;
        let bad_url = LocalHostTailscale {
            federation: None,
            endpoint_override: Some(ep2),
            clock: Arc::new(SystemClock),
            poll_interval: SignedDuration::from_millis(5),
            poll_attempts: 2,
        };
        let err = bad_url.reauth().await.expect_err("must reject non-https");
        assert_eq!(err.reason.as_str(), "SW_TAILSCALE_REAUTH_FAILED");
    }
}
