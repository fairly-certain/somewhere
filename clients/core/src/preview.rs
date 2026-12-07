//! Ephemeral server-side machine preview URL resolution (`POST /v1/preview/url`).
//!
//! Resolves a running machine's preview URL directly through `forged` without writing secret
//! tokens (`launch_url`) to the client SQLite cache or the daemon Operation journal.

use serde::Deserialize;
use serde_json::json;

use crate::core::Inner;
use crate::error::{CoreError, Result};
use crate::session;

/// Resolved preview URL for one guest port on a running machine.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PreviewUrl {
    pub machine: String,
    pub provider: String,
    pub provider_instance: String,
    pub external_id: Option<String>,
    pub port: u16,
    /// Clean non-secret HTTP(S) URL.
    pub url: String,
    /// Optional ephemeral tokenized browser launch URL (e.g. Boat `?_token=...`).
    /// Never persisted by `forge-client-core`; callers should launch it and drop it immediately.
    pub launch_url: Option<String>,
    pub token_protected: bool,
    pub requires_forward: bool,
    /// `"direct"`, `"token_url"`, or `"forward"`.
    pub access: String,
}

#[derive(Debug, Deserialize)]
struct PreviewEnvelope {
    preview: PreviewWire,
}

#[derive(Debug, Deserialize)]
struct PreviewWire {
    machine: String,
    provider: String,
    provider_instance: String,
    #[serde(default)]
    external_id: Option<String>,
    port: u16,
    url: String,
    #[serde(default)]
    launch_url: Option<String>,
    #[serde(default)]
    token_protected: bool,
    #[serde(default)]
    requires_forward: bool,
    access: String,
}

impl Inner {
    /// Resolves a machine's preview URL on `port` through `POST /v1/preview/url`.
    pub fn preview_url(
        &self,
        machine: &str,
        port: u16,
        instance: Option<&str>,
    ) -> Result<PreviewUrl> {
        if machine.trim().is_empty() {
            return Err(CoreError::Invalid {
                detail: "machine name must not be empty".into(),
            });
        }
        if port == 0 {
            return Err(CoreError::Invalid {
                detail: "port must be between 1 and 65535".into(),
            });
        }
        let mut payload = json!({
            "machine": machine,
            "port": port,
        });
        if let Some(inst) = instance.filter(|s| !s.trim().is_empty()) {
            payload["instance"] = json!(inst);
        }
        let body = payload.to_string();
        let extra_owned = self.context_headers();
        let extra_refs: Vec<(&str, &str)> =
            extra_owned.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let (response, _) = self.session.json_with_headers(
            "POST",
            "/v1/preview/url",
            Some(body.as_bytes()),
            &extra_refs,
        )?;
        self.answered();
        let value = session::answer(&response)?;
        let envelope: PreviewEnvelope =
            serde_json::from_value(value).map_err(|e| CoreError::Protocol {
                detail: format!("preview URL response did not match expected shape: {e}"),
            })?;
        let p = envelope.preview;
        Ok(PreviewUrl {
            machine: p.machine,
            provider: p.provider,
            provider_instance: p.provider_instance,
            external_id: p.external_id,
            port: p.port,
            url: p.url,
            launch_url: p.launch_url,
            token_protected: p.token_protected,
            requires_forward: p.requires_forward,
            access: p.access,
        })
    }
}
