//! Shared test fakes for the Phase 3A USB link-local UDP forwarder tests.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use serde_json::json;
use sw_kernel_types::{Code, EffectError, EffectFuture, Principal, Reason};
use sw_transport::{ClientDevices, EnrollClientDeviceRequest, EnrolledClientDevice};

use super::super::super::devices::Coordinator;

#[derive(Debug)]
pub(super) struct FakeClientDevices {
    device: Mutex<Option<EnrolledClientDevice>>,
    on_lookup: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
}

impl FakeClientDevices {
    pub(super) fn active(device_id: &str) -> Self {
        Self::with_key_and_context(device_id, "p256:0000", None)
    }

    pub(super) fn with_key_and_context(
        device_id: &str,
        device_key: &str,
        context: Option<&str>,
    ) -> Self {
        let mut allowed_contexts = BTreeSet::new();
        if let Some(ctx) = context {
            allowed_contexts.insert(sw_kernel_types::ContextId::new(ctx).unwrap());
        }
        Self {
            device: Mutex::new(Some(EnrolledClientDevice {
                device_id: device_id.into(),
                device_key: device_key.into(),
                principal: Principal::Person("micheal".into()),
                login_or_owner_grant: "owner_grant:seat-1".into(),
                allowed_contexts,
                device_label: "iPad".into(),
                enrolled_at: "2026-11-20T12:00:00Z".parse().unwrap(),
                revoked_at: None,
            })),
            on_lookup: Mutex::new(None),
        }
    }

    pub(super) fn notify_next_lookup(&self) -> tokio::sync::oneshot::Receiver<()> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        *self.on_lookup.lock().unwrap() = Some(tx);
        rx
    }

    pub(super) fn revoke_now(&self) {
        if let Some(dev) = self.device.lock().unwrap().as_mut() {
            dev.revoked_at = Some("2026-11-20T12:01:00Z".parse().unwrap());
        }
    }
}

impl ClientDevices for FakeClientDevices {
    fn list(&self) -> EffectFuture<'_, Result<Vec<EnrolledClientDevice>, EffectError>> {
        let out = self.device.lock().unwrap().clone().into_iter().collect();
        Box::pin(async move { Ok(out) })
    }

    fn lookup_by_key(
        &self,
        device_key: &str,
    ) -> EffectFuture<'_, Result<Option<EnrolledClientDevice>, EffectError>> {
        let out = self
            .device
            .lock()
            .unwrap()
            .clone()
            .filter(|d| d.device_key == device_key);
        Box::pin(async move { Ok(out) })
    }

    fn lookup_by_id(
        &self,
        device_id: &str,
    ) -> EffectFuture<'_, Result<Option<EnrolledClientDevice>, EffectError>> {
        let out = self
            .device
            .lock()
            .unwrap()
            .clone()
            .filter(|d| d.device_id == device_id);
        if let Some(tx) = self.on_lookup.lock().unwrap().take() {
            let _ = tx.send(());
        }
        Box::pin(async move { Ok(out) })
    }

    fn enroll(
        &self,
        _request: EnrollClientDeviceRequest,
    ) -> EffectFuture<'_, Result<EnrolledClientDevice, EffectError>> {
        Box::pin(async {
            Err(EffectError::new(
                Code::Failed,
                Reason::new("SW_UNSUPPORTED"),
                "unused in test",
            ))
        })
    }

    fn revoke(
        &self,
        _device_id: &str,
    ) -> EffectFuture<'_, Result<EnrolledClientDevice, EffectError>> {
        Box::pin(async {
            Err(EffectError::new(
                Code::Failed,
                Reason::new("SW_UNSUPPORTED"),
                "unused in test",
            ))
        })
    }
}

#[derive(Debug)]
pub(super) struct RecordingDeviceSeats {
    pub(super) coord: Arc<Coordinator>,
    pub(super) captured: Mutex<Option<sw_transport::ScreenStartParams>>,
}

impl sw_transport::DeviceSeats for RecordingDeviceSeats {
    fn seats(
        &self,
        _caller_device_key: Option<String>,
    ) -> EffectFuture<'_, Result<serde_json::Value, EffectError>> {
        Box::pin(async { Ok(json!({})) })
    }

    fn share(
        &self,
        _peer: String,
        _edge: String,
        _enable_clipboard: bool,
        _switch_direction: bool,
    ) -> EffectFuture<'_, Result<serde_json::Value, EffectError>> {
        Box::pin(async { Ok(json!({})) })
    }

    fn stop(
        &self,
        _peer: Option<String>,
        _session_id: Option<String>,
    ) -> EffectFuture<'_, Result<serde_json::Value, EffectError>> {
        Box::pin(async { Ok(json!({})) })
    }

    fn focus(&self, _remote: bool) -> EffectFuture<'_, Result<serde_json::Value, EffectError>> {
        Box::pin(async { Ok(json!({})) })
    }

    fn permission(
        &self,
        _kind: String,
    ) -> EffectFuture<'_, Result<serde_json::Value, EffectError>> {
        Box::pin(async { Ok(json!({})) })
    }

    fn screen_start(
        &self,
        params: sw_transport::ScreenStartParams,
    ) -> EffectFuture<'_, Result<serde_json::Value, EffectError>> {
        *self.captured.lock().unwrap() = Some(params.clone());
        let coord = self.coord.clone();
        Box::pin(async move {
            if params
                .viewer_link_local_ipv4
                .as_deref()
                .is_some_and(|raw| sw_transport::parse_viewer_link_local_ipv4(raw).is_err())
            {
                return coord.screen_start_impl(params).await;
            }
            let _ = super::super::super::devices_agent::ScreenSpec::parse(&params)?;
            Ok(json!({ "forwarded": true }))
        })
    }

    fn screen_stop(
        &self,
        _peer: Option<String>,
        _session_id: Option<String>,
        _caller_client_device_id: Option<String>,
    ) -> EffectFuture<'_, Result<serde_json::Value, EffectError>> {
        Box::pin(async { Ok(json!({})) })
    }

    fn status(&self, _delegated: bool) -> EffectFuture<'_, Result<serde_json::Value, EffectError>> {
        Box::pin(async { Ok(json!({})) })
    }

    fn presleep(
        &self,
        _action: String,
        _reason: Option<String>,
    ) -> EffectFuture<'_, Result<serde_json::Value, EffectError>> {
        Box::pin(async { Ok(json!({})) })
    }
}
