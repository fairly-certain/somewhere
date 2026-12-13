//! Screen-sharing stop flows for local desktop callers and scoped enrolled remote clients.

use std::time::Duration;

use serde_json::{Value, json};
use sw_kernel::{Code, EffectError, Reason};

use super::super::devices::Coordinator;
use super::super::devices_agent::{ViewedScreenLink, fail, locked};

impl Coordinator {
    pub(in super::super) async fn screen_stop_impl(
        &self,
        peer: Option<String>,
        session_id: Option<String>,
        caller_client_device_id: Option<String>,
    ) -> Result<Value, EffectError> {
        let _view_guard = self.screen_view_lock.lock().await;
        // Snapshot synchronously so a busy host cannot stall outgoing cleanup.
        // stop_matching_screens revalidates the generation under the host lock.
        let peer = peer.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
        let session_id = session_id
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        let viewed = { locked(&self.active_viewed_screen).clone() };
        let hosted = { locked(&self.active_hosted_screen).clone() };
        let own_daemon = self.own_daemon_id_str();
        let peer_is_self = peer.as_deref().is_some_and(|p| self.is_self_target(p));

        // Fail-closed ownership check for enrolled remote client devices: a remote client
        // may ONLY stop an active hosted or viewed session whose `owner_client_device_id`
        // matches its own enrolled `device_id`.
        if let Some(ref caller_dev_id) = caller_client_device_id {
            let Some(ref sid) = session_id else {
                return Err(fail(
                    Code::DecisionDenied,
                    "SW_CLIENT_DEVICE_FORBIDDEN",
                    "remote client devices must specify session_id when stopping a screen session",
                ));
            };
            let peer_matches_hosted = |h_daemon: &str| match peer.as_deref() {
                None => true,
                Some(_) if peer_is_self => h_daemon == own_daemon,
                Some(p) => h_daemon == p,
            };
            let owned_hosted = hosted.as_ref().filter(|h| {
                h.session_id == *sid
                    && h.owner_client_device_id.as_deref() == Some(caller_dev_id.as_str())
                    && peer_matches_hosted(&h.daemon)
            });
            let owned_viewed = viewed.as_ref().filter(|v| {
                !peer_is_self
                    && v.session_id == *sid
                    && v.owner_client_device_id.as_deref() == Some(caller_dev_id.as_str())
                    && peer.as_deref().is_none_or(|p| v.daemon == p)
            });
            if owned_hosted.is_none() && owned_viewed.is_none() {
                return Err(fail(
                    Code::DecisionDenied,
                    "SW_CLIENT_DEVICE_FORBIDDEN",
                    format!(
                        "client device {caller_dev_id} does not own active screen-sharing session {sid}"
                    ),
                ));
            }
            self.stop_matching_screens(
                owned_hosted,
                owned_viewed.map(|v| self.stop_viewed_link(v)),
                false,
                None,
            )
            .await?;
            return Ok(json!({ "message": "Screen sharing stopped cleanly" }));
        }

        // Local socket owner path: normalize self-target peer alias to own_daemon.
        let match_hosted_peer =
            |h_daemon: &str, p: &str| h_daemon == p || (peer_is_self && h_daemon == own_daemon);
        let stop_hosted = match (&peer, &session_id, &hosted) {
            (Some(p), Some(s), Some(h))
                if match_hosted_peer(&h.daemon, p) && h.session_id == *s =>
            {
                Some(h.clone())
            }
            (Some(p), None, Some(h)) if match_hosted_peer(&h.daemon, p) => Some(h.clone()),
            (None, Some(s), Some(h)) if h.session_id == *s => Some(h.clone()),
            (None, None, Some(h)) => Some(h.clone()),
            _ => None,
        };
        let stop_viewed = if peer_is_self {
            None
        } else {
            match (&peer, &session_id, &viewed) {
                (Some(p), Some(s), Some(v)) if v.daemon == *p && v.session_id == *s => {
                    Some(v.clone())
                }
                (Some(p), None, Some(v)) if v.daemon == *p => Some(v.clone()),
                (None, Some(s), Some(v)) if v.session_id == *s => Some(v.clone()),
                (None, None, Some(v)) => Some(v.clone()),
                (Some(p), Some(s), _) if stop_hosted.is_none() => Some(ViewedScreenLink {
                    daemon: p.clone(),
                    node: String::new(),
                    session_id: s.clone(),
                    owner_client_device_id: None,
                    agent_owned: false,
                    generation: 0,
                }),
                _ => None,
            }
        };

        // Peer-scoped stop matching neither active viewed nor hosted session is side-effect free!
        if peer.is_some() && stop_viewed.is_none() && stop_hosted.is_none() {
            return Ok(json!({
                "message": "No matching active screen-sharing session for peer",
            }));
        }

        let stopped_any = self
            .stop_matching_screens(
                stop_hosted.as_ref(),
                stop_viewed.as_ref().map(|v| self.stop_viewed_link(v)),
                peer.is_none()
                    && !stop_viewed
                        .as_ref()
                        .is_some_and(|v| v.agent_owned && session_id.is_some()),
                session_id.as_deref(),
            )
            .await?;

        let message = if stopped_any {
            "Screen sharing stopped cleanly"
        } else {
            "No active screen-sharing session"
        };
        Ok(json!({ "message": message }))
    }

    // Both branches run under the view lock. Only local IPC takes the host lock,
    // so a hung peer cannot delay a local stop or block a reciprocal request.
    pub(super) async fn stop_matching_screens(
        &self,
        hosted: Option<&super::HostedScreenLink>,
        viewed: Option<impl Future<Output = Result<(), EffectError>>>,
        local_fallback: bool,
        session_id: Option<&str>,
    ) -> Result<bool, EffectError> {
        let has_view = viewed.is_some();
        let remote = async {
            if let Some(stop) = viewed {
                stop.await?;
            }
            Ok(())
        };
        let local = self.stop_local_screen(hosted, has_view, local_fallback, session_id);
        let (remote, local) = tokio::join!(biased; remote, local);
        let stopped = local?;
        remote.map(|()| has_view || stopped)
    }

    async fn stop_local_screen(
        &self,
        hosted: Option<&super::HostedScreenLink>,
        has_view: bool,
        local_fallback: bool,
        session_id: Option<&str>,
    ) -> Result<bool, EffectError> {
        if hosted.is_none() && !local_fallback {
            return Ok(false);
        }
        let _guard = self.screen_host_lock.lock().await;
        let current = locked(&self.active_hosted_screen)
            .as_ref()
            .map(|h| h.generation);
        if current != hosted.map(|h| h.generation) {
            return Ok(false);
        }
        let sid = hosted.map(|h| h.session_id.as_str()).or(session_id);
        match self
            .call_agent(&json!({"op":"stop_screen_session","session_id":sid}))
            .await
        {
            Ok(_) => {
                if let Some(h) = hosted {
                    self.clear_hosted_if_gen(h.generation);
                }
                Ok(true)
            }
            Err(e)
                if hosted.is_none()
                    && (has_view || e.reason.as_str() == "SW_DEVICE_AGENT_UNAVAILABLE") =>
            {
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }

    pub(in super::super) async fn stop_viewed_link(
        &self,
        v: &ViewedScreenLink,
    ) -> Result<(), EffectError> {
        if let Err(error) = self.seat.store.save_screen_cleanup(v) {
            tracing::warn!(error = %error.message, "seat.screen: retrying stop in memory only");
        }
        self.enqueue_cleanup(v.clone());
        self.send_screen_stop(v).await
    }

    pub(super) async fn send_screen_stop(&self, v: &ViewedScreenLink) -> Result<(), EffectError> {
        self.invalidate_peer_cache(&v.daemon);
        self.send_screen_stop_with(
            v,
            self.federation
                .peer_seat_screen_stop(&v.daemon, Some(&v.session_id)),
        )
        .await
    }

    pub(super) async fn send_screen_stop_with(
        &self,
        v: &ViewedScreenLink,
        remote: impl Future<Output = Result<Value, EffectError>>,
    ) -> Result<(), EffectError> {
        let local = async {
            if v.agent_owned {
                let _ = tokio::time::timeout(
                    Duration::from_secs(2),
                    self.stop_agent_screen_best_effort(&v.session_id),
                )
                .await;
            }
        };
        let remote = async { self.finish_remote_stop(v, remote.await) };
        let (result, ()) = tokio::join!(biased; remote, local);
        result
    }

    pub(super) fn finish_remote_stop(
        &self,
        v: &ViewedScreenLink,
        reply: Result<Value, EffectError>,
    ) -> Result<(), EffectError> {
        match reply {
            Ok(_) => {
                self.acknowledge_screen_cleanup(v);
                Ok(())
            }
            Err(err) => {
                if err.reason.as_str() == "SW_DEVICE_STOP_FORBIDDEN" {
                    self.acknowledge_screen_cleanup(v);
                }
                // Preserve the public partial-stop contract and the underlying
                // distinction between a missing enrolment and a transient outage.
                Err(EffectError::from_source(
                    err.code,
                    Reason::new("SW_DEVICE_SCREEN_STOP_PARTIAL"),
                    format!(
                        "remote screen-sharing stop failed for {} ({}): {}",
                        v.daemon, v.session_id, err.message
                    ),
                    &err,
                ))
            }
        }
    }
}
