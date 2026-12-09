//! Screen-sharing stop flows for local desktop callers and scoped enrolled remote clients.

use serde_json::{Value, json};
use sw_kernel::{Code, EffectError};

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
        let _host_guard = self.screen_host_lock.lock().await;
        let peer = peer.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
        let session_id = session_id
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        self.drain_pending_screen_cleanups().await;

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
            if let Some(h) = owned_hosted {
                let _ = self
                    .call_agent(&json!({
                        "op": "stop_screen_session",
                        "session_id": h.session_id,
                    }))
                    .await?;
                self.clear_hosted_if_gen(h.generation);
            }
            if let Some(v) = owned_viewed {
                self.stop_viewed_link(v).await?;
            }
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

        let mut stopped_any = false;
        // 1. Stop matching hosted (or wildcard/session_id-scoped local) session on plugged-in-agent.
        if let Some(ref h) = stop_hosted {
            let _ = self
                .call_agent(&json!({
                    "op": "stop_screen_session",
                    "session_id": h.session_id,
                }))
                .await?;
            self.clear_hosted_if_gen(h.generation);
            stopped_any = true;
        } else if peer.is_none() {
            // Wildcard stop or session_id-only stop (e.g. host stopped after swd restart).
            match self
                .call_agent(&json!({
                    "op": "stop_screen_session",
                    "session_id": session_id,
                }))
                .await
            {
                Ok(_) => stopped_any = true,
                Err(e) if e.reason.as_str() == "SW_DEVICE_AGENT_UNAVAILABLE" => {}
                Err(_e) if stop_viewed.is_some() => {}
                Err(e) => return Err(e),
            }
        }

        // 2. Stop matching outgoing viewed session (remote host + agent-owned local viewer).
        if let Some(ref v) = stop_viewed {
            self.stop_viewed_link(v).await?;
            stopped_any = true;
        }

        let message = if stopped_any {
            "Screen sharing stopped cleanly"
        } else {
            "No active screen-sharing session"
        };
        Ok(json!({ "message": message }))
    }

    async fn stop_viewed_link(&self, v: &ViewedScreenLink) -> Result<(), EffectError> {
        if v.agent_owned {
            self.stop_agent_screen_best_effort(&v.session_id).await;
        }
        self.invalidate_peer_cache(&v.daemon);
        match self
            .federation
            .peer_seat_screen_stop(&v.daemon, Some(&v.session_id))
            .await
        {
            Ok(_) => {
                let mut guard = locked(&self.active_viewed_screen);
                if guard.as_ref().is_some_and(|l| {
                    l.generation == v.generation
                        || (l.daemon == v.daemon
                            && l.session_id == v.session_id
                            && (v.node.is_empty() || l.node == v.node))
                }) {
                    *guard = None;
                }
                Ok(())
            }
            Err(err) => {
                if err.reason.as_str() == "SW_DEVICE_STOP_FORBIDDEN" {
                    let mut guard = locked(&self.active_viewed_screen);
                    if guard.as_ref().is_some_and(|l| {
                        l.generation == v.generation
                            || (l.daemon == v.daemon
                                && l.session_id == v.session_id
                                && (v.node.is_empty() || l.node == v.node))
                    }) {
                        *guard = None;
                    }
                }
                Err(fail(
                    err.code,
                    "SW_DEVICE_SCREEN_STOP_PARTIAL",
                    format!(
                        "remote screen-sharing stop failed for {} ({}): {}",
                        v.daemon, v.session_id, err.message
                    ),
                ))
            }
        }
    }
}
