//! Screen-sharing stop flows for local desktop callers and scoped enrolled remote clients.

use std::time::Duration;

use serde_json::{Value, json};
use sw_kernel::{Code, EffectError, Reason};

use super::super::devices::Coordinator;
use super::super::devices_agent::{ViewedScreenLink, fail, locked};
use super::{AgentSessionObservation, HostedScreenLink};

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

        let viewed = locked(&self.viewed_screens).clone();
        let mut hosted = locked(&self.hosted_screens).clone();
        if hosted.is_empty() {
            hosted = match self.seat.store.hosted() {
                Ok(saved) => saved,
                Err(error) if !viewed.is_empty() || peer.is_some() => {
                    tracing::warn!(error=%error.message,"seat.screen: host state unavailable during viewer cleanup");
                    Vec::new()
                }
                Err(error) => return Err(error),
            };
        }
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
            let owned_hosted = hosted.iter().find(|h| {
                h.session_id == *sid
                    && h.owner_client_device_id.as_deref() == Some(caller_dev_id.as_str())
                    && peer_matches_hosted(&h.daemon)
            });
            let owned_viewed = viewed.iter().find(|v| {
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
                owned_hosted.map(std::slice::from_ref).unwrap_or_default(),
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
        let stop_hosted: Vec<_> = hosted
            .into_iter()
            .filter(|h| {
                peer.as_deref()
                    .is_none_or(|p| match_hosted_peer(&h.daemon, p))
                    && session_id.as_ref().is_none_or(|s| h.session_id == *s)
            })
            .collect();
        let mut stop_viewed: Vec<_> = viewed
            .into_iter()
            .filter(|v| {
                !peer_is_self
                    && peer.as_ref().is_none_or(|p| v.daemon == *p)
                    && session_id.as_ref().is_none_or(|s| v.session_id == *s)
            })
            .collect();
        // Without a session named, this is the local owner closing its own view. A phone or
        // tablet viewing through this daemon keeps its view, unless that is all there is.
        if session_id.is_none()
            && stop_viewed
                .iter()
                .any(|v| v.owner_client_device_id.is_none())
        {
            stop_viewed.retain(|v| v.owner_client_device_id.is_none());
        }
        if let (Some(p), Some(s)) = (&peer, &session_id)
            && !peer_is_self
            && stop_viewed.is_empty()
            && stop_hosted.is_empty()
        {
            stop_viewed.push(ViewedScreenLink {
                daemon: p.clone(),
                node: String::new(),
                session_id: s.clone(),
                owner_client_device_id: None,
                agent_owned: false,
                generation: 0,
            });
        }

        // Peer-scoped stop matching neither active viewed nor hosted session is side-effect free!
        if peer.is_some() && stop_viewed.is_empty() && stop_hosted.is_empty() {
            return Ok(json!({
                "message": "No matching active screen-sharing session for peer",
            }));
        }

        let stopped_any = self
            .stop_matching_screens(
                &stop_hosted,
                (!stop_viewed.is_empty()).then(|| self.stop_viewed_links(&stop_viewed)),
                peer.is_none()
                    && !(session_id.is_some() && stop_viewed.iter().any(|v| v.agent_owned)),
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
        hosted: &[HostedScreenLink],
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
        hosted: &[HostedScreenLink],
        has_view: bool,
        local_fallback: bool,
        session_id: Option<&str>,
    ) -> Result<bool, EffectError> {
        if hosted.is_empty() && !local_fallback {
            return Ok(false);
        }
        let _guard = self.screen_host_lock.lock().await;
        self.restore_known_host().await?;
        let known = locked(&self.hosted_screens).clone();
        if !hosted.is_empty() && !(known.is_empty() && local_fallback) {
            // The caller's snapshot predates the lock: stop only what is still the same session.
            let mut stopped = false;
            let mut failure = None;
            for link in hosted {
                if !known.iter().any(|k| k.generation == link.generation) {
                    continue;
                }
                match self.confirm_host_stop(&link.session_id).await {
                    Ok(_) => {
                        self.forget_host(link.generation)?;
                        stopped = true;
                    }
                    Err(error) => failure = Some(error),
                }
            }
            return failure.map_or(Ok(stopped), Err);
        }
        // A stale saved owner may have been discarded above, or a session started since. Only an
        // unscoped local caller, with nothing known to be hosted, can fall back to the agent.
        if !known.is_empty() {
            return Ok(false);
        }
        match self
            .call_agent(&json!({"op":"stop_screen_session","session_id":session_id}))
            .await
        {
            Ok(reply) => {
                verify_stop(reply)?;
                self.seat.store.clear_unknown_host()?;
                Ok(true)
            }
            Err(e) if has_view || e.reason.as_str() == "SW_DEVICE_AGENT_UNAVAILABLE" => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Stops every link. The first failure is reported once all have been tried.
    async fn stop_viewed_links(&self, links: &[ViewedScreenLink]) -> Result<(), EffectError> {
        futures_util::future::join_all(links.iter().map(|link| self.stop_viewed_link(link)))
            .await
            .into_iter()
            .collect()
    }

    pub(in super::super) async fn stop_viewed_link(
        &self,
        v: &ViewedScreenLink,
    ) -> Result<(), EffectError> {
        self.stop_viewed_link_with(
            v,
            self.federation
                .peer_seat_screen_stop(&v.daemon, Some(&v.session_id)),
        )
        .await
    }

    pub(super) async fn stop_viewed_link_with(
        &self,
        v: &ViewedScreenLink,
        remote: impl Future<Output = Result<Value, EffectError>>,
    ) -> Result<(), EffectError> {
        let saved = self.seat.store.record_cleanup(v, self.now_s(), None);
        self.enqueue_cleanup(v.clone());
        let result = self.send_screen_stop_with(v, remote).await;
        saved?;
        result
    }

    pub(in crate::serve) async fn send_screen_stop(
        &self,
        v: &ViewedScreenLink,
    ) -> Result<(), EffectError> {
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
        self.invalidate_peer_cache(&v.daemon);
        let _ = self
            .usb_bridges
            .remove_matching_and_wait(&v.session_id, &v.daemon, v.generation)
            .await;
        let local = async {
            if v.agent_owned {
                let _ = tokio::time::timeout(
                    Duration::from_secs(2),
                    self.stop_agent_screen_best_effort(&v.session_id),
                )
                .await;
            }
        };
        let remote = async {
            let budget = super::super::devices::SCREEN_CLEANUP_TIMEOUT
                .saturating_sub(Duration::from_secs(1));
            let reply = tokio::time::timeout(budget, remote)
                .await
                .unwrap_or_else(|_| {
                    Err(fail(
                        Code::Timeout,
                        "SW_PEER_UNREACHABLE",
                        "screen stop timed out",
                    ))
                });
            self.finish_remote_stop(v, reply)
        };
        let (result, ()) = tokio::join!(biased; remote, local);
        result
    }

    pub(super) fn finish_remote_stop(
        &self,
        v: &ViewedScreenLink,
        reply: Result<Value, EffectError>,
    ) -> Result<(), EffectError> {
        match reply.and_then(verify_stop) {
            Ok(_) => self.acknowledge_screen_cleanup(v),
            Err(err) => {
                if self
                    .seat
                    .store
                    .record_cleanup(v, self.now_s(), Some(err.reason.as_str()))?
                {
                    self.retire_cleanup(v);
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

fn verify_stop(reply: Value) -> Result<Value, EffectError> {
    if reply["kind"] == "ok" {
        Ok(reply)
    } else {
        Err(fail(
            Code::Failed,
            "SW_DEVICE_SEAT_PROTOCOL",
            "agent did not confirm screen stop",
        ))
    }
}

impl Coordinator {
    pub(super) async fn confirm_host_stop(&self, sid: &str) -> Result<Value, EffectError> {
        verify_stop(
            self.call_agent(&json!({"op":"stop_screen_session","session_id":sid}))
                .await?,
        )
    }

    pub(super) fn forget_host(&self, epoch: u64) -> Result<(), EffectError> {
        self.seat.store.clear_hosted(epoch)?;
        self.clear_hosted_if_gen(epoch);
        Ok(())
    }

    // All recovery runs under screen_host_lock. Never infer node or controller
    // ownership from the agent's daemon ID alone.
    async fn restore_host(&self, check_unknown: bool) -> Result<(), EffectError> {
        if !locked(&self.hosted_screens).is_empty() {
            return Ok(());
        }
        let saved = self.seat.store.hosted()?;
        if !check_unknown && saved.is_empty() {
            return Ok(());
        }
        let active = match self.agent_hosted_screen_session().await {
            AgentSessionObservation::Unavailable(e) | AgentSessionObservation::Timeout(e) => {
                return Err(e);
            }
            AgentSessionObservation::None => Vec::new(),
            AgentSessionObservation::Active(active) => active,
        };
        for link in &saved {
            if active.iter().any(|a| a.is(link)) {
                locked(&self.hosted_screens).push(link.clone());
            } else {
                // The agent lists every session it hosts, so this owner is stale.
                if link.pending && active.is_empty() {
                    self.confirm_host_stop(&link.session_id).await?;
                }
                self.forget_host(link.generation)?;
            }
        }
        if check_unknown && active.iter().any(|a| !saved.iter().any(|link| a.is(link))) {
            return Err(fail(
                Code::Failed,
                "SW_DEVICE_SEAT_BUSY",
                "agent is hosting a different screen session",
            ));
        }
        Ok(())
    }

    pub(super) async fn restore_known_host(&self) -> Result<(), EffectError> {
        self.restore_host(false).await
    }

    pub(super) async fn restore_host_for_offer(&self) -> Result<(), EffectError> {
        if locked(&self.hosted_screens).is_empty() {
            self.restore_host(true).await?;
            self.check_recovered_owner().await?;
        }
        Ok(())
    }

    pub(in crate::serve) async fn recover_host_at_boot(&self) -> Result<(), EffectError> {
        if self.seat.store.is_locked_down() {
            return self.teardown_host(true, |_| true).await.map(drop);
        }
        let _guard = self.screen_host_lock.lock().await;
        tokio::time::timeout(Duration::from_secs(1), self.restore_known_host())
            .await
            .map_err(|_| {
                fail(
                    Code::Timeout,
                    "SW_DEVICE_AGENT_TIMEOUT",
                    "host recovery probe timed out",
                )
            })??;
        self.check_recovered_owner().await
    }

    async fn check_recovered_owner(&self) -> Result<(), EffectError> {
        let hosted = locked(&self.hosted_screens).clone();
        for link in hosted {
            self.check_owner(link).await?;
        }
        Ok(())
    }

    async fn check_owner(&self, link: HostedScreenLink) -> Result<(), EffectError> {
        use crate::serve::devices::seat_model::PrincipalKind;
        let principal = if let Some(key) = link.controller_key_id.as_deref() {
            Some((PrincipalKind::Device, key))
        } else if link.daemon != self.own_daemon_id_str() {
            Some((PrincipalKind::Daemon, link.daemon.as_str()))
        } else {
            None
        };
        let revoked = if let Some((kind, id)) = principal {
            !self.seat.store.list()?.iter().any(|g| {
                g.principal_kind == kind && g.principal_id == id && g.is_active(self.now_s())
            })
        } else {
            false
        };
        let unenrolled = if let Some(id) = &link.owner_client_device_id {
            let (devices, _) = self.seat.client_devices.get().ok_or_else(|| {
                fail(
                    Code::Failed,
                    "SW_CLIENT_DEVICES_UNAVAILABLE",
                    "client devices not yet attached",
                )
            })?;
            !devices
                .lookup_by_id(id)
                .await?
                .is_some_and(|d| d.is_active())
        } else {
            false
        };
        if link.pending || revoked || unenrolled || self.seat.store.is_locked_down() {
            self.confirm_host_stop(&link.session_id).await?;
            self.forget_host(link.generation)?;
        }
        Ok(())
    }

    pub(in crate::serve) async fn teardown_host(
        &self,
        all: bool,
        matches: impl Fn(&HostedScreenLink) -> bool,
    ) -> Result<usize, EffectError> {
        if all {
            let _ = self.usb_bridges.clear_all_and_wait().await;
        }
        let _guard = self.screen_host_lock.lock().await;
        let mut known = locked(&self.hosted_screens).clone();
        let saved = self.seat.store.hosted();
        for link in saved.iter().flatten() {
            if !known.iter().any(|k| k.generation == link.generation) {
                known.push(link.clone());
            }
        }
        if !all && known.is_empty() {
            return saved.map(|_| 0);
        }
        // An unresponsive status probe must not consume the whole lockdown
        // deadline. An exact stop can still succeed on a separate connection.
        let observation =
            tokio::time::timeout(Duration::from_secs(1), self.agent_hosted_screen_session()).await;
        let active = match observation {
            Err(_) if all && known.is_empty() => {
                return Err(fail(
                    Code::Timeout,
                    "SW_DEVICE_AGENT_TIMEOUT",
                    "lockdown host probe timed out",
                ));
            }
            Ok(AgentSessionObservation::Timeout(error)) if all && known.is_empty() => {
                return Err(error);
            }
            Ok(AgentSessionObservation::Active(active)) => Some(active),
            Ok(AgentSessionObservation::None) => Some(Vec::new()),
            _ => None,
        };
        let mut targets = Vec::new();
        for link in &known {
            // Without an answer from the agent, every known session may still be running.
            let running = link.pending
                || active
                    .as_ref()
                    .is_none_or(|active| active.iter().any(|a| a.is(link)));
            if !running {
                self.forget_host(link.generation)?;
            } else if all || matches(link) {
                targets.push((link.session_id.clone(), Some(link.generation)));
            }
        }
        if all {
            // Lockdown also ends what nobody here has a record of.
            for a in active.iter().flatten() {
                if !targets.iter().any(|(sid, _)| *sid == a.session_id) {
                    targets.push((a.session_id.clone(), None));
                }
            }
        }
        let mut stopped = 0;
        let mut failure = None;
        for (session_id, generation) in targets {
            match self.confirm_host_stop(&session_id).await {
                Ok(_) => {
                    stopped += 1;
                    if let Some(generation) = generation {
                        self.forget_host(generation)?;
                    }
                }
                Err(error) => failure = Some(error),
            }
        }
        if let Some(error) = failure {
            return Err(error);
        }
        if all {
            self.seat.store.clear_unknown_host()?;
        }
        saved.map(|_| stopped)
    }
}
