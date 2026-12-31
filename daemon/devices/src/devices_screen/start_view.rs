//! Remote screen-view completion, atomic publication against lockdown/revocation, and durable
//! cleanup rollback for [`super::start`].

use serde_json::{Value, json};
use sw_federation::{Peer, PeerSeatAnswer};
use sw_kernel_types::{Code, EffectError};

use super::super::devices::Coordinator;
use super::super::devices::sanitize::{self, VIEWER_DIALS_HOST};
use super::super::devices::seat_model;
use super::super::devices_agent::{ViewedScreenLink, fail, locked, peer_display_name};
use super::VerifiedClientNet;

/// Cancellation can drop the offer future or the rollback itself. Keep the original
/// identity until the view is registered or the peer has acknowledged its stop.
pub(super) struct PendingView<'a> {
    pub(super) coordinator: &'a Coordinator,
    pub(super) link: ViewedScreenLink,
    pub(super) armed: bool,
}

impl Drop for PendingView<'_> {
    fn drop(&mut self) {
        if self.armed {
            locked(&self.coordinator.viewed_screens)
                .retain(|l| l.generation != self.link.generation);
            self.coordinator.usb_bridges.remove_matching(
                &self.link.session_id,
                &self.link.daemon,
                self.link.generation,
            );
            self.coordinator.enqueue_cleanup(self.link.clone());
        }
    }
}

impl Coordinator {
    #[cfg(test)]
    pub(super) async fn finish_remote_view(
        &self,
        target: &Peer,
        link: ViewedScreenLink,
        direction: &str,
        binding_token: &str,
        expires_at_unix_s: u64,
        reply: impl Future<Output = Result<PeerSeatAnswer, EffectError>>,
    ) -> Result<Value, EffectError> {
        self.finish_remote_view_with_client_net(
            target,
            link,
            direction,
            binding_token,
            expires_at_unix_s,
            VerifiedClientNet::default(),
            reply,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn finish_remote_view_with_client_net(
        &self,
        target: &Peer,
        link: ViewedScreenLink,
        direction: &str,
        binding_token: &str,
        expires_at_unix_s: u64,
        client_net: VerifiedClientNet,
        reply: impl Future<Output = Result<PeerSeatAnswer, EffectError>>,
    ) -> Result<Value, EffectError> {
        // Once sent, neither a transport error nor an untrusted readiness field can
        // establish that the host did not start capture.
        // Persist before polling the offer. Drop handles cancellation in this
        // process, while the seat store covers a crash before Drop can run.
        if let Err(error) = self.seat.store.record_cleanup(&link, self.now_s(), None) {
            if link.agent_owned {
                self.stop_agent_screen_best_effort(&link.session_id).await;
            }
            return Err(error);
        }
        let mut pending = PendingView {
            coordinator: self,
            link,
            armed: true,
        };
        let session_id = &pending.link.session_id;
        let peer_label = peer_display_name(target);
        let exchange = async {
            // Overlap the local tailscaled peer-IP lookup with the remote HTTPS offer RTT;
            // `try_join!` cancels the lookup immediately if the offer fails.
            let peer_ips = self.federation.peer_tailscale_ips(target);
            let (peer_answer, more) =
                tokio::try_join!(reply, async move { Ok::<_, EffectError>(peer_ips.await) },)?;
            let verified_ts_ips = sanitize::merge_ips(Some(peer_answer.remote_ip), more);
            let mut answer = peer_answer.answer;
            sanitize::validate_screen_answer(
                &mut answer,
                session_id,
                direction,
                target,
                &peer_label,
                &verified_ts_ips,
            )?;
            let commit = if pending.link.agent_owned {
                self.call_agent(&json!({
                    "op": "commit_screen_viewer",
                    "session_id": session_id,
                    "answer": answer,
                }))
                .await?
            } else {
                Value::Null
            };
            let grant = match commit.get("viewer_grant") {
                Some(grant) => grant.clone(),
                None => sanitize::build_viewer_session_grant(
                    &answer,
                    &peer_label,
                    binding_token,
                    expires_at_unix_s,
                )?,
            };
            Ok((answer, grant))
        }
        .await;
        let (mut answer, mut viewer_grant) = match exchange {
            Ok(pair) => pair,
            Err(err) => {
                self.enqueue_cleanup(pending.link.clone());
                let link = pending.link.clone();
                pending.armed = false;
                let _ = self
                    .usb_bridges
                    .remove_matching_and_wait(&link.session_id, &link.daemon, link.generation)
                    .await;
                if let Err(error) = self.send_screen_stop(&link).await
                    && error.reason.as_str() == seat_model::SW_SEAT_STORE
                {
                    return Err(error);
                }
                return Err(err);
            }
        };

        if let Err(err) = self
            .recheck_screen_admission(None, pending.link.owner_client_device_id.as_deref())
            .await
        {
            return self.rollback_pending_view(pending, err).await;
        }
        if !pending.link.agent_owned && direction == VIEWER_DIALS_HOST {
            let _attached = self
                .attach_usb_bridge(&pending.link, client_net, &mut answer, &mut viewer_grant)
                .await;
        }
        self.invalidate_peer_cache(&target.daemon);
        // Check lockdown while holding viewed_screens so publication and lockdown are atomic.
        let locked_down = {
            let mut viewed = locked(&self.viewed_screens);
            if self.seat.store.is_locked_down() {
                true
            } else {
                viewed.push(pending.link.clone());
                false
            }
        };
        if locked_down {
            return self
                .rollback_pending_view(pending, seat_model::lockdown_active())
                .await;
        }
        if let Err(err) = self
            .recheck_screen_admission(None, pending.link.owner_client_device_id.as_deref())
            .await
        {
            locked(&self.viewed_screens).retain(|l| l.generation != pending.link.generation);
            return self.rollback_pending_view(pending, err).await;
        }
        let verify_err = {
            let mut viewed = locked(&self.viewed_screens);
            let present = viewed
                .iter()
                .any(|l| l.generation == pending.link.generation);
            let is_locked = self.seat.store.is_locked_down();
            if is_locked || !present {
                if present {
                    viewed.retain(|l| l.generation != pending.link.generation);
                }
                Some(if is_locked {
                    seat_model::lockdown_active()
                } else {
                    fail(
                        Code::DecisionDenied,
                        "SW_CLIENT_DEVICE_FORBIDDEN",
                        "screen session was torn down before publication completed",
                    )
                })
            } else {
                None
            }
        };
        if let Some(err) = verify_err {
            return self.rollback_pending_view(pending, err).await;
        }
        if let Err(err) = self.seat.store.clear_screen_cleanup(&pending.link) {
            locked(&self.viewed_screens).retain(|l| l.generation != pending.link.generation);
            return self.rollback_pending_view(pending, err).await;
        }
        pending.armed = false;
        Ok(json!({
            "session_id": session_id,
            "peer": target.daemon,
            "peer_label": peer_label,
            "answer": answer,
            "viewer_grant": viewer_grant,
            "message": format!("Screen sharing ready with {peer_label}"),
        }))
    }

    async fn rollback_pending_view(
        &self,
        mut pending: PendingView<'_>,
        err: EffectError,
    ) -> Result<Value, EffectError> {
        let saved = self
            .seat
            .store
            .record_cleanup(&pending.link, self.now_s(), None);
        self.enqueue_cleanup(pending.link.clone());
        let link = pending.link.clone();
        pending.armed = false;
        let _ = self
            .usb_bridges
            .remove_matching_and_wait(&link.session_id, &link.daemon, link.generation)
            .await;
        if let Err(error) = self.send_screen_stop(&link).await
            && error.reason.as_str() == seat_model::SW_SEAT_STORE
        {
            return Err(error);
        }
        let _ = saved?;
        Err(err)
    }
}
