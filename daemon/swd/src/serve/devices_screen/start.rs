//! Outgoing screen-sharing start flows: both self-targeted (`peer == "local"` / own daemon
//! ID / local hostname) and federated remote peers.

use serde_json::{Value, json};
use sw_federation::{Peer, PeerSeatAnswer};
use sw_kernel::{Code, EffectError};
use sw_transport::ScreenStartParams;

use super::super::devices::Coordinator;
use super::super::devices::sanitize::{
    self, DirectScreenOfferParams, HOST_DIALS_VIEWER, VIEWER_DIALS_HOST,
};
use super::super::devices::sanitize_self;
use super::super::devices::seat_authz::SeatAdmission;
use super::super::devices::{seat_iroh, seat_model};
use super::super::devices_agent::{
    HostedScreenLink, ScreenCapabilities, ScreenSpec, ViewedScreenLink, agent_screen_offer, fail,
    generate_session_id, locked, peer_display_name, select_enrolled_peer,
};
use super::PendingHostGuard;

/// Cancellation can drop the offer future or the rollback itself. Keep the original
/// identity until the view is registered or the peer has acknowledged its stop.
struct PendingView<'a> {
    coordinator: &'a Coordinator,
    link: ViewedScreenLink,
    armed: bool,
}

impl Drop for PendingView<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.coordinator.enqueue_cleanup(self.link.clone());
        }
    }
}

impl Coordinator {
    /// Whether `peer_query` targets this local host directly (`"local"`, this daemon's own ID,
    /// or this machine's short host name).
    pub(super) fn is_self_target(&self, peer_query: &str) -> bool {
        let trimmed = peer_query.trim();
        if trimmed.is_empty() {
            return false;
        }
        let own_daemon = self.own_daemon_id_str();
        let host_name = crate::config::short_host_name();
        trimmed.eq_ignore_ascii_case("local")
            || trimmed == own_daemon
            || (!host_name.is_empty() && trimmed.eq_ignore_ascii_case(&host_name))
    }

    pub(in super::super) async fn screen_start_impl(
        &self,
        params: ScreenStartParams,
    ) -> Result<Value, EffectError> {
        let spec = ScreenSpec::parse(&params)?;
        let seat = seat_model::normalize_seat(params.seat.as_deref())?;
        let viewer_iroh = params
            .viewer_iroh
            .as_ref()
            .map(seat_iroh::sanitize_iroh)
            .transpose()
            .map_err(|e| seat_model::args(e.message))?;
        let viewer_iroh = viewer_iroh.map(|i| serde_json::to_value(i).unwrap_or(Value::Null));
        if self.is_self_target(&params.peer) {
            return self
                .screen_start_self_impl(params, spec, &seat, viewer_iroh)
                .await;
        }
        // G2: a remote client device's session is relayed only with its own signed request,
        // which the target verifies against its own grants.
        let relayed_request = self.relayed_seat_request(&params)?;

        let _view_guard = self.screen_view_lock.lock().await;
        let agent_owned = spec.viewer_node_id.is_none();

        let remote_peers = self.federation.enrolled_remote_peers().await?;
        let target = select_enrolled_peer(remote_peers, &params.peer)?;

        // Cleanly stop only a prior *viewed* session owned by the same caller (or local owner).
        // A remote client device may never clobber the local desktop's or another device's view.
        let prior_viewed = { locked(&self.active_viewed_screen).clone() };
        if let Some(prev) = prior_viewed {
            if params.owner_client_device_id.is_some()
                && prev.owner_client_device_id != params.owner_client_device_id
            {
                return Err(fail(
                    Code::Failed,
                    "SW_DEVICE_SEAT_BUSY",
                    format!(
                        "screen sharing session ({}) is already active for another viewer",
                        prev.session_id
                    ),
                ));
            }
            if let Err(error) = self.stop_viewed_link(&prev).await
                && error.reason.as_str() == seat_model::SW_SEAT_STORE
            {
                return Err(error);
            }
            let mut guard = locked(&self.active_viewed_screen);
            if guard
                .as_ref()
                .is_some_and(|l| l.generation == prev.generation)
            {
                *guard = None;
            }
        }

        let peer_label = peer_display_name(&target);
        let session_id = generate_session_id("screen-");
        let (mut offer, binding_token, expires_at_unix_s) = self
            .prepare_screen_offer(&session_id, &target.daemon, &peer_label, &spec, &params)
            .await?;
        ScreenCapabilities::advertise(&mut offer);
        if let Some(obj) = offer.as_object_mut() {
            drop(obj.insert("seat".into(), json!(seat)));
            if let Some(request) = relayed_request {
                drop(obj.insert("seat_request".into(), request));
            }
            if let Some(iroh) = viewer_iroh {
                drop(obj.insert(seat_iroh::IROH_FIELD.into(), iroh));
            }
        }

        let link = ViewedScreenLink {
            daemon: target.daemon.clone(),
            node: target.node.clone(),
            session_id,
            owner_client_device_id: params.owner_client_device_id,
            agent_owned,
            generation: self.next_screen_generation(),
        };
        self.finish_remote_view(
            &target,
            link,
            spec.direction,
            &binding_token,
            expires_at_unix_s,
            self.federation
                .peer_seat_screen_offer(&target.daemon, offer),
        )
        .await
    }

    pub(super) async fn finish_remote_view(
        &self,
        target: &Peer,
        link: ViewedScreenLink,
        direction: &str,
        binding_token: &str,
        expires_at_unix_s: u64,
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
            self.seat.store.clear_screen_cleanup(&pending.link)?;
            Ok((answer, grant))
        }
        .await;
        let (answer, viewer_grant) = match exchange {
            Ok(pair) => pair,
            Err(err) => {
                self.enqueue_cleanup(pending.link.clone());
                pending.armed = false;
                if let Err(error) = self.send_screen_stop(&pending.link).await
                    && error.reason.as_str() == seat_model::SW_SEAT_STORE
                {
                    return Err(error);
                }
                return Err(err);
            }
        };

        self.invalidate_peer_cache(&target.daemon);
        *locked(&self.active_viewed_screen) = Some(pending.link.clone());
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

    /// Serves this local host's own screen directly to a client-pinned Seat v2 viewer (for
    /// example an enrolled iPad or Android device connecting to Mac's `swd` and requesting
    /// `peer = "local"`).
    async fn screen_start_self_impl(
        &self,
        params: ScreenStartParams,
        mut spec: ScreenSpec,
        seat: &str,
        viewer_iroh: Option<Value>,
    ) -> Result<Value, EffectError> {
        let Some(viewer_node_id) = spec.viewer_node_id.as_deref() else {
            return Err(fail(
                Code::Failed,
                "SW_INTENT_ARGUMENTS",
                "self-targeted screen sharing requires client-owned viewer_node_id and viewer_media_node_id",
            ));
        };
        let Some(viewer_media_node_id) = spec.viewer_media_node_id.as_deref() else {
            return Err(fail(
                Code::Failed,
                "SW_INTENT_ARGUMENTS",
                "self-targeted screen sharing requires client-owned viewer_media_node_id",
            ));
        };
        if spec.direction != VIEWER_DIALS_HOST {
            return Err(fail(
                Code::Failed,
                "SW_INTENT_ARGUMENTS",
                format!(
                    "self-targeted screen sharing requires direction {VIEWER_DIALS_HOST:?} (got {:?})",
                    spec.direction
                ),
            ));
        }

        // A remote controller device reaches this host's own seat only through its own signed
        // request and an active device grant here; the grant clamps its input.
        let admission = self.admit_self_target(&params, &spec, seat)?;
        if let Some(admission) = &admission
            && !admission.effective.input
        {
            spec.allow_input = false;
            spec.permissions = "view_only";
        }

        let own_ts_ips = self
            .federation
            .tailscale_status(false)
            .await
            .map(|s| s.addresses())
            .unwrap_or_default();
        let host_guard = self.screen_host_lock.clone().lock_owned().await;

        self.recheck_screen_admission(admission.as_ref(), params.owner_client_device_id.as_deref())
            .await?;
        self.restore_host_for_offer().await?;
        let existing = { locked(&self.active_hosted_screen).clone() };
        if let Some(prev) = existing {
            let can_replace = params.owner_client_device_id.is_none()
                || prev.owner_client_device_id == params.owner_client_device_id;
            if can_replace {
                self.confirm_host_stop(&prev.session_id).await?;
                self.forget_host(prev.generation)?;
            } else {
                self.reconcile_previous_host(&prev).await?;
            }
        }

        let own_daemon = self.own_daemon_id_str();
        let local_label = crate::config::short_host_name();
        let viewer_label = params
            .owner_client_device_id
            .as_deref()
            .map_or_else(|| local_label.clone(), |id| format!("client:{id}"));
        let session_id = generate_session_id("screen-");
        let now_unix_s = u64::try_from(self.clock.now().as_second()).unwrap_or(0);
        let (mut offer, binding_token) =
            sanitize::build_direct_screen_offer(&DirectScreenOfferParams {
                session_id: &session_id,
                viewer_node_id,
                viewer_media_node_id: Some(viewer_media_node_id),
                viewer_label: &viewer_label,
                source_mode: spec.source_mode,
                pin_scheme: spec.pin_scheme,
                direction: VIEWER_DIALS_HOST,
                permissions: spec.permissions,
                allow_input: spec.allow_input,
                max_fps: spec.max_fps,
                video_chroma: spec.video_chroma,
                pifs_capabilities: spec.pifs_capabilities,
                control_candidates: &[],
                media_candidates: &[],
                now_unix_s,
            });
        if let Some(admission) = &admission {
            super::super::devices::seat_authz::clamp_offer_capabilities(
                &mut offer,
                &admission.effective,
            );
        }
        ScreenCapabilities::advertise(&mut offer);
        if let (Some(iroh), Some(obj)) = (viewer_iroh, offer.as_object_mut()) {
            drop(obj.insert(seat_iroh::IROH_FIELD.into(), iroh));
        }
        let expires_at_unix_s = now_unix_s.saturating_add(sanitize::SCREEN_OFFER_TTL_SECS);

        self.recheck_screen_admission(admission.as_ref(), params.owner_client_device_id.as_deref())
            .await?;
        let seat = admission.as_ref().map(|a| a.grant.target_seat.clone());
        let allow_input = admission.as_ref().map(|a| a.effective.input);
        let mut pending = PendingHostGuard::new(
            self,
            host_guard,
            HostedScreenLink {
                daemon: own_daemon.clone(),
                node: params
                    .owner_client_device_id
                    .clone()
                    .unwrap_or_else(|| "local".to_owned()),
                session_id: session_id.clone(),
                viewer_node_id: viewer_node_id.to_owned(),
                owner_client_device_id: params.owner_client_device_id.clone(),
                controller_key_id: admission.and_then(|a| a.controller_key_id),
                generation: self.next_screen_generation(),
                pending: true,
                seat,
                allow_input,
            },
        )?;
        let mut answer = pending.accept(offer, &own_daemon).await?;
        // Remote clients must never receive loopback (127.0.0.1 / ::1) candidates.
        let allow_loopback = params.owner_client_device_id.is_none();
        let validated = sanitize_self::validate_self_screen_answer(
            &mut answer,
            &session_id,
            &local_label,
            &own_ts_ips,
            allow_loopback,
        )
        .and_then(|()| {
            sanitize::build_viewer_session_grant(
                &answer,
                &local_label,
                &binding_token,
                expires_at_unix_s,
            )
        });

        let viewer_grant = match validated {
            Ok(grant) => grant,
            Err(err) => {
                pending.rollback().await;
                return Err(err);
            }
        };
        pending.commit()?;

        Ok(json!({
            "session_id": session_id,
            "peer": own_daemon,
            "peer_label": local_label,
            "self_target": true,
            "answer": answer,
            "viewer_grant": viewer_grant,
            "message": format!("Screen sharing ready with {local_label}"),
        }))
    }

    /// The signed request a remote client device's relayed session carries, refused when
    /// absent, when it names another key than the device's own, or while this host is locked
    /// down. A local caller relays none and the target holds this daemon to its own grant.
    fn relayed_seat_request(
        &self,
        params: &ScreenStartParams,
    ) -> Result<Option<Value>, EffectError> {
        if params.owner_client_device_id.is_none() && params.controller_key_id.is_none() {
            return Ok(params
                .seat_request
                .as_ref()
                .and_then(|r| serde_json::to_value(r).ok()));
        }
        if self.seat.store.is_locked_down() {
            return Err(seat_model::lockdown_active());
        }
        let request = params.seat_request.as_ref().ok_or_else(|| {
            fail(
                Code::DecisionDenied,
                "SW_SEAT_REQUEST_REQUIRED",
                "a remote client device's session needs its signed seat_request",
            )
        })?;
        if request.claimed_key_id() != params.controller_key_id {
            return Err(fail(
                Code::DecisionDenied,
                "SW_SEAT_REQUEST_REQUIRED",
                "the seat_request is signed by another key than the client device's own",
            ));
        }
        serde_json::to_value(request)
            .map(Some)
            .map_err(|e| fail(Code::Failed, "SW_SEAT_REQUEST_INVALID", e.to_string()))
    }

    /// A remote client's self-target admission; `None` for the local socket's owner.
    fn admit_self_target(
        &self,
        params: &ScreenStartParams,
        spec: &ScreenSpec,
        seat: &str,
    ) -> Result<Option<SeatAdmission>, EffectError> {
        if params.owner_client_device_id.is_none() && params.controller_key_id.is_none() {
            return Ok(None);
        }
        let request = params.seat_request.as_ref().ok_or_else(|| {
            fail(
                Code::DecisionDenied,
                "SW_SEAT_REQUEST_REQUIRED",
                "a remote client device needs its signed seat_request to view this host",
            )
        })?;
        if params.controller_key_id.is_some()
            && request.claimed_key_id() != params.controller_key_id
        {
            return Err(fail(
                Code::DecisionDenied,
                "SW_SEAT_REQUEST_REQUIRED",
                "the seat_request is signed by another key than the client device's own",
            ));
        }
        self.admit_device_request(
            request,
            seat,
            spec.viewer_node_id.as_deref(),
            spec.viewer_media_node_id.as_deref(),
            params.permissions.as_deref(),
            true,
        )
        .map(Some)
    }

    /// The v2 offer, its `session_binding_token` and expiry: built here for a client-owned
    /// viewer, or prepared by the local agent when it owns the viewer identity.
    async fn prepare_screen_offer(
        &self,
        session_id: &str,
        peer_daemon_id: &str,
        peer_label: &str,
        spec: &ScreenSpec,
        params: &ScreenStartParams,
    ) -> Result<(Value, String, u64), EffectError> {
        let now_unix_s = u64::try_from(self.clock.now().as_second()).unwrap_or(0);
        if let Some(viewer_node_id) = spec.viewer_node_id.as_deref() {
            let (control, media) = if spec.direction == HOST_DIALS_VIEWER {
                let own = self.federation.tailscale_status(false).await;
                let own = own.map(|s| s.addresses()).unwrap_or_default();
                let (c, m) = (&params.control_candidates, &params.media_candidates);
                sanitize::sanitize_local_candidates(c, m, &own)?
            } else {
                (Vec::new(), Vec::new())
            };
            let (offer, token) = sanitize::build_direct_screen_offer(&DirectScreenOfferParams {
                session_id,
                viewer_node_id,
                viewer_media_node_id: spec.viewer_media_node_id.as_deref(),
                viewer_label: &crate::config::short_host_name(),
                source_mode: spec.source_mode,
                pin_scheme: spec.pin_scheme,
                direction: spec.direction,
                permissions: spec.permissions,
                allow_input: spec.allow_input,
                max_fps: spec.max_fps,
                video_chroma: spec.video_chroma,
                pifs_capabilities: spec.pifs_capabilities,
                control_candidates: &control,
                media_candidates: &media,
                now_unix_s,
            });
            let expires = now_unix_s.saturating_add(sanitize::SCREEN_OFFER_TTL_SECS);
            return Ok((offer, token, expires));
        }
        let mut prep_req = json!({
            "op": "prepare_screen_viewer",
            "session_id": session_id,
            "peer_daemon_id": peer_daemon_id,
            "peer_label": peer_label,
            "source_mode": spec.source_mode,
            "allow_input": spec.allow_input,
            "direction": spec.direction,
            "pin_scheme": spec.pin_scheme,
            "permissions": spec.permissions,
        });
        if let (Some(max_fps), Some(obj)) = (spec.max_fps, prep_req.as_object_mut()) {
            obj.insert("max_fps".to_owned(), json!(max_fps));
        }
        if let (Some(chroma), Some(obj)) = (spec.video_chroma, prep_req.as_object_mut()) {
            obj.insert("video_chroma".to_owned(), json!(chroma));
        }
        if let (Some(pifs_caps), Some(obj)) = (spec.pifs_capabilities, prep_req.as_object_mut()) {
            obj.insert("pifs_capabilities".to_owned(), json!(pifs_caps));
        }
        let prep = self.call_agent(&prep_req).await?;
        let parsed = agent_screen_offer(&prep).and_then(|prepared| {
            if prepared.0.get("session_id").and_then(Value::as_str) != Some(session_id) {
                return Err(fail(
                    Code::Failed,
                    "SW_DEVICE_SEAT_PROTOCOL",
                    "local agent prepared a different screen session".to_owned(),
                ));
            }
            Ok(prepared)
        });
        if parsed.is_err() {
            self.stop_agent_screen_best_effort(session_id).await;
        }
        parsed
    }
}
