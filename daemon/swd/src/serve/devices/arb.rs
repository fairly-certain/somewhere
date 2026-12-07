//! Non-deadlocking atomic `A ↔ B` seat direction arbiter (ADR-004 §5, `W1-07b`).
//!
//! One short-lived synchronous [`std::sync::Mutex`] guards the single local seat link. Every
//! transition takes the lock, decides, and releases it before the caller does any RPC, so two
//! hosts racing `A → B` against `B → A` can never wait on each other. A simultaneous race is
//! settled by the canonical lexical tie-breaker; every later transition is fenced by
//! `(generation, session_id)`, so a losing or stale reservation never clobbers the winner.

use std::sync::{Mutex, MutexGuard, PoisonError};

use serde_json::{Value, json};
use sw_federation::{Peer, PeerSeatCaller};
use sw_kernel::{Code, EffectError};

use super::{Coordinator, sanitize};
use crate::serve::devices_agent::{call_local_agent, fail, peer_display_name};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SeatDirection {
    /// This host controls the peer.
    Outbound,
    /// The peer controls this host.
    Inbound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LinkPhase {
    Pending,
    Active,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SeatLink {
    pub(crate) peer_pair: (String, String),
    pub(crate) peer_daemon: String,
    pub(crate) peer_node: String,
    pub(crate) controller_daemon: String,
    pub(crate) direction: SeatDirection,
    pub(crate) phase: LinkPhase,
    pub(crate) generation: u64,
    pub(crate) session_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReverseControlConflict {
    pub active_controller: String,
    pub active_session_id: String,
    pub active_direction: SeatDirection,
}

impl ReverseControlConflict {
    fn of(link: &SeatLink) -> Self {
        Self {
            active_controller: link.controller_daemon.clone(),
            active_session_id: link.session_id.clone(),
            active_direction: link.direction,
        }
    }

    pub(crate) fn into_effect_error(self) -> EffectError {
        let dir = match self.active_direction {
            SeatDirection::Outbound => "outbound",
            SeatDirection::Inbound => "inbound",
        };
        fail(
            Code::LeaseHeld,
            "SW_DEVICE_REVERSE_CONTROL_ACTIVE",
            format!(
                "seat is already controlled by {} (session {}, {dir}); retry with switch_direction to take over",
                self.active_controller, self.active_session_id
            ),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OutboundReservation {
    pub(crate) generation: u64,
    pub(crate) session_id: String,
    /// The displaced local link: stop it (`ReleaseAll` + remote `stop_session`) before dialing.
    pub(crate) preempted_local: Option<SeatLink>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InboundReservation {
    pub(crate) generation: u64,
    pub(crate) session_id: String,
    /// The displaced local link (usually the losing pending `Outbound`; its `direction` says
    /// which teardown applies): `ReleaseAll` + `stop_session` before accepting the winner.
    pub(crate) preempted_outbound: Option<SeatLink>,
}

/// Sorted `(lower, higher)` daemon pair, identical on both hosts.
pub(crate) fn canonical_peer_pair(local_daemon: &str, remote_daemon: &str) -> (String, String) {
    if local_daemon <= remote_daemon {
        (local_daemon.to_owned(), remote_daemon.to_owned())
    } else {
        (remote_daemon.to_owned(), local_daemon.to_owned())
    }
}

/// The lexically lower daemon wins a simultaneous `A ↔ B` race on both hosts.
pub(crate) fn tie_breaker_winner<'a>(daemon_a: &'a str, daemon_b: &'a str) -> &'a str {
    if daemon_a <= daemon_b {
        daemon_a
    } else {
        daemon_b
    }
}

#[derive(Debug, Default)]
struct ArbState {
    link: Option<SeatLink>,
    last_generation: u64,
}

impl ArbState {
    fn next_generation(&mut self) -> u64 {
        self.last_generation = self.last_generation.saturating_add(1);
        self.last_generation
    }
}

#[derive(Debug, Default)]
pub(crate) struct DirectionArbiter {
    state: Mutex<ArbState>,
}

fn pending_link(
    local_daemon: &str,
    peer_daemon: &str,
    peer_node: &str,
    direction: SeatDirection,
    generation: u64,
    session_id: String,
) -> SeatLink {
    let controller = match direction {
        SeatDirection::Outbound => local_daemon,
        SeatDirection::Inbound => peer_daemon,
    };
    SeatLink {
        peer_pair: canonical_peer_pair(local_daemon, peer_daemon),
        peer_daemon: peer_daemon.to_owned(),
        peer_node: peer_node.to_owned(),
        controller_daemon: controller.to_owned(),
        direction,
        phase: LinkPhase::Pending,
        generation,
        session_id,
    }
}

impl DirectionArbiter {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Never held across an `.await`: every method takes and drops it synchronously.
    fn lock(&self) -> MutexGuard<'_, ArbState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Reserves a pending `Outbound` link to `peer_daemon`. Any `Inbound` link (this host is
    /// being controlled) conflicts unless `switch_direction`; an existing `Outbound` link is
    /// superseded and handed back for teardown.
    pub(crate) fn reserve_outbound(
        &self,
        local_daemon: &str,
        peer_daemon: &str,
        peer_node: &str,
        session_id: String,
        switch_direction: bool,
    ) -> Result<OutboundReservation, ReverseControlConflict> {
        let mut st = self.lock();
        if let Some(cur) = &st.link
            && cur.direction == SeatDirection::Inbound
            && !switch_direction
        {
            return Err(ReverseControlConflict::of(cur));
        }
        let generation = st.next_generation();
        let link = pending_link(
            local_daemon,
            peer_daemon,
            peer_node,
            SeatDirection::Outbound,
            generation,
            session_id.clone(),
        );
        let preempted_local = st.link.replace(link);
        Ok(OutboundReservation {
            generation,
            session_id,
            preempted_local,
        })
    }

    /// Reserves a pending `Inbound` link from `caller_daemon`, settling a simultaneous
    /// `A ↔ B` race by [`tie_breaker_winner`].
    pub(crate) fn reserve_inbound(
        &self,
        local_daemon: &str,
        caller_daemon: &str,
        caller_node: &str,
        session_id: String,
        switch_direction: bool,
    ) -> Result<InboundReservation, ReverseControlConflict> {
        let mut st = self.lock();
        if let Some(cur) = &st.link {
            let same_caller = cur.peer_daemon == caller_daemon;
            let same_owner = same_caller && cur.peer_node == caller_node;
            let admit = match cur.direction {
                SeatDirection::Inbound if same_owner && cur.session_id == session_id => {
                    // Idempotent retry of the same offer.
                    return Ok(InboundReservation {
                        generation: cur.generation,
                        session_id,
                        preempted_outbound: None,
                    });
                }
                // The current controller supersedes its own earlier session.
                SeatDirection::Inbound if same_owner => true,
                SeatDirection::Outbound if same_caller => match cur.phase {
                    LinkPhase::Pending => {
                        switch_direction
                            || tie_breaker_winner(local_daemon, caller_daemon) == caller_daemon
                    }
                    LinkPhase::Active => switch_direction,
                },
                _ => switch_direction,
            };
            if !admit {
                return Err(ReverseControlConflict::of(cur));
            }
        }
        let generation = st.next_generation();
        let link = pending_link(
            local_daemon,
            caller_daemon,
            caller_node,
            SeatDirection::Inbound,
            generation,
            session_id.clone(),
        );
        let preempted_outbound = st.link.replace(link);
        Ok(InboundReservation {
            generation,
            session_id,
            preempted_outbound,
        })
    }

    fn matches(link: &SeatLink, generation: u64, session_id: &str) -> bool {
        link.generation == generation && link.session_id == session_id
    }

    /// `Pending → Active`, only while the link still carries this `(generation, session_id)`.
    /// Returns `false` when the reservation was preempted or superseded.
    pub(crate) fn commit(&self, generation: u64, session_id: &str) -> bool {
        let mut st = self.lock();
        match st.link.as_mut() {
            Some(link) if Self::matches(link, generation, session_id) => {
                link.phase = LinkPhase::Active;
                true
            }
            _ => false,
        }
    }

    /// Clears the link only while it still carries this `(generation, session_id)`, so a
    /// failed or losing reservation never clobbers the winning session.
    pub(crate) fn rollback_pending(&self, generation: u64, session_id: &str) -> bool {
        let mut st = self.lock();
        if st
            .link
            .as_ref()
            .is_some_and(|link| Self::matches(link, generation, session_id))
        {
            st.link = None;
            true
        } else {
            false
        }
    }

    /// Accepts a remote `stop` only from the current inbound controller for its own session.
    /// A delayed stop naming a losing or superseded session is refused and changes nothing.
    pub(crate) fn validate_and_clear_inbound_stop(
        &self,
        caller_daemon: &str,
        caller_node: &str,
        session_id: &str,
    ) -> Result<SeatLink, EffectError> {
        let mut st = self.lock();
        let owned = st.link.as_ref().is_some_and(|link| {
            link.direction == SeatDirection::Inbound
                && link.peer_daemon == caller_daemon
                && link.peer_node == caller_node
                && link.session_id == session_id
        });
        match st.link.take_if(|_| owned) {
            Some(link) => Ok(link),
            None => Err(fail(
                Code::DecisionDenied,
                "SW_DEVICE_STOP_FORBIDDEN",
                format!(
                    "{caller_daemon} may not stop session {session_id}: it is not the active inbound controller of that session"
                ),
            )),
        }
    }

    pub(crate) fn clear_if_session(&self, session_id: &str) -> Option<SeatLink> {
        self.lock()
            .link
            .take_if(|link| link.session_id == session_id)
    }

    pub(crate) fn snapshot(&self) -> Option<SeatLink> {
        self.lock().link.clone()
    }

    /// The refusal for a reservation that lost its link while its RPC was in flight, naming
    /// the link that displaced it.
    pub(crate) fn superseded_error(&self, session_id: &str) -> EffectError {
        match self.snapshot() {
            Some(link) => ReverseControlConflict::of(&link).into_effect_error(),
            None => fail(
                Code::LeaseHeld,
                "SW_DEVICE_REVERSE_CONTROL_ACTIVE",
                format!("seat session {session_id} was superseded before it committed"),
            ),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Coordinator wiring: the KVM offer flows that drive the arbiter around agent and peer RPCs
// ---------------------------------------------------------------------------------------------

/// Best-effort `stop_session` on the local agent, which releases every held key (`ReleaseAll`).
pub(super) async fn stop_local_session(session_id: &str) {
    let _ = call_local_agent(&json!({ "op": "stop_session", "session_id": session_id })).await;
}

impl Coordinator {
    /// Inbound KVM offer: reserve the seat before any agent I/O, tear down a displaced link,
    /// then accept on the local agent and commit only while the reservation still holds.
    pub(super) async fn accept_kvm_offer(
        &self,
        caller: PeerSeatCaller,
        offer: Value,
        modifier_policy: String,
        switch_direction: bool,
    ) -> Result<Value, EffectError> {
        if !self.is_authorized_caller(&caller) {
            let label = peer_display_name(&caller.peer);
            return Err(fail(
                Code::DecisionDenied,
                "SW_DEVICE_GRANT_REQUIRED",
                format!(
                    "peer {label} ({}) is not under the same Tailscale login and has no explicit input-control grant in {}",
                    caller.peer.daemon,
                    self.grants_path.display()
                ),
            ));
        }
        let session_id = offer
            .get("session_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                fail(
                    Code::Failed,
                    "SW_INTENT_ARGUMENTS",
                    "offer is missing non-empty session_id",
                )
            })?
            .to_owned();
        let own_id = self.own_daemon_id_str();
        let res = self
            .arbiter
            .reserve_inbound(
                &own_id,
                &caller.peer.daemon,
                &caller.peer.node,
                session_id.clone(),
                switch_direction,
            )
            .map_err(ReverseControlConflict::into_effect_error)?;
        if let Some(prev) = &res.preempted_outbound {
            stop_local_session(&prev.session_id).await;
        }
        let resp = match call_local_agent(&json!({
            "op": "accept_offer",
            "offer": offer,
            "peer_daemon_id": caller.peer.daemon,
            "modifier_policy": modifier_policy,
        }))
        .await
        {
            Ok(resp) => resp,
            Err(err) => {
                self.arbiter.rollback_pending(res.generation, &session_id);
                return Err(err);
            }
        };
        let answer = resp.get("answer").cloned().unwrap_or(resp);
        if answer.get("readiness").and_then(Value::as_str) != Some("ready") {
            self.arbiter.rollback_pending(res.generation, &session_id);
            return Ok(answer);
        }
        if !self.arbiter.commit(res.generation, &session_id) {
            stop_local_session(&session_id).await;
            return Err(self.arbiter.superseded_error(&session_id));
        }
        Ok(answer)
    }

    /// Undoes an outbound reservation that failed: stops the session on the peer (when it
    /// was offered) and locally, and clears the reservation only while it is still ours.
    pub(super) async fn abort_outbound(
        &self,
        remote: Option<&str>,
        session_id: &str,
        generation: u64,
    ) {
        if let Some(daemon) = remote {
            let _ = self
                .federation
                .peer_seat_stop(daemon, Some(session_id))
                .await;
        }
        stop_local_session(session_id).await;
        self.arbiter.rollback_pending(generation, session_id);
    }

    /// Prepares the sender, relays the offer and commits the sanitized answer locally.
    pub(super) async fn offer_and_commit(
        &self,
        target: &Peer,
        req: Value,
        modifier_policy: &str,
        switch_direction: bool,
    ) -> Result<Value, (bool, EffectError)> {
        let prep = call_local_agent(&req).await.map_err(|e| (false, e))?;
        let offer = prep.get("offer").cloned().ok_or_else(|| {
            let msg = "local plugged-in-agent did not return an offer";
            (false, fail(Code::Failed, "SW_DEVICE_SEAT_PROTOCOL", msg))
        })?;
        let peer_answer = self
            .federation
            .peer_seat_offer_with_switch(&target.daemon, offer, modifier_policy, switch_direction)
            .await
            .map_err(|e| (false, e))?;
        let more = self.federation.peer_tailscale_ips(target).await;
        let verified_ts_ips = sanitize::merge_ips(Some(peer_answer.remote_ip), more);
        let mut answer = peer_answer.answer;
        sanitize::sanitize_kvm_candidates(&mut answer, target, &verified_ts_ips)
            .map_err(|e| (true, e))?;
        let session_id = req.get("session_id").cloned().unwrap_or(Value::Null);
        call_local_agent(&json!({
            "op": "commit_sender",
            "session_id": session_id,
            "answer": answer,
        }))
        .await
        .map_err(|e| (true, e))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use tokio::sync::Barrier;
    use tokio::task::JoinSet;

    use super::*;

    #[derive(Debug, Default)]
    struct Host {
        name: String,
        node: String,
        arb: DirectionArbiter,
        teardown: Mutex<Vec<String>>,
    }

    impl Host {
        fn new(name: &str) -> Arc<Self> {
            Arc::new(Self {
                name: name.to_owned(),
                node: format!("node_{name}"),
                ..Self::default()
            })
        }

        /// What the caller does with a displaced link: release the seat and stop the session.
        fn tear_down(&self, link: &SeatLink) {
            let mut log = self.teardown.lock().unwrap();
            log.push("ReleaseAll".to_owned());
            log.push(format!("stop_session:{}", link.session_id));
        }

        fn log(&self) -> Vec<String> {
            self.teardown.lock().unwrap().clone()
        }
    }

    /// One host's `start` flow: reserve locally, wait for the peer to do the same, then send
    /// the offer (a direct call standing in for the federation RPC, made with no lock held).
    async fn start_control(
        me: Arc<Host>,
        peer: Arc<Host>,
        sid: String,
        barrier: Arc<Barrier>,
    ) -> bool {
        let res = me
            .arb
            .reserve_outbound(&me.name, &peer.name, &peer.node, sid.clone(), false)
            .unwrap();
        assert!(res.preempted_local.is_none());
        barrier.wait().await;
        tokio::task::yield_now().await;
        match peer
            .arb
            .reserve_inbound(&peer.name, &me.name, &me.node, sid.clone(), false)
        {
            Ok(inb) => {
                if let Some(lost) = &inb.preempted_outbound {
                    peer.tear_down(lost);
                }
                assert!(peer.arb.commit(inb.generation, &sid));
                me.arb.commit(res.generation, &sid)
            }
            Err(conflict) => {
                let err = conflict.into_effect_error();
                assert_eq!(err.code, Code::LeaseHeld);
                if me.arb.rollback_pending(res.generation, &sid) {
                    me.tear_down(&pending_link(
                        &me.name,
                        &peer.name,
                        &peer.node,
                        SeatDirection::Outbound,
                        res.generation,
                        sid,
                    ));
                }
                false
            }
        }
    }

    async fn race_once(first: &str, second: &str, iteration: usize) {
        let a = Host::new(first);
        let b = Host::new(second);
        let sid_a = format!("kvm_{first}_{iteration}");
        let sid_b = format!("kvm_{second}_{iteration}");
        let barrier = Arc::new(Barrier::new(2));
        let mut set = JoinSet::new();
        set.spawn(start_control(
            a.clone(),
            b.clone(),
            sid_a.clone(),
            barrier.clone(),
        ));
        set.spawn(start_control(b.clone(), a.clone(), sid_b.clone(), barrier));
        let outcomes: Vec<bool> = set.join_all().await;
        assert_eq!(
            outcomes.iter().filter(|won| **won).count(),
            1,
            "exactly one controller"
        );

        let winner_name = tie_breaker_winner(first, second);
        let (winner, loser, win_sid, lose_sid) = if winner_name == first {
            (&a, &b, &sid_a, &sid_b)
        } else {
            (&b, &a, &sid_b, &sid_a)
        };
        let w = winner.arb.snapshot().unwrap();
        assert_eq!(
            (w.direction, w.phase),
            (SeatDirection::Outbound, LinkPhase::Active)
        );
        assert_eq!(&w.session_id, win_sid);
        let l = loser.arb.snapshot().unwrap();
        assert_eq!(
            (l.direction, l.phase),
            (SeatDirection::Inbound, LinkPhase::Active)
        );
        assert_eq!(
            (&l.session_id, l.controller_daemon.as_str()),
            (win_sid, winner_name)
        );
        assert_eq!(l.peer_pair, w.peer_pair);

        assert!(winner.log().is_empty());
        assert_eq!(
            loser.log(),
            vec!["ReleaseAll".to_owned(), format!("stop_session:{lose_sid}")]
        );

        // The loser's delayed stop for its own losing session reaches the winner late.
        let err = winner
            .arb
            .validate_and_clear_inbound_stop(&loser.name, &loser.node, lose_sid)
            .unwrap_err();
        assert_eq!(err.code, Code::DecisionDenied);
        assert!(format!("{:?}", err.reason).contains("SW_DEVICE_STOP_FORBIDDEN"));
        assert_eq!(winner.arb.snapshot().unwrap(), w);
        let err = loser
            .arb
            .validate_and_clear_inbound_stop(&loser.name, &loser.node, lose_sid)
            .unwrap_err();
        assert_eq!(err.code, Code::DecisionDenied);
        assert_eq!(loser.arb.snapshot().unwrap(), l);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn simultaneous_a_b_race_has_one_lexical_winner_and_no_deadlock() {
        for i in 0..24 {
            race_once("dmn_a", "dmn_b", i).await;
            race_once("dmn_b", "dmn_a", i).await;
        }
    }

    fn active(local: &Host, peer: &Host, sid: &str) {
        let out = local
            .arb
            .reserve_outbound(&local.name, &peer.name, &peer.node, sid.to_owned(), false)
            .unwrap();
        let inb = peer
            .arb
            .reserve_inbound(&peer.name, &local.name, &local.node, sid.to_owned(), false)
            .unwrap();
        assert!(peer.arb.commit(inb.generation, sid));
        assert!(local.arb.commit(out.generation, sid));
    }

    #[test]
    fn steady_state_reverse_control_needs_switch_direction() {
        let a = Host::new("dmn_a");
        let b = Host::new("dmn_b");
        active(&a, &b, "kvm_ab");

        // B tries to take control of A without switch_direction: refused at B, naming A.
        let conflict = b
            .arb
            .reserve_outbound("dmn_b", "dmn_a", "node_dmn_a", "kvm_ba".into(), false)
            .unwrap_err();
        assert_eq!(conflict.active_controller, "dmn_a");
        assert_eq!(conflict.active_session_id, "kvm_ab");
        assert_eq!(conflict.active_direction, SeatDirection::Inbound);
        let err = conflict.into_effect_error();
        assert_eq!(err.code, Code::LeaseHeld);
        assert!(format!("{:?}", err.reason).contains("SW_DEVICE_REVERSE_CONTROL_ACTIVE"));
        assert!(err.message.contains("dmn_a") && err.message.contains("kvm_ab"));

        // A refuses a reverse offer from B too (A wins lexically, but A is Active anyway).
        let conflict = a
            .arb
            .reserve_inbound("dmn_a", "dmn_b", "node_dmn_b", "kvm_ba".into(), false)
            .unwrap_err();
        assert_eq!(
            (
                conflict.active_controller.as_str(),
                conflict.active_session_id.as_str()
            ),
            ("dmn_a", "kvm_ab")
        );
        assert_eq!(a.arb.snapshot().unwrap().phase, LinkPhase::Active);

        // With switch_direction both sides tear down the old direction and commit the new one.
        let out = b
            .arb
            .reserve_outbound("dmn_b", "dmn_a", "node_dmn_a", "kvm_ba".into(), true)
            .unwrap();
        b.tear_down(out.preempted_local.as_ref().unwrap());
        let inb = a
            .arb
            .reserve_inbound("dmn_a", "dmn_b", "node_dmn_b", "kvm_ba".into(), true)
            .unwrap();
        let old = inb.preempted_outbound.unwrap();
        assert_eq!(
            (old.direction, old.session_id.as_str()),
            (SeatDirection::Outbound, "kvm_ab")
        );
        a.tear_down(&old);
        assert!(a.arb.commit(inb.generation, "kvm_ba"));
        assert!(b.arb.commit(out.generation, "kvm_ba"));
        assert_eq!(a.log(), vec!["ReleaseAll", "stop_session:kvm_ab"]);
        assert_eq!(b.log(), vec!["ReleaseAll", "stop_session:kvm_ab"]);
        let now_a = a.arb.snapshot().unwrap();
        assert_eq!(
            (now_a.direction, now_a.controller_daemon.as_str()),
            (SeatDirection::Inbound, "dmn_b")
        );

        // The old controller's late stop for kvm_ab is refused at B.
        assert!(
            b.arb
                .validate_and_clear_inbound_stop("dmn_a", "node_dmn_a", "kvm_ab")
                .is_err()
        );
        // B's own stop for the live session clears it at A.
        let cleared = a
            .arb
            .validate_and_clear_inbound_stop("dmn_b", "node_dmn_b", "kvm_ba")
            .unwrap();
        assert_eq!(cleared.session_id, "kvm_ba");
        assert!(a.arb.snapshot().is_none());
    }

    #[test]
    fn fencing_retry_and_other_peer_rules() {
        let arb = DirectionArbiter::new();
        let r1 = arb
            .reserve_outbound("dmn_a", "dmn_b", "nb", "s1".into(), false)
            .unwrap();
        // A second outbound supersedes the first; the first can no longer commit or roll back.
        let r2 = arb
            .reserve_outbound("dmn_a", "dmn_c", "nc", "s2".into(), false)
            .unwrap();
        assert_eq!(r2.preempted_local.unwrap().session_id, "s1");
        assert!(!arb.commit(r1.generation, "s1"));
        assert!(!arb.rollback_pending(r1.generation, "s1"));
        assert!(!arb.commit(r2.generation, "s1"));
        assert!(arb.commit(r2.generation, "s2"));
        assert!(arb.rollback_pending(r2.generation, "s2"));
        assert!(arb.snapshot().is_none());

        // Idempotent inbound retry keeps the same generation.
        let i1 = arb
            .reserve_inbound("dmn_a", "dmn_b", "nb", "s3".into(), false)
            .unwrap();
        let i2 = arb
            .reserve_inbound("dmn_a", "dmn_b", "nb", "s3".into(), false)
            .unwrap();
        assert_eq!(i1.generation, i2.generation);
        assert!(i2.preempted_outbound.is_none());
        // A different peer is refused without switch_direction, admitted with it.
        let c = arb
            .reserve_inbound("dmn_a", "dmn_c", "nc", "s4".into(), false)
            .unwrap_err();
        assert_eq!(
            (c.active_controller.as_str(), c.active_session_id.as_str()),
            ("dmn_b", "s3")
        );
        // A different node claiming the same daemon cannot stop it.
        assert!(
            arb.validate_and_clear_inbound_stop("dmn_b", "evil", "s3")
                .is_err()
        );
        let i3 = arb
            .reserve_inbound("dmn_a", "dmn_c", "nc", "s4".into(), true)
            .unwrap();
        assert_eq!(i3.preempted_outbound.unwrap().session_id, "s3");
        assert!(arb.clear_if_session("s3").is_none());
        assert_eq!(
            arb.clear_if_session("s4").unwrap().generation,
            i3.generation
        );

        let err = arb.superseded_error("s1");
        assert_eq!(err.code, Code::LeaseHeld);
        assert!(err.message.contains("s1"));
        assert_eq!(tie_breaker_winner("dmn_b", "dmn_a"), "dmn_a");
        assert_eq!(
            canonical_peer_pair("dmn_b", "dmn_a"),
            ("dmn_a".to_owned(), "dmn_b".to_owned())
        );
    }
}
