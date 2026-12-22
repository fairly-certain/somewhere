//! Keeps VPN intent true between requests. Nothing else notices when the VPN engine restarts or a
//! laptop wakes, so without this a person returns to sharing that is on but dead, or to a tunnel
//! waiting for a code that is sitting in their password manager.
//!
//! It only ever restores what a person already asked for: sharing they turned on, and a tunnel that
//! was up. It never starts a VPN that was off, and it answers each code request at most once.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use sw_compute::{Clock, SecretKind, SecretReader};
use sw_family_vpn::{
    BridgeSyncOptions, GatewayPlacement, LiveProfileStatus, ProfileConnectRequest,
    VpnGatewayController as _, VpnProfileStore as _,
};

use crate::vpn_gateway::HostVpnGatewayController;
use crate::vpn_profiles::HostVpnProfileStore;

const TICK: Duration = Duration::from_secs(5);
const FIRST_RETRY: SignedDuration = SignedDuration::from_secs(15);
const LAST_RETRY: SignedDuration = SignedDuration::from_mins(5);
const CONTEXT: &str = "default";

#[derive(Debug)]
struct Watch {
    store: Arc<HostVpnProfileStore>,
    gateway: Arc<HostVpnGatewayController>,
    secrets: Option<Arc<dyn SecretReader>>,
    clock: Arc<dyn Clock>,
}

#[derive(Debug, Default)]
struct Memory {
    /// Profiles seen connected and not since stopped by a person or a failure.
    up: BTreeSet<String>,
    /// Code requests already answered.
    answered: BTreeSet<String>,
    sharing_retry: Option<(Timestamp, SignedDuration)>,
}

impl HostVpnGatewayController {
    /// The placement and address range of sharing that is on for this computer while the helper is
    /// answering but not running it, as after the helper restarts.
    async fn stopped_local_sharing(&self) -> Option<(GatewayPlacement, Option<String>)> {
        let state = self.load_state_strict().ok()?;
        let here = if cfg!(target_os = "macos") {
            GatewayPlacement::LocalMacos
        } else {
            GatewayPlacement::LocalLinux
        };
        if state.placement != here {
            return None;
        }
        let bridge = self
            .query_bridge("GET", "/v1/gateway", None, 2)
            .await
            .ok()?;
        (!bridge.running && bridge.auth_url.is_none())
            .then_some((state.placement, state.advertised_prefix))
    }
}

impl Memory {
    /// Notes `live` and says whether it is a tunnel that dropped and now waits for a code nobody has
    /// answered. A profile that never came up is a person's own attempt, answered by theirs.
    fn owes_an_answer(&mut self, live: &LiveProfileStatus) -> bool {
        match live.state.as_str() {
            "connected" => {
                self.up.insert(live.id.clone());
                false
            }
            "connecting" => false,
            "needs_code" => {
                self.up.contains(&live.id)
                    && !self.answered.contains(&live.attempt_id)
                    && sw_family_vpn::allows_automatic_code(live)
            }
            _ => {
                self.up.remove(&live.id);
                false
            }
        }
    }

    /// Whether to try restoring sharing now, spacing repeated tries further and further apart.
    fn sharing_is_due(&mut self, now: Timestamp) -> bool {
        let wait = match self.sharing_retry {
            Some((next, _)) if now < next => return false,
            Some((_, wait)) => (wait + wait).min(LAST_RETRY),
            None => FIRST_RETRY,
        };
        self.sharing_retry = Some((now + wait, wait));
        true
    }
}

/// Starts the keeper. It ends by itself once the daemon lets go of `store` or `gateway`.
pub(crate) fn start(
    store: &Arc<HostVpnProfileStore>,
    gateway: &Arc<HostVpnGatewayController>,
    secrets: Option<Arc<dyn SecretReader>>,
    clock: Arc<dyn Clock>,
) {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let (store, gateway) = (Arc::downgrade(store), Arc::downgrade(gateway));
    #[expect(
        clippy::disallowed_methods,
        reason = "background keeper that ends when the daemon drops the VPN state it watches"
    )]
    handle.spawn(async move {
        let mut memory = Memory::default();
        while let (Some(store), Some(gateway)) = (store.upgrade(), gateway.upgrade()) {
            let watch = Watch {
                store,
                gateway,
                secrets: secrets.clone(),
                clock: clock.clone(),
            };
            watch.tick(&mut memory).await;
            drop(watch);
            #[expect(
                clippy::disallowed_methods,
                reason = "the keeper watches for wakes and restarts on a real-time interval"
            )]
            tokio::time::sleep(TICK).await;
        }
    });
}

impl Watch {
    async fn tick(&self, memory: &mut Memory) {
        self.keep_tunnels(memory).await;
        self.keep_sharing(memory).await;
    }

    async fn keep_tunnels(&self, memory: &mut Memory) {
        for (id, live) in self.store.fetch_live_statuses().await {
            if !memory.owes_an_answer(&live) || self.store.is_connecting(&id).await {
                continue;
            }
            let Some(code) = self.fresh_code(&id).await else {
                continue;
            };
            memory.answered.insert(live.attempt_id.clone());
            let answer = ProfileConnectRequest {
                id: id.clone(),
                attempt_id: Some(live.attempt_id),
                code: Some(code),
                password_override: None,
            };
            match self.store.connect(answer).await {
                Ok(_) => tracing::info!(profile = %id, "signed a dropped VPN back in"),
                Err(error) => {
                    tracing::warn!(profile = %id, %error, "could not sign a dropped VPN back in");
                }
            }
        }
    }

    /// The profile's current one-time code, unless there is none to read or it was already sent.
    async fn fresh_code(&self, id: &str) -> Option<String> {
        let binding = self.store.poll_profile(id).await.ok()?.otp_binding?;
        let secret = self
            .secrets
            .as_ref()?
            .resolve_binding(CONTEXT, &binding, Some(SecretKind::Otp))
            .await
            .ok()?;
        let code = secret.bytes.as_str().ok()?.trim().to_owned();
        (!code.is_empty() && !self.store.code_was_used(id, &code)).then_some(code)
    }

    async fn keep_sharing(&self, memory: &mut Memory) {
        let Some((placement, synthetic_prefix)) = self.gateway.stopped_local_sharing().await else {
            memory.sharing_retry = None;
            return;
        };
        if !memory.sharing_is_due(self.clock.now()) {
            return;
        }
        match self.restore_sharing(placement, synthetic_prefix).await {
            Ok(true) => tracing::info!("restored VPN sharing after the VPN helper restarted"),
            Ok(false) => {}
            Err(error) => tracing::warn!(%error, "could not restore VPN sharing yet"),
        }
    }

    async fn restore_sharing(
        &self,
        placement: GatewayPlacement,
        synthetic_prefix: Option<String>,
    ) -> Result<bool, String> {
        let domains = self
            .store
            .list()
            .await?
            .into_iter()
            .filter(|p| p.enabled)
            .flat_map(|p| p.domains)
            .collect();
        // The helper keeps the node's Tailscale identity, so it comes back at the same address and
        // the tailnet's DNS needs no change.
        let bridge = self
            .gateway
            .sync_bridge_with_options(
                placement,
                BridgeSyncOptions {
                    domains,
                    synthetic_prefix,
                    ..BridgeSyncOptions::default()
                },
            )
            .await?;
        Ok(bridge.running)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn live(state: &str, attempt: &str) -> LiveProfileStatus {
        LiveProfileStatus {
            id: "work".into(),
            state: state.into(),
            attempt_id: attempt.into(),
            ..LiveProfileStatus::default()
        }
    }

    #[test]
    fn only_a_tunnel_that_was_up_is_signed_back_in_and_only_once() {
        let mut memory = Memory::default();
        assert!(
            !memory.owes_an_answer(&live("needs_code", "first")),
            "a person's own first attempt is theirs to answer"
        );
        memory.owes_an_answer(&live("connected", "first"));
        memory.owes_an_answer(&live("connecting", "second"));
        assert!(memory.owes_an_answer(&live("needs_code", "second")));
        memory.answered.insert("second".into());
        assert!(!memory.owes_an_answer(&live("needs_code", "second")));

        // Turned off, or refused by the server: it stays off until a person connects again.
        for ended in ["disconnected", "failed"] {
            memory.owes_an_answer(&live("connected", "third"));
            memory.owes_an_answer(&live(ended, ""));
            assert!(
                !memory.owes_an_answer(&live("needs_code", "fourth")),
                "{ended}"
            );
        }
    }

    #[test]
    fn a_browser_sign_in_is_never_answered_with_a_code() {
        let mut memory = Memory::default();
        memory.owes_an_answer(&live("connected", "a"));
        let mut asks = live("needs_code", "b");
        asks.challenge_url = "https://sso.corp.example/login".into();
        assert!(!memory.owes_an_answer(&asks));
    }

    #[test]
    fn restoring_sharing_backs_off_but_never_stops() {
        let mut memory = Memory::default();
        let start: Timestamp = "2026-12-22T12:00:00Z".parse().unwrap();
        let mut tries = Vec::new();
        for second in 0..1200 {
            if memory.sharing_is_due(start + SignedDuration::from_secs(second)) {
                tries.push(second);
            }
        }
        assert_eq!(tries, [0, 15, 45, 105, 225, 465, 765, 1065]);
    }
}
