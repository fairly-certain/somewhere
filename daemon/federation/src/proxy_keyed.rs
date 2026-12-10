//! Finding an Intent this daemon carried by its key at its owner, without carrying anything
//! ([`sw_core::Catalogue::carried_at_owner`]): a caller whose carry was cut off before the
//! owner's answer arrived (its run halted, aborted or crashed) learns whether the owner
//! admitted it, and which Operation to cancel.

use serde_json::Value;
use sw_core::Daemon;
use sw_kernel::{Intent, Refusal};

use crate::Federation;
use crate::proxy::{RELAY_TIMEOUT, unanswered};

impl Federation {
    /// The Operation `owner` admitted for `intent`'s key under its parent, principal and
    /// Context, as the owner answers it; none when the owner answered that the key names
    /// none. A refusal when the owner could not be asked or another node answered.
    pub(crate) async fn find_carried_at_owner(
        &self,
        daemon: &Daemon,
        owner: &str,
        intent: &Intent,
    ) -> Result<Option<Value>, Refusal> {
        let capability = intent.capability.to_string();
        let (peer, address) = self.owner_peer(owner, &capability)?;
        let node = self
            .node()
            .map_err(|e| unanswered(owner, &capability, &e.message))?;
        let me = daemon.info().id.to_string();
        let parent = intent.parent.map(|p| p.to_string());
        let found = node
            .client
            .get_intent_in_context(
                &address,
                &me,
                intent.key.as_str(),
                parent.as_deref(),
                &intent.principal.to_string(),
                &intent.context,
                RELAY_TIMEOUT,
            )
            .await
            .map_err(|e| unanswered(owner, &capability, &e))?;
        match found {
            None => Ok(None),
            Some(found) if found.identity.node == peer.node => Ok(Some(found.body)),
            Some(found) => Err(unanswered(
                owner,
                &capability,
                &format!(
                    "it was answered by tailscale:{}, not the enrolled tailscale:{}",
                    found.identity.node, peer.node
                ),
            )),
        }
    }
}
