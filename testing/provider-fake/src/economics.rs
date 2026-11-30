//! Economics, TTL ceiling, account-scope privacy, and eventual-consistency post-delete
//! simulation state for the deterministic fake provider.

use std::task::Poll;

use sha2::{Digest as _, Sha256};
use sw_compute::{
    Action, BillingModel, Economics, EconomicsSource, PriceTier, ProviderEconomics, ProviderError,
    Resource,
};
use sw_kernel_types::EffectFuture;

use crate::Fake;
use crate::calls::polled;

/// Simulated SDK-contract behaviour carried on the fake provider's state.
#[derive(Debug, Clone)]
pub(crate) struct SdkSim {
    pub(crate) billing_model: BillingModel,
    pub(crate) server_ttl_exempt: bool,
    /// Optional explicit override for `ProviderEconomics::account_scope`.
    /// When `None`, derives `sha256("fake:<instance_name>")`.
    pub(crate) account_scope_override: Option<Option<String>>,
    /// Most recent `ttl_seconds` accepted by `allocate`.
    pub(crate) last_ttl_seconds: Option<u64>,
    /// Number of inventory polls a deleted resource transiently remains listed before settling.
    pub(crate) post_delete_stale_reads: u32,
    /// Transiently lingering deleted resources with remaining stale poll count.
    pub(crate) stale_deleted: Vec<(Resource, u32)>,
}

impl Default for SdkSim {
    fn default() -> Self {
        Self {
            billing_model: BillingModel::Payg,
            server_ttl_exempt: false,
            account_scope_override: None,
            last_ttl_seconds: None,
            post_delete_stale_reads: 0,
            stale_deleted: Vec::new(),
        }
    }
}

impl SdkSim {
    pub(crate) fn record_deleted(&mut self, resource: Resource) {
        if self.post_delete_stale_reads > 0 {
            self.stale_deleted
                .push((resource, self.post_delete_stale_reads));
        }
    }

    /// Returns any transiently lingering deleted resources still visible on this read and
    /// decrements their remaining stale-poll counters.
    pub(crate) fn drain_stale_deleted(&mut self) -> Vec<Resource> {
        let mut visible = Vec::new();
        self.stale_deleted.retain_mut(|(resource, remaining)| {
            if *remaining > 0 {
                visible.push(resource.clone());
                *remaining -= 1;
            }
            *remaining > 0
        });
        visible
    }

    pub(crate) fn economics_for(&self, name: &str) -> ProviderEconomics {
        let account_scope = match &self.account_scope_override {
            Some(explicit) => explicit.clone(),
            None => Some(derive_fake_account_scope(name)),
        };
        let tiers = match self.billing_model {
            BillingModel::LocalFree => Vec::new(),
            BillingModel::IncludedPool | BillingModel::Payg => vec![PriceTier {
                size: "fake-small".into(),
                vcpu: 2,
                memory_mib: 2048,
                running_usd_per_hour: 0.05,
                stopped_usd_per_day: None,
                available: Some(true),
                unavailable_reason: None,
            }],
        };
        ProviderEconomics {
            currency: "USD".into(),
            billing_model: self.billing_model,
            source: EconomicsSource::ProviderDefault,
            as_of: None,
            observed_at: None,
            tiers,
            allowance: None,
            quotas: None,
            data_locality: None,
            notes: Some("deterministic fake provider economics".into()),
            account_scope,
            server_ttl_exempt: self.server_ttl_exempt,
        }
    }
}

pub(crate) fn derive_fake_account_scope(account_id: &str) -> String {
    Sha256::digest(format!("fake:{account_id}").as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub(crate) fn parse_billing_model(raw: &str) -> Option<BillingModel> {
    match raw {
        "local_free" => Some(BillingModel::LocalFree),
        "included_pool" => Some(BillingModel::IncludedPool),
        "payg" => Some(BillingModel::Payg),
        _ => None,
    }
}

impl Fake {
    /// Sets whether the fake declares itself exempt from server-side TTL caps.
    pub fn set_server_ttl_exempt(&self, exempt: bool) {
        self.lock().sim.server_ttl_exempt = exempt;
    }

    /// Sets the billing model reported by `economics.observe()`.
    pub fn set_billing_model(&self, model: BillingModel) {
        self.lock().sim.billing_model = model;
    }

    /// Overrides the `account_scope` reported by `economics.observe()`.
    pub fn set_account_scope(&self, scope: Option<String>) {
        self.lock().sim.account_scope_override = Some(scope);
    }

    /// Configures how many post-delete inventory reads transiently list a deleted resource
    /// before eventual consistency settles.
    pub fn set_post_delete_stale_reads(&self, polls: u32) {
        self.lock().sim.post_delete_stale_reads = polls;
    }

    /// Returns the most recent `ttl_seconds` accepted during allocation.
    pub fn last_ttl_seconds(&self) -> Option<u64> {
        self.lock().sim.last_ttl_seconds
    }
}

impl Economics for Fake {
    fn observe(&self) -> EffectFuture<'_, Result<ProviderEconomics, ProviderError>> {
        polled(
            self,
            Box::new(move |state| {
                state.sync();
                if let Err(refused) = state.credentials(Action::new("economics")) {
                    return Poll::Ready(Err(refused));
                }
                Poll::Ready(Ok(state.sim.economics_for(&state.name)))
            }),
        )
    }
}
