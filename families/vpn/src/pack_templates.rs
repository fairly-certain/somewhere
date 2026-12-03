//! Context-scoped BP2 VPN pack observation (`vpn.packs.observe.v1`).
//!
//! Keeps Somewhere core 100% organisation-neutral: external BP2 packs declaring
//! `vpn_pack_role` supply split-tunnel rules, profile templates, and recommended
//! secret-binding names scoped strictly to the Context in which the pack is enrolled.
//! Hosts with no packs enrolled observe an empty list with zero errors.

use std::fmt;
use std::sync::Arc;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_compose::FamilyRegistrar as Composer;
use sw_kernel_types::{EffectCall, ViewUpdate};
use sw_verb::schema::{array, open};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, NoArguments, Plain, Ran, RepeatableRead, Verb, complete, declare};

use crate::failure::VpnFailure;
use crate::{ADAPTER, Family, RegisterError, VPN_VIEW, name};

/// Canonical capability name for observing Context-scoped BP2 VPN packs.
pub const PACKS_OBSERVE: &str = ObservePacks::NAME;

/// One domain rule supplied by an enrolled BP2 VPN pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnPackRuleSummary {
    pub domain: String,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// One VPN profile template supplied by an enrolled BP2 VPN pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnPackProfileSummary {
    pub id: String,
    pub label: String,
    pub driver: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mfa_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub otp_binding: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_binding: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<String>,
}

/// Non-secret status of one recommended secret binding declared by an enrolled BP2 VPN pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnPackBindingStatus {
    pub name: String,
    pub kind: String,
    pub purpose: String,
    /// True when the binding exists in the active Context's secret registry.
    pub configured: bool,
}

/// Wire-safe summary of one enrolled BP2 VPN pack in the active Context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnPackSummary {
    pub bundle: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<VpnPackRuleSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profiles: Vec<VpnPackProfileSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recommended_bindings: Vec<VpnPackBindingStatus>,
}

impl VpnPackSummary {
    /// Wraps this pack summary as a `sw://views/vpn` fold row keyed by `kind: "vpn_pack:<bundle>"`.
    #[must_use]
    pub fn to_view_row(&self) -> Value {
        json!({
            "kind": format!("vpn_pack:{}", self.bundle),
            "vpn_pack": self,
        })
    }
}

/// Composition-root seam supplying Context-scoped BP2 `vpn_pack_role` summaries.
pub trait VpnPackSource: Send + Sync + fmt::Debug {
    fn packs_for_context(&self, context: &str) -> Vec<VpnPackSummary>;
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct PacksObserved {
    pub(crate) context: String,
    #[schemars(schema_with = "array")]
    pub(crate) packs: Vec<VpnPackSummary>,
    #[schemars(schema_with = "array")]
    pub(crate) rows: Vec<Value>,
}

/// `vpn.packs.observe.v1`.
pub(crate) struct ObservePacks {
    pub(crate) family: Arc<Family>,
}

impl Verb for ObservePacks {
    const NAME: &'static str = "vpn.packs.observe.v1";
    type Input = NoArguments;
    type Output = PacksObserved;
    type Class = RepeatableRead;
    type Failure = VpnFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "List Context-scoped BP2 VPN packs, domain rules, templates, and binding status.",
            "Inspect enrolled VPN packs and see which recommended secret bindings are configured.",
        )
        .prerequisite(
            "none; returns an empty list when no VPN packs are enrolled",
            None,
        )
        .example(json!({}))
    }

    async fn run(
        &self,
        _input: NoArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<PacksObserved>, VpnFailure> {
        let context = call.context.as_str().to_owned();
        let mut packs = self
            .family
            .reach
            .pack_source
            .as_ref()
            .map_or_else(Vec::new, |src| src.packs_for_context(&context));
        if let Some(secrets) = self.family.reach.secrets.as_ref() {
            for pack in &mut packs {
                for rec in &mut pack.recommended_bindings {
                    rec.configured = secrets.binding_meta(&context, &rec.name).is_some();
                }
            }
        }
        let rows: Vec<Value> = packs.iter().map(VpnPackSummary::to_view_row).collect();
        let missing: usize = packs
            .iter()
            .flat_map(|p| &p.recommended_bindings)
            .filter(|b| !b.configured)
            .count();
        let summary = if packs.is_empty() {
            format!("no VPN packs enrolled in context {context}")
        } else {
            format!(
                "{} VPN pack(s) active in context {context} ({missing} recommended binding(s) missing)",
                packs.len()
            )
        };
        let native = json!({
            "context": context,
            "packs": packs.len(),
            "missing_bindings": missing,
        });
        Ok(Ran::new(
            PacksObserved {
                context,
                packs,
                rows,
            },
            native,
            summary,
        ))
    }
}

/// Registers `vpn.packs.observe.v1` and connects its row output into `sw://views/vpn`.
pub(crate) fn register_packs(
    composer: &mut Composer,
    family: &Arc<Family>,
) -> Result<(), RegisterError> {
    composer.capability(complete(
        declare(
            ObservePacks {
                family: family.clone(),
            },
            ADAPTER,
        )
        .options(|o| {
            o.timeout = SignedDuration::from_secs(15);
            o.publishes = vec![VPN_VIEW.into(), "operation".into()];
        }),
    )?);
    if composer.folds(VPN_VIEW) {
        composer.update(
            VPN_VIEW,
            ViewUpdate {
                capability: name(ObservePacks::NAME)?,
                rows: "/rows".into(),
                whole: false,
            },
        );
    }
    Ok(())
}
