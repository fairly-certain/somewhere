//! Context-scoped BP2 VPN pack observation (`vpn.packs.observe.v1`).
//! Pure summary types and [`VpnPackSource`] live in [`sw_vpn_types::pack_types`].

use std::sync::Arc;

use jiff::SignedDuration;
use serde::Serialize;
use serde_json::{Value, json};
use sw_compose::FamilyRegistrar as Composer;
use sw_kernel_types::{EffectCall, ViewUpdate};
use sw_verb::schema::{array, open};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, NoArguments, Plain, Ran, RepeatableRead, Verb, complete, declare};

use crate::failure::VpnFailure;
use crate::{ADAPTER, Family, RegisterError, VPN_VIEW, name};

pub use sw_vpn_types::pack_types::*;

/// Canonical capability name for observing Context-scoped BP2 VPN packs.
pub const PACKS_OBSERVE: &str = ObservePacks::NAME;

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
