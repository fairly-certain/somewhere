//! Composition-root bridge from Context-enrolled BP2 [`sw_bundle::vpn_pack_role::VpnPackRole`]
//! manifests to [`sw_family_vpn::VpnPackSource`].

use std::collections::{BTreeMap, BTreeSet};

use sw_bundle::vpn_pack_role::VpnPackRole;
use sw_extensions::Roles;
use sw_family_vpn::{
    VpnPackBindingStatus, VpnPackProfileSummary, VpnPackRuleSummary, VpnPackSource, VpnPackSummary,
};

use crate::config::Config;

/// Context-scoped view over installed BP2 `vpn_pack_role` packs.
///
/// Strict Context isolation:
/// - A non-default Context (`ctx != "default"`) sees ONLY bundles explicitly enrolled in
///   `config.contexts[ctx].bundles`.
/// - The `"default"` Context sees bundles not exclusively bound to a named Context (plus any
///   bundle explicitly enrolled at host level).
#[derive(Debug, Clone)]
pub(crate) struct HostVpnPackSource {
    roles: Roles,
    context_bundles: BTreeMap<String, BTreeSet<String>>,
    named_only_bundles: BTreeSet<String>,
}

impl HostVpnPackSource {
    #[must_use]
    pub(crate) fn new(roles: Roles, config: &Config) -> Self {
        let mut context_bundles: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut named_only_bundles = BTreeSet::new();
        for (ctx_name, ctx_cfg) in &config.contexts {
            let ids: BTreeSet<String> = ctx_cfg.bundles.keys().cloned().collect();
            if ctx_name != "default" {
                for id in &ids {
                    if !config.bundles.contains_key(id) {
                        named_only_bundles.insert(id.clone());
                    }
                }
            }
            context_bundles.insert(ctx_name.clone(), ids);
        }
        Self {
            roles,
            context_bundles,
            named_only_bundles,
        }
    }

    fn allowed_in(&self, context: &str, bundle_id: &str) -> bool {
        if context == "default" || context.is_empty() {
            return !self.named_only_bundles.contains(bundle_id);
        }
        self.context_bundles
            .get(context)
            .is_some_and(|allowed| allowed.contains(bundle_id))
    }
}

fn to_summary(role: VpnPackRole) -> VpnPackSummary {
    VpnPackSummary {
        bundle: role.bundle,
        rules: role
            .rules
            .into_iter()
            .map(|r| VpnPackRuleSummary {
                domain: r.domain,
                action: r.action.as_str().to_owned(),
                reason: r.reason,
            })
            .collect(),
        profiles: role
            .profiles
            .into_iter()
            .map(|p| VpnPackProfileSummary {
                id: p.id,
                label: p.label,
                driver: p.driver,
                routing_mode: p.routing_mode,
                mfa_mode: p.mfa_mode,
                otp_binding: p.otp_binding,
                password_binding: p.password_binding,
                domains: p.domains,
                routes: p.routes,
            })
            .collect(),
        recommended_bindings: role
            .recommended_bindings
            .into_iter()
            .map(|b| VpnPackBindingStatus {
                name: b.name,
                kind: b.kind,
                purpose: b.purpose,
                configured: false,
            })
            .collect(),
    }
}

impl VpnPackSource for HostVpnPackSource {
    fn packs_for_context(&self, context: &str) -> Vec<VpnPackSummary> {
        self.roles
            .vpn_packs()
            .into_iter()
            .filter(|role| self.allowed_in(context, &role.bundle))
            .map(to_summary)
            .collect()
    }
}
