//! The canonical, exhaustive registry of bundle role kinds the extension host reads from a
//! manifest (bundle-role-call-resilience-plan.md, Phase 7).
//!
//! [`RoleKind`] names every `*_role` manifest member the host registers, and
//! [`REGISTERED_ROLE_KINDS`] lists their manifest keys as plain string literals so both Rust
//! tests (`sw-conform`'s matrix parity test) and the `checks` lane's Go structural guard read
//! one list. [`RoleKind::declared_by`] matches exhaustively on the kind, and
//! [`crate::manifest::Manifest`] counts a bundle as declaring a role only through it, so a new
//! role kind cannot reach the host without a [`RoleKind`] variant, a
//! [`REGISTERED_ROLE_KINDS`] entry and, through the parity test, a conformance matrix entry.

use crate::manifest::Manifest;

/// The manifest keys of every role kind the extension host registers, in [`RoleKind::ALL`]
/// order. Keep one string literal per line: the `checks` lane's structural guard parses it.
pub const REGISTERED_ROLE_KINDS: &[&str] = &[
    "ticket_role",
    "code_role",
    "registry_role",
    "ingress_role",
    "network_role",
    "vpn_pack_role",
];

/// One bundle role kind the extension host registers from a manifest member.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RoleKind {
    /// `ticket_role`: a [`sw_bundle::RoleSession`] behind `DynTicketSource`.
    Ticket,
    /// `code_role`: a [`sw_bundle::RoleSession`] behind `DynCodeHost`.
    Code,
    /// `registry_role`: a [`sw_bundle::RoleSession`] behind `DynArtifactRegistry`.
    Registry,
    /// `ingress_role`: a [`sw_bundle::RoleSession`] behind `DynIngressProvider`.
    Ingress,
    /// `network_role`: validated by [`crate::network`]; its process serves through the
    /// module host's `invoke`.
    Network,
    /// `vpn_pack_role`: declarative manifest data with no process call surface.
    VpnPack,
}

impl RoleKind {
    /// Every registered role kind, in [`REGISTERED_ROLE_KINDS`] order.
    pub const ALL: [RoleKind; 6] = [
        RoleKind::Ticket,
        RoleKind::Code,
        RoleKind::Registry,
        RoleKind::Ingress,
        RoleKind::Network,
        RoleKind::VpnPack,
    ];

    /// The manifest member that declares this role kind.
    pub const fn manifest_key(self) -> &'static str {
        match self {
            RoleKind::Ticket => "ticket_role",
            RoleKind::Code => "code_role",
            RoleKind::Registry => "registry_role",
            RoleKind::Ingress => "ingress_role",
            RoleKind::Network => "network_role",
            RoleKind::VpnPack => "vpn_pack_role",
        }
    }

    /// Whether this role kind's calls reach a bundle process (every kind but the
    /// declarative `vpn_pack_role`).
    pub const fn has_process_surface(self) -> bool {
        !matches!(self, RoleKind::VpnPack)
    }

    /// Whether `manifest` declares this role kind.
    pub fn declared_by(self, manifest: &Manifest) -> bool {
        match self {
            RoleKind::Ticket => manifest.ticket_role().is_some(),
            RoleKind::Code => manifest.code_role().is_some(),
            RoleKind::Registry => manifest.registry_role().is_some(),
            RoleKind::Ingress => manifest.ingress_role().is_some(),
            RoleKind::Network => manifest.manifest.network_role.is_some(),
            RoleKind::VpnPack => manifest.vpn_pack_role().is_some(),
        }
    }

    /// Every role kind `manifest` declares.
    pub fn declared_in(manifest: &Manifest) -> Vec<RoleKind> {
        RoleKind::ALL
            .into_iter()
            .filter(|kind| kind.declared_by(manifest))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::{Value, json};

    use super::*;

    fn schemas() -> (String, BTreeMap<String, Value>) {
        let schema = json!({"type": "object"});
        let digest = sw_digest::digest::<sw_digest::Schema>(&schema.to_string())
            .expect("schema digest")
            .to_string();
        (digest.clone(), BTreeMap::from([(digest, schema)]))
    }

    fn member(kind: RoleKind) -> (Value, &'static str) {
        match kind {
            RoleKind::Ticket => (
                json!({"kind": "fx-tickets", "verbs": ["read", "resolve"], "class": "evidence_only"}),
                "multi_role",
            ),
            RoleKind::Code => (
                json!({"kind": "fx-git", "verbs": ["resolve"], "class": "evidence_only"}),
                "multi_role",
            ),
            RoleKind::Registry => (
                json!({"kind": "fx-registry", "verbs": ["resolve"], "class": "evidence_only"}),
                "multi_role",
            ),
            RoleKind::Ingress => (
                json!({"kind": "fx-ingress", "verbs": ["inspect"], "class": "evidence_only", "scopes": ["tailnet"]}),
                "multi_role",
            ),
            RoleKind::Network => (
                json!({
                    "kind": "fx-net",
                    "verbs": ["inspect", "establish", "verify", "release", "lookup"],
                    "class": "evidence_only",
                    "uses": [],
                    "carries": {"protocols": ["tcp"], "dns": ["private"]},
                    "owns": ["fx-iface"],
                    "offers": []
                }),
                "network_role",
            ),
            RoleKind::VpnPack => (
                json!({"rules": [{"domain": "corp.example", "action": "proxy"}]}),
                "vpn_pack_role",
            ),
        }
    }

    fn manifest_declaring(kind: RoleKind) -> Result<Manifest, crate::ExtensionError> {
        let (config, schemas) = schemas();
        let (role, feature) = member(kind);
        let mut doc = json!({
            "bundle": "fx-roles",
            "version": "0.1.0",
            "publisher": "fx",
            "host": "subprocess",
            "host_protocol": {"min": 2, "max": 2},
            "platforms": ["any"],
            "configuration": config,
            "provides": [], "requires": [], "optional": [], "secrets": [],
            "network": [], "devices": [], "permissions": [],
            "required_host_features": [feature],
        });
        doc[kind.manifest_key()] = role;
        Manifest::read(&doc.to_string(), &schemas)
    }

    #[test]
    fn registered_role_kinds_match_every_variant_in_order() {
        let keys: Vec<&str> = RoleKind::ALL.iter().map(|k| k.manifest_key()).collect();
        assert_eq!(keys, REGISTERED_ROLE_KINDS);
        let mut unique = keys.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(
            unique.len(),
            REGISTERED_ROLE_KINDS.len(),
            "duplicate role key"
        );
        assert!(
            REGISTERED_ROLE_KINDS.iter().all(|k| k.ends_with("_role")),
            "{REGISTERED_ROLE_KINDS:?}"
        );
    }

    /// Each registered key is a manifest member the host really reads: a manifest declaring
    /// only that member parses and declares exactly that kind.
    #[test]
    fn every_registered_kind_is_read_from_its_manifest_member() {
        for kind in RoleKind::ALL {
            let manifest = match manifest_declaring(kind) {
                Ok(m) => m,
                Err(e) => panic!("{} did not parse: {e}", kind.manifest_key()),
            };
            assert_eq!(RoleKind::declared_in(&manifest), vec![kind], "{kind:?}");
        }
    }

    #[test]
    fn only_vpn_pack_role_lacks_a_process_surface() {
        let declarative: Vec<RoleKind> = RoleKind::ALL
            .into_iter()
            .filter(|k| !k.has_process_surface())
            .collect();
        assert_eq!(declarative, vec![RoleKind::VpnPack]);
    }
}
