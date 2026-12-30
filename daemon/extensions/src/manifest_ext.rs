//! Optional Wave-3 manifest extensions parsed alongside `sw_contract::BundleManifest`:
//! declarative kernel-evaluated `FoldSpec` Views (`views`), `NotificationRule`s (`notifications`),
//! multi-role pack declarations (`ticket_role`, `code_role`, `registry_role`), host callback
//! permissions (`host_permissions`), and per-capability `CliHint` / lease / publishes metadata.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use serde_json::Value;
use sw_bundle::code_role::CodeRole;
use sw_bundle::ingress_role::IngressRole;
use sw_bundle::registry_role::RegistryRole;
use sw_bundle::ticket_role::{TicketMatchers, TicketRole};
use sw_bundle::vpn_pack_role::VpnPackRole;
use sw_kernel::describe::CliHint;
use sw_kernel::notify::NotificationRule;
use sw_kernel::{CapabilityName, Completeness, FoldSpec, SchemaDoc, ViewDecl, ViewUpdate};

use crate::ExtensionError;
use crate::manifest_notify::{RawNotification, parse_notification};

fn refuse(reason: &'static str, message: String) -> ExtensionError {
    ExtensionError::Manifest { reason, message }
}

/// Host views and capabilities a bundle is permitted to read or invoke over Bundle Protocol 2.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostPermissions {
    #[serde(default)]
    pub views: Vec<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
}

impl HostPermissions {
    pub fn is_empty(&self) -> bool {
        self.views.is_empty() && self.capabilities.is_empty()
    }
}

/// Per-lease optional manifest metadata extending `sw_contract::BundleLease`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct LeaseExt {
    /// RFC 6901 pointer into capability arguments naming the leased resource (e.g. `"/namespace"`).
    #[serde(default)]
    pub pointer: Option<String>,
    /// Fixed resource name shared by every invocation of this capability.
    #[serde(default)]
    pub fixed: Option<String>,
    /// Optional Lease TTL in seconds.
    #[serde(default)]
    pub ttl_seconds: Option<u64>,
    /// Explicit override for Context scoping (`ctx:<context>/<id>`).
    #[serde(default)]
    pub context_scoped: Option<bool>,
    /// Whether the Lease is taken as a sub-Lease under a kernel resource owner.
    #[serde(default)]
    pub owned: Option<bool>,
}

/// Checked declarative View declared in a bundle manifest, evaluated inside the kernel via
/// `FoldSpec` with zero custom View code over JSON-RPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestView {
    pub fold: FoldSpec,
    pub capability: CapabilityName,
    pub rows: String,
    pub completeness: Option<Completeness>,
    pub source: Option<String>,
    pub index: Option<String>,
    pub updates: Vec<ViewUpdate>,
}

impl ManifestView {
    /// Converts this declarative manifest view into a kernel [`ViewDecl`].
    pub fn to_view_decl(&self) -> ViewDecl {
        let mut decl = ViewDecl::new(
            self.fold.clone(),
            self.capability.clone(),
            self.rows.clone(),
        );
        decl.completeness = self.completeness.clone();
        decl.source = self.source.clone();
        decl.index = self.index.clone();
        decl.updates = self.updates.clone();
        decl.context_partitioned()
    }
}

/// All checked Wave-3 optional extensions parsed from a bundle manifest JSON document.
#[derive(Debug, Clone, Default)]
pub struct ManifestExtensions {
    pub views: Vec<ManifestView>,
    pub notifications: Vec<NotificationRule>,
    pub ticket_role: Option<TicketRole>,
    pub ticket_matchers: TicketMatchers,
    pub code_role: Option<CodeRole>,
    pub registry_role: Option<RegistryRole>,
    pub ingress_role: Option<IngressRole>,
    pub ingress_actuator: Option<sw_bundle::ingress_role::IngressActuatorProfile>,
    pub vpn_pack_role: Option<VpnPackRole>,
    pub caps: Vec<sw_bundle::role::BundleCap>,
    pub host_permissions: Option<HostPermissions>,
    pub config_schema: Option<Value>,
    pub cli_hints: BTreeMap<String, CliHint>,
    pub lease_exts: BTreeMap<String, Vec<LeaseExt>>,
    pub publishes: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCompleteness {
    complete: String,
    detail: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawViewUpdate {
    capability: String,
    rows: String,
    #[serde(default)]
    whole: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawView {
    view: String,
    capability: String,
    rows: String,
    key: String,
    #[serde(default)]
    replace: bool,
    #[serde(default)]
    stale_seconds: Option<u64>,
    #[serde(default)]
    unavailable_seconds: Option<u64>,
    #[serde(default)]
    completeness: Option<RawCompleteness>,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    index: Option<String>,
    #[serde(default)]
    updates: Vec<RawViewUpdate>,
    #[serde(default)]
    notifications: Vec<RawNotification>,
}

pub(crate) fn check_pointer(
    reference: &str,
    field: &str,
    pointer: &str,
) -> Result<(), ExtensionError> {
    if !pointer.starts_with('/') || pointer.len() < 2 {
        return Err(refuse(
            "SW_MANIFEST_INCOMPLETE",
            format!(
                "{reference}: {field} {pointer:?} must be an RFC 6901 pointer starting with '/'"
            ),
        ));
    }
    Ok(())
}

fn validate_cli_hint(reference: &str, cap: &str, cli: &CliHint) -> Result<(), ExtensionError> {
    if let Some(path) = &cli.path
        && (path.is_empty()
            || path.iter().any(|s| {
                s.is_empty()
                    || !s
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            }))
    {
        return Err(refuse(
            "SW_MANIFEST_INCOMPLETE",
            format!("{reference}'s {cap} declares an invalid cli.path {path:?}"),
        ));
    }
    if cli.positional.iter().any(|s| s.trim().is_empty())
        || cli.columns.iter().any(|s| s.trim().is_empty())
    {
        return Err(refuse(
            "SW_MANIFEST_INCOMPLETE",
            format!("{reference}'s {cap} declares an empty cli positional or column name"),
        ));
    }
    Ok(())
}

/// Parses and validates all optional Wave-3 manifest extensions from the raw JSON `text`.
pub(crate) fn parse(
    bundle_id: &str,
    reference: &str,
    text: &str,
) -> Result<ManifestExtensions, ExtensionError> {
    let raw: Value = serde_json::from_str(text)
        .map_err(|e| refuse("SW_MANIFEST_INCOMPLETE", format!("the manifest: {e}")))?;
    let mut ext = ManifestExtensions::default();

    if let Some(val) = raw.get("ticket_role").filter(|v| !v.is_null()) {
        let (role, matchers) = TicketRole::read_with_matchers(bundle_id, val).map_err(|e| {
            refuse(
                "SW_MANIFEST_INCOMPLETE",
                format!("{reference}: ticket_role: {e}"),
            )
        })?;
        ext.ticket_role = Some(role);
        ext.ticket_matchers = matchers;
    }
    if let Some(val) = raw.get("code_role").filter(|v| !v.is_null()) {
        ext.code_role = Some(CodeRole::read(bundle_id, val).map_err(|e| {
            refuse(
                "SW_MANIFEST_INCOMPLETE",
                format!("{reference}: code_role: {e}"),
            )
        })?);
    }
    if let Some(val) = raw.get("registry_role").filter(|v| !v.is_null()) {
        ext.registry_role = Some(RegistryRole::read(bundle_id, val).map_err(|e| {
            refuse(
                "SW_MANIFEST_INCOMPLETE",
                format!("{reference}: registry_role: {e}"),
            )
        })?);
    }
    if let Some(val) = raw.get("ingress_role").filter(|v| !v.is_null()) {
        ext.ingress_role = Some(IngressRole::read(bundle_id, val).map_err(|e| {
            refuse(
                "SW_MANIFEST_INCOMPLETE",
                format!("{reference}: ingress_role: {e}"),
            )
        })?);
    }
    if let Some(val) = raw.get("vpn_pack_role").filter(|v| !v.is_null()) {
        ext.vpn_pack_role = Some(VpnPackRole::read(bundle_id, val).map_err(|e| {
            refuse(
                "SW_MANIFEST_INCOMPLETE",
                format!("{reference}: vpn_pack_role: {e}"),
            )
        })?);
    }
    if let Some(val) = raw.get("ingress_actuator").filter(|v| !v.is_null()) {
        let profile: sw_bundle::ingress_role::IngressActuatorProfile =
            serde_json::from_value(val.clone()).map_err(|e| {
                refuse(
                    "SW_MANIFEST_INCOMPLETE",
                    format!("{reference}: ingress_actuator: {e}"),
                )
            })?;
        if !profile.binary.is_absolute() {
            return Err(refuse(
                "SW_MANIFEST_INCOMPLETE",
                format!(
                    "{reference}: ingress_actuator.binary must be an absolute path, got {:?}",
                    profile.binary
                ),
            ));
        }
        ext.ingress_actuator = Some(profile);
    }
    if let Some(val) = raw.get("caps").filter(|v| !v.is_null()) {
        let mut caps: Vec<sw_bundle::role::BundleCap> = serde_json::from_value(val.clone())
            .map_err(|e| refuse("SW_MANIFEST_INCOMPLETE", format!("{reference}: caps: {e}")))?;
        caps.sort();
        caps.dedup();
        ext.caps = caps;
    }
    let has_provider = raw.get("provider").is_some_and(|v| !v.is_null());
    let declares_actuator_cap = ext
        .caps
        .contains(&sw_bundle::role::BundleCap::IngressActuator);
    if declares_actuator_cap || ext.ingress_actuator.is_some() {
        if has_provider {
            return Err(refuse(
                "SW_MANIFEST_INCOMPLETE",
                format!(
                    "{reference}: compute provider bundles cannot declare the ingress_actuator cap"
                ),
            ));
        }
        if ext.ingress_role.is_none() {
            return Err(refuse(
                "SW_MANIFEST_INCOMPLETE",
                format!("{reference}: ingress_actuator requires an ingress_role declaration"),
            ));
        }
    }
    if let Some(val) = raw.get("host_permissions").filter(|v| !v.is_null()) {
        ext.host_permissions = Some(serde_json::from_value(val.clone()).map_err(|e| {
            refuse(
                "SW_MANIFEST_INCOMPLETE",
                format!("{reference}: host_permissions: {e}"),
            )
        })?);
    }
    if let Some(val) = raw.get("config_schema").filter(|v| !v.is_null()) {
        if !val.is_object() {
            return Err(refuse(
                "SW_MANIFEST_SCHEMA",
                format!("{reference}: config_schema must be a JSON Schema object"),
            ));
        }
        let serialized = serde_json::to_string(val).map_err(|e| {
            refuse(
                "SW_MANIFEST_SCHEMA",
                format!("{reference}: config_schema: {e}"),
            )
        })?;
        SchemaDoc::parse(&serialized).map_err(|e| {
            refuse(
                "SW_MANIFEST_SCHEMA",
                format!("{reference}: config_schema does not compile: {e}"),
            )
        })?;
        ext.config_schema = Some(val.clone());
    }

    let mut seen_views = BTreeSet::new();
    let mut seen_notifs = BTreeSet::new();
    if let Some(views_val) = raw.get("views").filter(|v| !v.is_null()) {
        let raw_views: Vec<RawView> = serde_json::from_value(views_val.clone())
            .map_err(|e| refuse("SW_MANIFEST_INCOMPLETE", format!("{reference}: views: {e}")))?;
        for rv in raw_views {
            parse_view(reference, rv, &mut seen_views, &mut seen_notifs, &mut ext)?;
        }
    }
    if let Some(notifs_val) = raw.get("notifications").filter(|v| !v.is_null()) {
        let raw_notifs: Vec<RawNotification> =
            serde_json::from_value(notifs_val.clone()).map_err(|e| {
                refuse(
                    "SW_MANIFEST_INCOMPLETE",
                    format!("{reference}: notifications: {e}"),
                )
            })?;
        for rn in raw_notifs {
            let rule = parse_notification(reference, rn, None, None)?;
            if !seen_notifs.insert(rule.id.clone()) {
                return Err(refuse(
                    "SW_MANIFEST_INCOMPLETE",
                    format!("{reference}: duplicate notification rule {:?}", rule.id),
                ));
            }
            ext.notifications.push(rule);
        }
    }
    parse_capability_extensions(reference, &raw, &mut ext)?;
    Ok(ext)
}

fn parse_view(
    reference: &str,
    rv: RawView,
    seen_views: &mut BTreeSet<String>,
    seen_notifs: &mut BTreeSet<String>,
    ext: &mut ManifestExtensions,
) -> Result<(), ExtensionError> {
    if rv.view.trim().is_empty() || !seen_views.insert(rv.view.clone()) {
        return Err(refuse(
            "SW_MANIFEST_INCOMPLETE",
            format!("{reference}: duplicate or empty view {:?}", rv.view),
        ));
    }
    check_pointer(reference, "views[].rows", &rv.rows)?;
    check_pointer(reference, "views[].key", &rv.key)?;
    if let Some(src) = &rv.source {
        check_pointer(reference, "views[].source", src)?;
    }
    if let Some(idx) = &rv.index {
        check_pointer(reference, "views[].index", idx)?;
    }
    let completeness = match rv.completeness {
        Some(c) => {
            check_pointer(reference, "views[].completeness.complete", &c.complete)?;
            check_pointer(reference, "views[].completeness.detail", &c.detail)?;
            Some(Completeness {
                complete: c.complete,
                detail: c.detail,
            })
        }
        None => None,
    };
    let cap = CapabilityName::new(&rv.capability).map_err(|e| {
        refuse(
            "SW_MANIFEST_CAPABILITY_ID",
            format!("{reference}: views[{}].capability: {e}", rv.view),
        )
    })?;
    let mut updates = Vec::with_capacity(rv.updates.len());
    for u in rv.updates {
        check_pointer(reference, "views[].updates[].rows", &u.rows)?;
        let ucap = CapabilityName::new(&u.capability).map_err(|e| {
            refuse(
                "SW_MANIFEST_CAPABILITY_ID",
                format!("{reference}: views[{}].updates: {e}", rv.view),
            )
        })?;
        updates.push(if u.whole {
            ViewUpdate::whole(ucap, u.rows)
        } else {
            ViewUpdate::rows(ucap, u.rows)
        });
    }
    for rn in rv.notifications {
        let rule = parse_notification(reference, rn, Some(&cap), Some(&rv.rows))?;
        if !seen_notifs.insert(rule.id.clone()) {
            return Err(refuse(
                "SW_MANIFEST_INCOMPLETE",
                format!("{reference}: duplicate notification rule {:?}", rule.id),
            ));
        }
        ext.notifications.push(rule);
    }
    ext.views.push(ManifestView {
        fold: FoldSpec {
            view: rv.view,
            key: rv.key,
            replace: rv.replace,
            stale_seconds: rv.stale_seconds,
            unavailable_seconds: rv.unavailable_seconds,
        },
        capability: cap,
        rows: rv.rows,
        completeness,
        source: rv.source,
        index: rv.index,
        updates,
    });
    Ok(())
}

fn parse_capability_extensions(
    reference: &str,
    raw: &Value,
    ext: &mut ManifestExtensions,
) -> Result<(), ExtensionError> {
    let Some(provides) = raw.get("provides").and_then(Value::as_array) else {
        return Ok(());
    };
    for item in provides {
        let Some(cap) = item.get("capability").and_then(Value::as_str) else {
            continue;
        };
        let cli_val = item.get("cli").filter(|v| !v.is_null()).or_else(|| {
            item.get("presentation")
                .and_then(|p| p.get("cli"))
                .filter(|v| !v.is_null())
        });
        if let Some(v) = cli_val {
            let cli: CliHint = serde_json::from_value(v.clone()).map_err(|e| {
                refuse(
                    "SW_MANIFEST_INCOMPLETE",
                    format!("{reference}'s {cap} cli hint: {e}"),
                )
            })?;
            validate_cli_hint(reference, cap, &cli)?;
            ext.cli_hints.insert(cap.to_owned(), cli);
        }
        if let Some(pubs) = item.get("publishes").filter(|v| !v.is_null()) {
            let list: Vec<String> = serde_json::from_value(pubs.clone()).map_err(|e| {
                refuse(
                    "SW_MANIFEST_INCOMPLETE",
                    format!("{reference}'s {cap} publishes: {e}"),
                )
            })?;
            ext.publishes.insert(cap.to_owned(), list);
        }
        if let Some(leases) = item.get("leases").and_then(Value::as_array) {
            let mut parsed_leases = Vec::with_capacity(leases.len());
            for l in leases {
                let le: LeaseExt = serde_json::from_value(l.clone()).map_err(|e| {
                    refuse(
                        "SW_MANIFEST_INCOMPLETE",
                        format!("{reference}'s {cap} lease metadata: {e}"),
                    )
                })?;
                if let Some(ptr) = &le.pointer {
                    check_pointer(reference, "leases[].pointer", ptr)?;
                }
                parsed_leases.push(le);
            }
            ext.lease_exts.insert(cap.to_owned(), parsed_leases);
        }
    }
    Ok(())
}

/// Whether `path` (from `serde_ignored`) belongs to a recognized Wave-3 optional manifest
/// extension so valid manifests using these fields emit no unknown-field warning.
pub(crate) fn is_recognized_extension_path(path: &str) -> bool {
    const TOP: &[&str] = &[
        "views",
        "notifications",
        "ticket_role",
        "code_role",
        "registry_role",
        "ingress_role",
        "ingress_actuator",
        "caps",
        "host_permissions",
        "config_schema",
    ];
    if TOP
        .iter()
        .any(|k| path == *k || path.starts_with(&format!("{k}.")))
    {
        return true;
    }
    if let Some(rest) = path.strip_prefix("provides.")
        && let Some((_, tail)) = rest.split_once('.')
    {
        if tail == "cli"
            || tail.starts_with("cli.")
            || tail == "presentation.cli"
            || tail.starts_with("presentation.cli.")
            || tail == "publishes"
            || tail.starts_with("publishes.")
        {
            return true;
        }
        if let Some(lease_rest) = tail.strip_prefix("leases.")
            && let Some((_, field)) = lease_rest.split_once('.')
        {
            return matches!(
                field,
                "pointer" | "fixed" | "ttl_seconds" | "context_scoped" | "owned"
            );
        }
    }
    false
}

impl crate::manifest::Manifest {
    /// The ticket role the manifest declares, when it declares one.
    pub fn ticket_role(&self) -> Option<&TicketRole> {
        self.extensions.ticket_role.as_ref()
    }

    /// Versioned optional ticket routing matchers declared on `ticket_role`.
    pub fn ticket_matchers(&self) -> &TicketMatchers {
        &self.extensions.ticket_matchers
    }

    /// The code host role the manifest declares, when it declares one.
    pub fn code_role(&self) -> Option<&CodeRole> {
        self.extensions.code_role.as_ref()
    }

    /// The artifact registry role the manifest declares, when it declares one.
    pub fn registry_role(&self) -> Option<&RegistryRole> {
        self.extensions.registry_role.as_ref()
    }

    /// The ingress provider role the manifest declares, when it declares one.
    pub fn ingress_role(&self) -> Option<&IngressRole> {
        self.extensions.ingress_role.as_ref()
    }

    /// Optional single-binary argv allowlist profile for an `ingress_actuator` bundle.
    pub fn ingress_actuator(&self) -> Option<&sw_bundle::ingress_role::IngressActuatorProfile> {
        self.extensions.ingress_actuator.as_ref()
    }

    /// The declarative VPN pack role the manifest declares, when it declares one.
    pub fn vpn_pack_role(&self) -> Option<&VpnPackRole> {
        self.extensions.vpn_pack_role.as_ref()
    }

    /// Declarative `FoldSpec` views declared by this bundle.
    pub fn views(&self) -> &[ManifestView] {
        &self.extensions.views
    }

    /// Kernel [`ViewDecl`] entries built from this bundle's declarative views.
    pub fn view_decls(&self) -> Vec<ViewDecl> {
        self.extensions
            .views
            .iter()
            .map(ManifestView::to_view_decl)
            .collect()
    }

    /// Declarative kernel [`NotificationRule`] entries declared by this bundle.
    pub fn notification_rules(&self) -> &[NotificationRule] {
        &self.extensions.notifications
    }

    /// Declarative closed typed capabilities declared on `caps: [...]`.
    pub fn caps(&self) -> &[sw_bundle::role::BundleCap] {
        &self.extensions.caps
    }

    /// Host callback permissions (`views`, `capabilities`) declared by this bundle, if any.
    pub fn host_permissions(&self) -> Option<&HostPermissions> {
        self.extensions.host_permissions.as_ref()
    }

    /// Optional inline JSON Schema declared by this bundle for `bundles.<id>.settings`.
    pub fn config_schema(&self) -> Option<&Value> {
        self.extensions.config_schema.as_ref()
    }

    /// Validates a `bundles.<id>.settings` JSON object against this manifest's declared
    /// `config_schema` (or the schema document named by `configuration`, when present).
    pub fn validate_settings(&self, settings: &Value) -> Result<(), ExtensionError> {
        let doc = if let Some(inline) = self.extensions.config_schema.as_ref() {
            let serialized = serde_json::to_string(inline).map_err(|e| {
                refuse(
                    "SW_MANIFEST_SCHEMA",
                    format!("{}: config_schema: {e}", self.reference()),
                )
            })?;
            Some(SchemaDoc::parse(&serialized).map_err(|e| {
                refuse(
                    "SW_MANIFEST_SCHEMA",
                    format!("{}: config_schema: {e}", self.reference()),
                )
            })?)
        } else {
            self.schemas.get(&*self.manifest.configuration).cloned()
        };
        if let Some(schema) = doc {
            schema.check(settings).map_err(|e| {
                refuse(
                    "SW_CONFIG_VALIDATION_FAILED",
                    format!(
                        "bundles.{}.settings failed schema validation: {e}",
                        self.manifest.bundle.as_str()
                    ),
                )
            })?;
        }
        Ok(())
    }

    /// Whether live processes of this bundle must be isolated per `(context, authority)`
    /// rather than shared across Contexts.
    pub fn is_context_isolated(&self) -> bool {
        !self.manifest.destinations.is_empty()
            || self.manifest.provider.is_some()
            || self
                .extensions
                .host_permissions
                .as_ref()
                .is_some_and(|hp| !hp.is_empty())
    }
}
