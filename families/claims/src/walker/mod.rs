//! Generic data-driven claim walker `Packet` (edges.md, decisions 7, 13, 17).
//!
//! No claim type name is hardcoded here: structure traversal follows any registered claim type
//! with `Role::Structure`, attachments include any registered `Role::About` type, derived types
//! corroborate their declared target type, single-valued disagreements surface as contradictions,
//! and reverse walks use the kernel's secondary object index (`HeldView::indexed`).

mod forward;
mod reverse;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde_json::{Map, Value, json};
use sw_claims::{ClaimObject, ClaimRow, ClaimType, ClaimTypeRegistry, NamedWalk, Role};
use sw_digest::{Digest, Fold};
use sw_kernel_types::{
    Code, HeldView, Packed, Packet, PacketQuery, PacketRow, Refusal, ViewArgument,
};

use crate::failure::reason;
use crate::{MACHINE_SUMMARY_VIEW, ReferenceSnapshots, VIEW};
use forward::WalkContext;
use reverse::build_reverse;

/// Compiled-fold `Packet` serving either the generic `claims-walk` View or a fixed named walk
/// (`machine-summary`, `work`).
#[derive(Debug, Clone)]
pub struct WalkPacket {
    view_name: String,
    fixed_walk: Option<String>,
    reads: Vec<String>,
    registry: ClaimTypeRegistry,
    snapshots: Arc<dyn ReferenceSnapshots>,
}

impl WalkPacket {
    /// Generic walker View accepting `walk`, `root`, `depth`, `types`, `reverse`, `max_rows`, `max_bytes`.
    pub fn generic(
        view_name: impl Into<String>,
        registry: ClaimTypeRegistry,
        snapshots: Arc<dyn ReferenceSnapshots>,
    ) -> Self {
        Self {
            view_name: view_name.into(),
            fixed_walk: None,
            reads: vec![VIEW.into(), "machines".into()],
            registry,
            snapshots,
        }
    }

    /// Named walk View bound to `walk_name` in [`ClaimTypeRegistry`].
    pub fn named(
        view_name: impl Into<String>,
        walk_name: impl Into<String>,
        registry: ClaimTypeRegistry,
        snapshots: Arc<dyn ReferenceSnapshots>,
    ) -> Self {
        Self {
            view_name: view_name.into(),
            fixed_walk: Some(walk_name.into()),
            reads: vec![VIEW.into(), "machines".into()],
            registry,
            snapshots,
        }
    }

    fn resolve_walk(&self, query: &PacketQuery<'_>) -> Result<NamedWalk, Refusal> {
        let walk_name = self
            .fixed_walk
            .as_deref()
            .or_else(|| query.arguments.get("walk").map(String::as_str));
        let mut walk = if let Some(name) = walk_name {
            self.registry.get_walk(name).ok_or_else(|| {
                Refusal::new(
                    Code::Failed,
                    reason::SW_CLAIM_WALK_UNKNOWN,
                    format!("named walk {name:?} is not registered"),
                )
            })?
        } else {
            NamedWalk {
                name: self.view_name.clone(),
                root_kind: "subject".into(),
                reverse: false,
                depth: 3,
                types: Vec::new(),
                include_derived: true,
                max_rows: Some(128),
                max_bytes: Some(8192),
                more: vec![VIEW.into()],
            }
        };
        if let Some(depth) = query.arguments.get("depth") {
            walk.depth = depth.parse::<usize>().map_err(|_| {
                Refusal::new(
                    Code::Failed,
                    reason::SW_CLAIM_WALK_ARGUMENT,
                    format!("depth {depth:?} must be a non-negative integer"),
                )
            })?;
        }
        if let Some(reverse) = query.arguments.get("reverse") {
            walk.reverse = match reverse.as_str() {
                "true" | "1" => true,
                "false" | "0" => false,
                _ => {
                    return Err(Refusal::new(
                        Code::Failed,
                        reason::SW_CLAIM_WALK_ARGUMENT,
                        format!("reverse {reverse:?} must be true or false"),
                    ));
                }
            };
        }
        if let Some(types) = query.arguments.get("types")
            && !types.is_empty()
        {
            walk.types = types
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
        }
        if let Some(max_bytes) = query.arguments.get("max_bytes") {
            walk.max_bytes = Some(max_bytes.parse::<usize>().map_err(|_| {
                Refusal::new(
                    Code::Failed,
                    reason::SW_CLAIM_WALK_ARGUMENT,
                    format!("max_bytes {max_bytes:?} must be a non-negative integer"),
                )
            })?);
        }
        if let Some(max_rows) = query.arguments.get("max_rows") {
            walk.max_rows = Some(max_rows.parse::<usize>().map_err(|_| {
                Refusal::new(
                    Code::Failed,
                    reason::SW_CLAIM_WALK_ARGUMENT,
                    format!("max_rows {max_rows:?} must be a non-negative integer"),
                )
            })?);
        }
        Ok(walk)
    }
}

impl Packet for WalkPacket {
    fn name(&self) -> &str {
        &self.view_name
    }

    fn reads(&self) -> &[String] {
        &self.reads
    }

    fn fold(&self) -> Digest<Fold> {
        let reg_digest = self
            .registry
            .digest()
            .map(|d| d.to_string())
            .unwrap_or_default();
        let doc = json!({
            "packet": self.view_name,
            "fixed_walk": self.fixed_walk,
            "registry": reg_digest,
        });
        sw_digest::digest::<Fold>(&doc.to_string())
            .unwrap_or_else(|_| sw_digest::digest::<Fold>("{}").unwrap_or_else(|_| unreachable!()))
    }

    fn arguments(&self) -> Vec<ViewArgument> {
        if self.fixed_walk.as_deref() == Some(crate::WORK_VIEW) {
            vec![ViewArgument::new("root", "source:id")]
        } else {
            Vec::new()
        }
    }

    fn build(&self, query: &PacketQuery<'_>) -> Result<Packed, Refusal> {
        let walk = self.resolve_walk(query)?;
        let types: BTreeMap<String, ClaimType> = self
            .registry
            .types()
            .into_iter()
            .map(|t| (t.name.clone(), t))
            .collect();

        let claims_view = query.view(VIEW);
        let live = parse_live_claims(claims_view);
        let mut by_subject: BTreeMap<String, Vec<&ClaimRow>> = BTreeMap::new();
        let mut parents: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
        for claim in &live {
            by_subject
                .entry(claim.subject.as_str().to_owned())
                .or_default()
                .push(claim);
            if types
                .get(&claim.claim_type)
                .is_some_and(|t| t.role == Role::Structure)
                && let ClaimObject::Subject { subject: child } = &claim.object
            {
                parents
                    .entry(child.as_str().to_owned())
                    .or_default()
                    .push((claim.subject.as_str().to_owned(), claim.claim_type.clone()));
            }
        }

        let root_arg = query
            .arguments
            .get("root")
            .or_else(|| query.arguments.get("subject"));

        let mut args_echo = Map::new();
        args_echo.insert("walk".into(), json!(walk.name));
        args_echo.insert("depth".into(), json!(walk.depth));
        args_echo.insert("reverse".into(), json!(walk.reverse));
        if let Some(root) = root_arg {
            args_echo.insert("root".into(), json!(root));
        }

        let mut coverage = Vec::new();
        if let Some(v) = claims_view {
            coverage.extend(v.coverage.clone());
        }

        if walk.reverse {
            let root = root_arg.ok_or_else(|| {
                Refusal::new(
                    Code::Failed,
                    reason::SW_CLAIM_WALK_ARGUMENT,
                    format!("reverse walk {:?} requires a `root` argument", walk.name),
                )
            })?;
            return Ok(build_reverse(
                &walk,
                root,
                claims_view,
                &types,
                &parents,
                query.context,
                self.snapshots.as_ref(),
                query.now,
                coverage,
                args_echo,
            ));
        }

        let roots: Vec<(String, String)> = if let Some(root) = root_arg {
            vec![(root.clone(), walk.root_kind.clone())]
        } else if walk.name == MACHINE_SUMMARY_VIEW {
            discover_machine_roots(query.view("machines"), &live)
        } else {
            return Err(Refusal::new(
                Code::Failed,
                reason::SW_CLAIM_WALK_ARGUMENT,
                format!("walk {:?} requires a `root` argument", walk.name),
            ));
        };

        let mut rows = Vec::new();
        let mut all_contradictions = Vec::new();
        for (root_subject, root_kind) in roots {
            let mut ctx = WalkContext {
                walk: &walk,
                types: &types,
                by_subject: &by_subject,
                context: query.context,
                snapshots: self.snapshots.as_ref(),
                now: query.now,
                visited: BTreeSet::new(),
                contradictions: Vec::new(),
                rows_used: 0,
                bytes_used: 0,
                omitted_contains: 0,
                omitted_claims: 0,
            };
            let tree = ctx.walk_node(&root_subject, &root_kind, 0);
            let pinned = !ctx.contradictions.is_empty();
            let row_contradictions: Vec<Value> = ctx
                .contradictions
                .iter()
                .filter_map(|c| serde_json::to_value(c).ok())
                .collect();
            all_contradictions.extend(ctx.contradictions);
            let row = json!({
                "walk": walk.name,
                "root": tree,
                "contradictions": row_contradictions,
                "omitted": {
                    "contains": ctx.omitted_contains,
                    "claims": ctx.omitted_claims,
                },
                "more": walk.more,
            });
            rows.push(PacketRow {
                row,
                pinned,
                evidence: None,
            });
        }

        Ok(Packed {
            rows,
            contradictions: all_contradictions,
            coverage,
            arguments: args_echo,
            cut: Some("Additional walk rows were omitted to stay within the budget.".into()),
        })
    }
}

fn parse_live_claims(view: Option<&HeldView<'_>>) -> Vec<ClaimRow> {
    let Some(view) = view else {
        return Vec::new();
    };
    view.rows
        .iter()
        .filter_map(|held| serde_json::from_value::<ClaimRow>(held.latest.current.clone()).ok())
        .filter(ClaimRow::is_live)
        .collect()
}

fn discover_machine_roots(
    machines: Option<&HeldView<'_>>,
    live_claims: &[ClaimRow],
) -> Vec<(String, String)> {
    let mut seen = BTreeSet::new();
    let mut roots = Vec::new();
    if let Some(view) = machines {
        for held in &view.rows {
            let id = held
                .latest
                .current
                .pointer("/resource/id")
                .and_then(Value::as_str)
                .or_else(|| held.latest.current.get("machine").and_then(Value::as_str))
                .unwrap_or(held.key);
            if seen.insert(id.to_owned()) {
                roots.push((id.to_owned(), "machine".to_owned()));
            }
        }
    }
    if roots.is_empty() {
        for claim in live_claims {
            let res = claim.resource.clone();
            if seen.insert(res.clone()) {
                roots.push((res, "machine".to_owned()));
            }
        }
    }
    roots
}
