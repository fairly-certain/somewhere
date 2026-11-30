//! Forward tree walk over `Role::Structure` and `Role::About` claims (edges.md, decisions 7, 17).

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use serde_json::{Map, Value, json};
use sw_claims::{Cardinality, ClaimObject, ClaimRow, ClaimType, NamedWalk, Role, Writer};
use sw_kernel_types::{ContextId, Contradiction, Observed, Said};

use super::reverse::format_reference;
use crate::ReferenceSnapshots;

pub(super) struct WalkContext<'a> {
    pub walk: &'a NamedWalk,
    pub types: &'a BTreeMap<String, ClaimType>,
    pub by_subject: &'a BTreeMap<String, Vec<&'a ClaimRow>>,
    pub context: &'a ContextId,
    pub snapshots: &'a dyn ReferenceSnapshots,
    pub now: Timestamp,
    pub visited: BTreeSet<String>,
    pub contradictions: Vec<Contradiction>,
    pub rows_used: usize,
    pub bytes_used: usize,
    pub omitted_contains: usize,
    pub omitted_claims: usize,
}

impl WalkContext<'_> {
    fn type_allowed(&self, ty: &ClaimType) -> bool {
        if self.walk.types.is_empty() {
            return !ty.derived || self.walk.include_derived;
        }
        if self.walk.types.iter().any(|t| t == &ty.name) {
            return true;
        }
        ty.derived
            && self.walk.include_derived
            && ty
                .corroborates
                .as_ref()
                .is_some_and(|target| self.walk.types.iter().any(|t| t == target))
    }

    fn within_budget(&self, extra_bytes: usize) -> bool {
        let rows_ok = self.walk.max_rows.is_none_or(|max| self.rows_used < max);
        let bytes_ok = self
            .walk
            .max_bytes
            .is_none_or(|max| self.bytes_used.saturating_add(extra_bytes) <= max);
        rows_ok && bytes_ok
    }

    pub(super) fn walk_node(&mut self, subject: &str, kind: &str, depth: usize) -> Value {
        self.visited.insert(subject.to_owned());
        let claims_on_node = self.by_subject.get(subject).cloned().unwrap_or_default();

        let mut structure_edges: Vec<(&ClaimRow, &ClaimType)> = Vec::new();
        let mut about_by_type: BTreeMap<String, Vec<&ClaimRow>> = BTreeMap::new();
        for claim in claims_on_node {
            let Some(ty) = self.types.get(&claim.claim_type) else {
                continue;
            };
            if !self.type_allowed(ty) {
                continue;
            }
            match ty.role {
                Role::Structure => structure_edges.push((claim, ty)),
                Role::About => {
                    about_by_type
                        .entry(claim.claim_type.clone())
                        .or_default()
                        .push(claim);
                }
            }
        }

        let mut consumed_derived: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut claims_map = Map::new();

        for (type_name, list) in &about_by_type {
            let Some(ty) = self.types.get(type_name) else {
                continue;
            };
            if ty.derived {
                continue;
            }
            let derived_corroborators: Vec<&ClaimRow> = about_by_type
                .iter()
                .filter_map(|(d_name, d_list)| {
                    let d_ty = self.types.get(d_name)?;
                    (d_ty.derived && d_ty.corroborates.as_deref() == Some(type_name.as_str()))
                        .then_some(d_list.as_slice())
                })
                .flatten()
                .copied()
                .collect();

            let entry = self.render_about_group(
                subject,
                ty,
                list,
                &derived_corroborators,
                &mut consumed_derived,
            );
            let size = entry.to_string().len();
            if self.rows_used > 0 && !self.within_budget(size) {
                self.omitted_claims += list.len();
                continue;
            }
            self.rows_used += 1;
            self.bytes_used = self.bytes_used.saturating_add(size);
            claims_map.insert(type_name.clone(), entry);
        }

        for (type_name, list) in &about_by_type {
            let Some(ty) = self.types.get(type_name) else {
                continue;
            };
            if !ty.derived {
                continue;
            }
            let consumed = consumed_derived.get(type_name);
            let remaining: Vec<&ClaimRow> = list
                .iter()
                .copied()
                .filter(|c| !consumed.is_some_and(|set| set.contains(&c.key)))
                .collect();
            if remaining.is_empty() {
                continue;
            }
            let entry =
                self.render_about_group(subject, ty, &remaining, &[], &mut consumed_derived);
            let size = entry.to_string().len();
            if self.rows_used > 0 && !self.within_budget(size) {
                self.omitted_claims += remaining.len();
                continue;
            }
            self.rows_used += 1;
            self.bytes_used = self.bytes_used.saturating_add(size);
            claims_map.insert(type_name.clone(), entry);
        }

        let mut children_by_edge: BTreeMap<String, Vec<Value>> = BTreeMap::new();
        for (edge, edge_ty) in structure_edges {
            let ClaimObject::Subject { subject: child_sub } = &edge.object else {
                continue;
            };
            if depth >= self.walk.depth {
                self.omitted_contains += 1;
                continue;
            }
            if self.visited.contains(child_sub.as_str()) {
                continue;
            }
            if !self.within_budget(64) {
                self.omitted_contains += 1;
                continue;
            }
            let child_kind = infer_subject_kind(child_sub.as_str(), edge_ty);
            let child_node = self.walk_node(child_sub.as_str(), &child_kind, depth + 1);
            children_by_edge
                .entry(edge.claim_type.clone())
                .or_default()
                .push(child_node);
        }

        let mut node = Map::new();
        node.insert("subject".into(), json!(subject));
        node.insert("kind".into(), json!(kind));
        node.insert("claims".into(), Value::Object(claims_map));
        for (edge_name, kids) in children_by_edge {
            if !kids.is_empty() {
                node.insert(edge_name, Value::Array(kids));
            }
        }
        Value::Object(node)
    }

    fn render_about_group(
        &mut self,
        subject: &str,
        ty: &ClaimType,
        claims: &[&ClaimRow],
        corroborators: &[&ClaimRow],
        consumed_derived: &mut BTreeMap<String, BTreeSet<String>>,
    ) -> Value {
        if ty.cardinality == Cardinality::One {
            let mut combined: Vec<&ClaimRow> = claims.to_vec();
            for c in corroborators {
                let agrees = claims.iter().any(|p| p.object_key == c.object_key);
                consumed_derived
                    .entry(c.claim_type.clone())
                    .or_default()
                    .insert(c.key.clone());
                if !agrees {
                    combined.push(*c);
                }
            }
            let distinct: BTreeSet<&str> = combined.iter().map(|c| c.object_key.as_str()).collect();
            if distinct.len() > 1 {
                let observed: Vec<Observed> = combined
                    .iter()
                    .map(|c| {
                        let value = self.format_object(&c.object);
                        let writer = c.writer.stamp_id();
                        Observed {
                            meaning: writer.clone(),
                            said: Said::Value(value.clone()),
                            describe: format!("{writer} said {value}"),
                        }
                    })
                    .collect();
                if let Some(contradiction) = sw_kernel_types::evidence::contradiction(
                    &format!("{subject}:{}", ty.name),
                    &observed,
                ) {
                    self.contradictions.push(contradiction);
                }
                let values: Vec<Value> = combined
                    .iter()
                    .map(|c| self.render_claim_entry(c, ty, &[]))
                    .collect();
                return json!({
                    "contradiction": true,
                    "values": values,
                });
            }
            if let Some(first) = claims.first() {
                let matching: Vec<&ClaimRow> = corroborators
                    .iter()
                    .copied()
                    .filter(|c| c.object_key == first.object_key)
                    .collect();
                return self.render_claim_entry(first, ty, &matching);
            }
            return Value::Null;
        }

        let mut rendered = Vec::with_capacity(claims.len());
        for claim in claims {
            let matching: Vec<&ClaimRow> = corroborators
                .iter()
                .copied()
                .filter(|c| c.object_key == claim.object_key)
                .collect();
            for c in &matching {
                consumed_derived
                    .entry(c.claim_type.clone())
                    .or_default()
                    .insert(c.key.clone());
            }
            rendered.push(self.render_claim_entry(claim, ty, &matching));
        }
        Value::Array(rendered)
    }

    fn render_claim_entry(
        &self,
        claim: &ClaimRow,
        ty: &ClaimType,
        corroborated_by: &[&ClaimRow],
    ) -> Value {
        let freshness = claim.freshness(self.now, Some(&ty.stale), None);
        let mut out = Map::new();
        match &claim.object {
            ClaimObject::Value { value } => {
                out.insert("value".into(), value.clone());
            }
            ClaimObject::Subject { .. } | ClaimObject::Reference(_) => {
                out.insert("object".into(), self.format_object(&claim.object));
            }
        }
        out.insert(
            "writer".into(),
            json!(match &claim.writer {
                Writer::Principal { .. } => "principal",
                Writer::Observer { .. } => "observer",
            }),
        );
        if claim.derived {
            out.insert("derived".into(), json!(true));
        }
        out.insert("freshness".into(), json!(freshness));
        if let Some(column) = &ty.display.column {
            out.insert("column".into(), json!(column));
        }
        if let Some(label) = &ty.display.label {
            out.insert("label".into(), json!(label));
        }
        if let Some(ev) = &claim.evidence {
            out.insert("evidence".into(), ev.clone());
        }
        if let Some(note) = &claim.note {
            out.insert("note".into(), json!(note));
        }
        if !corroborated_by.is_empty() {
            let corrs: Vec<Value> = corroborated_by
                .iter()
                .map(|c| {
                    json!({
                        "type": c.claim_type,
                        "writer": c.writer.stamp_id(),
                        "observed_at": c.observed_at,
                    })
                })
                .collect();
            out.insert("corroborated_by".into(), Value::Array(corrs));
        }
        Value::Object(out)
    }

    fn format_object(&self, object: &ClaimObject) -> Value {
        match object {
            ClaimObject::Subject { subject } => json!(subject.as_str()),
            ClaimObject::Value { value } => value.clone(),
            ClaimObject::Reference(reference) => {
                format_reference(reference, self.context, self.snapshots)
            }
        }
    }
}

fn infer_subject_kind(subject: &str, edge_ty: &ClaimType) -> String {
    if let sw_claims::ObjectKind::Subject {
        subject_kind: Some(kind),
    } = &edge_ty.object
    {
        return kind.clone();
    }
    let segments: Vec<&str> = subject.split('/').collect();
    if segments.len() >= 2
        && let Some(&tag) = segments.get(segments.len() - 2)
    {
        return match tag {
            "repo" => "clone".into(),
            other => other.to_owned(),
        };
    }
    "subject".into()
}
