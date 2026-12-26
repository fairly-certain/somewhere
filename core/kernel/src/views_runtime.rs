//! Runtime View and notification rule updates (`upsert_view`, `upsert_notification_rules`,
//! and whole-bundle atomic replacement on `kernel.module.upgrade.v1`).

use std::collections::{BTreeMap, BTreeSet};

use crate::cursor::Seq;
use crate::kernel::ViewDecl;
use crate::views::{FoldedView, Views, began};

impl crate::Kernel {
    /// Registers or replaces a declarative `FoldSpec` View at runtime (e.g. during
    /// `kernel.module.upgrade.v1`), re-folding existing log entries for that View so the
    /// upgraded `FoldSpec` serves immediately and matches the log on restart.
    pub fn upsert_view(&mut self, decl: ViewDecl) -> Result<(), crate::KernelError> {
        let name = decl.fold.view.clone();
        if self
            .core
            .views
            .get(&name)
            .is_some_and(|existing| existing.decl == decl)
        {
            return Ok(());
        }
        let mut one: Views = BTreeMap::from([(name.clone(), FoldedView::new(decl))]);
        refold_views(self, &mut one)?;
        if let Some(folded) = one.remove(&name) {
            self.core.views_through.remove(&name);
            self.core.views.insert(name, folded);
        }
        Ok(())
    }

    /// Registers or replaces declarative [`crate::notify::NotificationRule`]s by ID on the
    /// live notification router (e.g. during `kernel.module.upgrade.v1`).
    pub fn upsert_notification_rules(
        &mut self,
        rules: Vec<crate::notify::NotificationRule>,
    ) -> Result<(), crate::KernelError> {
        if rules.is_empty() {
            return Ok(());
        }
        let mut merged: Vec<crate::notify::NotificationRule> = self
            .core
            .router
            .as_ref()
            .map(|r| r.rules().cloned().collect())
            .unwrap_or_default();
        for rule in rules {
            if let Some(existing) = merged.iter_mut().find(|r| r.id == rule.id) {
                *existing = rule;
            } else {
                merged.push(rule);
            }
        }
        let mut next = crate::notify::Router::new(merged)
            .map_err(|e| crate::KernelError::Corrupt(e.to_string()))?;
        let retain_changed = self
            .core
            .router
            .as_ref()
            .is_some_and(|prev| prev.retain_signature() != next.retain_signature());
        if retain_changed {
            refold_router(self, &mut next)?;
            self.core.views_through.remove(crate::notify::VIEW);
        } else if let Some(prev) = self.core.router.take() {
            next.fold = prev.fold;
            next.contexts = prev.contexts;
        }
        self.core.router = Some(next);
        Ok(())
    }

    /// Atomically replaces every `FoldSpec` View and [`crate::notify::NotificationRule`] owned
    /// by `bundle` (e.g. during `kernel.module.upgrade.v1`):
    ///
    /// - Views previously owned by `bundle` that are absent from `views` are unregistered.
    /// - Views unchanged from the previous generation are kept without re-scanning the log;
    ///   new or modified Views are re-folded from the log before committing.
    /// - Notification rules previously owned by `bundle` are replaced wholesale by `rules`
    ///   (an empty `rules` list withdraws all rules owned by `bundle`).
    /// - Refuses collisions with Views or notification rules owned by the host or another bundle,
    ///   leaving existing Views and rules untouched on error.
    pub fn replace_bundle_declarations(
        &mut self,
        bundle: &str,
        views: Vec<ViewDecl>,
        rules: Vec<crate::notify::NotificationRule>,
    ) -> Result<(), crate::KernelError> {
        let mut incoming_views: BTreeMap<String, ViewDecl> = BTreeMap::new();
        for decl in views {
            let name = decl.fold.view.clone();
            if incoming_views.contains_key(&name) {
                return Err(crate::KernelError::Corrupt(format!(
                    "bundle {bundle} declares duplicate view {name}"
                )));
            }
            let is_builtin = matches!(
                name.as_str(),
                "operation"
                    | "operations"
                    | "decisions"
                    | "generations"
                    | crate::bundle::VIEW
                    | crate::describe::VIEW
                    | crate::resume::VIEW
                    | crate::notify::VIEW
                    | crate::ledger::VIEW
            ) || self.core.config.packets.iter().any(|p| p.0.name() == name);
            if is_builtin {
                return Err(crate::KernelError::Corrupt(format!(
                    "bundle {bundle} cannot replace built-in host view {name}"
                )));
            }
            if let Some(existing) = self.core.views.get(&name)
                && existing.bundle.as_deref() != Some(bundle)
            {
                return Err(crate::KernelError::Corrupt(format!(
                    "bundle {bundle} cannot replace view {name} owned by {}",
                    existing.bundle.as_deref().unwrap_or("the host")
                )));
            }
            incoming_views.insert(name, decl);
        }

        let mut incoming_rule_ids = BTreeSet::new();
        for rule in &rules {
            if !incoming_rule_ids.insert(rule.id.clone()) {
                return Err(crate::KernelError::Corrupt(format!(
                    "bundle {bundle} declares duplicate notification rule {}",
                    rule.id
                )));
            }
            if let Some(existing_owner) = self.core.bundle_notifications.get(&rule.id) {
                if existing_owner != bundle {
                    return Err(crate::KernelError::Corrupt(format!(
                        "bundle {bundle} cannot replace notification rule {} owned by {existing_owner}",
                        rule.id
                    )));
                }
            } else if self
                .core
                .router
                .as_ref()
                .is_some_and(|r| r.rules().any(|existing| existing.id == rule.id))
            {
                return Err(crate::KernelError::Corrupt(format!(
                    "bundle {bundle} cannot replace host notification rule {}",
                    rule.id
                )));
            }
        }

        // Build the replacement notification router first so invalid rules fail atomically
        // before any View or router state is mutated.
        let mut merged_rules: Vec<crate::notify::NotificationRule> = self
            .core
            .router
            .as_ref()
            .map(|r| {
                r.rules()
                    .filter(|rule| {
                        self.core
                            .bundle_notifications
                            .get(&rule.id)
                            .map(String::as_str)
                            != Some(bundle)
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        merged_rules.extend(rules);
        let mut next_router = if merged_rules.is_empty() {
            None
        } else {
            Some(
                crate::notify::Router::new(merged_rules)
                    .map_err(|e| crate::KernelError::Corrupt(e.to_string()))?,
            )
        };

        // Re-fold only new or changed Views for `bundle`.
        let mut to_refold: Views = BTreeMap::new();
        for (name, decl) in &incoming_views {
            let unchanged = self.core.views.get(name).is_some_and(|existing| {
                existing.bundle.as_deref() == Some(bundle) && existing.decl == *decl
            });
            if !unchanged {
                to_refold.insert(
                    name.clone(),
                    FoldedView::new_for_bundle(decl.clone(), Some(bundle.to_owned())),
                );
            }
        }
        if !to_refold.is_empty() {
            refold_views(self, &mut to_refold)?;
        }

        // Commit Views and notification rules atomically.
        let stale_views: Vec<String> = self
            .core
            .views
            .iter()
            .filter(|(name, folded)| {
                folded.bundle.as_deref() == Some(bundle) && !incoming_views.contains_key(*name)
            })
            .map(|(name, _)| name.clone())
            .collect();
        for name in stale_views {
            self.core.views.remove(&name);
            self.core.views_through.remove(&name);
        }
        for (name, folded) in to_refold {
            self.core.views_through.remove(&name);
            self.core.views.insert(name, folded);
        }

        self.core
            .bundle_notifications
            .retain(|_, owner| owner != bundle);
        for id in incoming_rule_ids {
            self.core.bundle_notifications.insert(id, bundle.to_owned());
        }
        if let Some(next) = next_router.as_mut() {
            let retain_changed = self
                .core
                .router
                .as_ref()
                .is_some_and(|prev| prev.retain_signature() != next.retain_signature());
            if retain_changed {
                refold_router(self, next)?;
                self.core.views_through.remove(crate::notify::VIEW);
            } else if let Some(prev) = self.core.router.take() {
                next.fold = prev.fold;
                next.contexts = prev.contexts;
            }
        }
        self.core.router = next_router;
        Ok(())
    }
}

pub(crate) fn init_views(decls: &[ViewDecl], owners: &BTreeMap<String, String>) -> Views {
    decls
        .iter()
        .map(|v| {
            let owner = owners.get(&v.fold.view).cloned();
            (
                v.fold.view.clone(),
                FoldedView::new_for_bundle(v.clone(), owner),
            )
        })
        .collect()
}

fn refold_views(kernel: &crate::Kernel, target: &mut Views) -> Result<(), crate::KernelError> {
    let empty_through = BTreeMap::new();
    let log = kernel.reader()?;
    let logged = log.after(Seq::ZERO, usize::MAX)?;
    let mut journals: BTreeMap<crate::id::OperationId, Vec<crate::entry::Entry>> = BTreeMap::new();
    for logged in logged {
        let Ok(entry) = logged.entry else {
            for folded in target.values_mut() {
                folded.skip(logged.cursor.seq);
            }
            continue;
        };
        let journal = journals.entry(entry.operation).or_default();
        journal.push(entry.clone());
        let Ok(record) = crate::operation::fold(journal) else {
            continue;
        };
        if let crate::entry::Body::Result(result) = &entry.body {
            let artifact = |r| log.artifact(r).ok().flatten();
            crate::kernel::fold_views(
                target,
                None,
                &kernel.core.registry,
                &record,
                result,
                (entry.at, logged.cursor.seq, began(journal), &empty_through),
                &artifact,
                None,
            );
        }
    }
    Ok(())
}

fn refold_router(
    kernel: &crate::Kernel,
    target: &mut crate::notify::Router,
) -> Result<(), crate::KernelError> {
    let empty_through = BTreeMap::new();
    let log = kernel.reader()?;
    let logged = log.after(Seq::ZERO, usize::MAX)?;
    let mut journals: BTreeMap<crate::id::OperationId, Vec<crate::entry::Entry>> = BTreeMap::new();
    let mut last_at = None;
    for logged in logged {
        let Ok(entry) = logged.entry else {
            target.fold.skip(logged.cursor.seq);
            for fold in target.contexts.values_mut() {
                fold.skip(logged.cursor.seq);
            }
            continue;
        };
        last_at = Some(last_at.map_or(entry.at, |prev: jiff::Timestamp| prev.max(entry.at)));
        let journal = journals.entry(entry.operation).or_default();
        journal.push(entry.clone());
        let Ok(record) = crate::operation::fold(journal) else {
            continue;
        };
        let artifact = |r| log.artifact(r).ok().flatten();
        crate::kernel::fold_notifications(
            Some(target),
            &empty_through,
            &record,
            journal,
            &entry,
            logged.cursor.seq,
            &artifact,
        );
    }
    if let Some(at) = last_at {
        let _ = target.prune_expired(at);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use serde_json::{Map, json};

    use crate::effect::{Effect, EffectCall, EffectFuture, Execute, Receipt};
    use crate::error::EffectError;
    use crate::fold::FoldSpec;
    use crate::id::RngIds;
    use crate::kernel::{Kernel, KernelConfig, ViewDecl, ViewRequest};
    use crate::notify::{Clause, NotificationRule, Predicate, RuleSource, Side};
    use crate::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
    use crate::principal::CapabilityName;
    use crate::registry::{CapabilityDecl, RegistryBuilder, SchemaDoc};

    #[derive(Debug)]
    struct Noop;

    impl Execute for Noop {
        fn execute<'a>(
            &'a self,
            _call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            Box::pin(async {
                Ok(Receipt {
                    provider: "test".into(),
                    native: json!({}),
                    output: Map::new(),
                    summary: "ok".into(),
                    resource_generation: None,
                })
            })
        }
    }

    fn allow_all() -> Policy {
        let yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow, when: {principal: '*', action: '*'}, effect: allow}\n";
        Policy {
            layers: vec![
                Layer::shipped("test").unwrap(),
                Layer::parse("policy.yaml", yaml).unwrap(),
            ],
            ceilings: BTreeMap::new(),
            saved: Saved::new(
                "approvals",
                vec![SavedPattern {
                    scope: LayerName::User,
                    principal: "*@*".into(),
                    action: "*".into(),
                    resources: vec!["*".into()],
                    context: Default::default(),
                }],
            )
            .unwrap(),
            evaluator: sw_digest::digest("{}").unwrap(),
        }
    }

    fn view_decl(name: &str, cap: &str) -> ViewDecl {
        ViewDecl::new(
            FoldSpec {
                view: name.into(),
                key: "/id".into(),
                replace: false,
                stale_seconds: None,
                unavailable_seconds: None,
            },
            CapabilityName::new(cap).unwrap(),
            "/rows",
        )
    }

    fn rule_decl(id: &str, cap: &str) -> NotificationRule {
        NotificationRule {
            id: id.into(),
            source: RuleSource::Capability(CapabilityName::new(cap).unwrap()),
            key: "item:{id}".into(),
            rows: "/rows".into(),
            alert_when: Predicate(vec![Clause::In {
                side: Side::Current,
                field: "state".into(),
                values: vec!["failed".into()],
            }]),
            keep: vec!["state".into()],
            show: vec!["id".into()],
            refetch: None,
            message: None,
            retain: None,
        }
    }

    #[test]
    fn replace_bundle_declarations_removes_dropped_views_and_rules_and_rejects_collisions() {
        let now: jiff::Timestamp = "2026-11-29T00:00:00Z".parse().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let schema = SchemaDoc::parse(r#"{"type":"object","additionalProperties":true}"#).unwrap();
        let mut builder = RegistryBuilder::new(1);
        builder
            .register(CapabilityDecl::new(
                CapabilityName::new("acme.read.v1").unwrap(),
                schema.clone(),
                schema,
                Effect::RepeatableRead(Arc::new(Noop)),
                "test",
            ))
            .unwrap();
        let registry = builder.build().unwrap();

        let config = KernelConfig {
            views: vec![
                view_decl("host-v", "acme.read.v1"),
                view_decl("acme-v1", "acme.read.v1"),
            ],
            bundle_views: BTreeMap::from([("acme-v1".into(), "acme".into())]),
            notifications: vec![
                rule_decl("host-rule", "acme.read.v1"),
                rule_decl("acme-rule-1", "acme.read.v1"),
            ],
            bundle_notifications: BTreeMap::from([("acme-rule-1".into(), "acme".into())]),
            ..KernelConfig::default()
        };

        let (mut kernel, _) = Kernel::open(
            &dir.path().join("store.db"),
            registry,
            allow_all(),
            config,
            Box::new(RngIds::seeded(99)),
            now,
        )
        .unwrap();

        assert!(kernel.core.views.contains_key("acme-v1"));
        assert!(
            kernel
                .core
                .router
                .as_ref()
                .unwrap()
                .rules()
                .any(|r| r.id == "acme-rule-1")
        );

        // Upgrade acme: replace acme-v1 with acme-v2 and withdraw all notification rules ([]).
        kernel
            .replace_bundle_declarations("acme", vec![view_decl("acme-v2", "acme.read.v1")], vec![])
            .expect("replace bundle declarations");
        assert!(!kernel.core.views.contains_key("acme-v1"));
        assert!(kernel.core.views.contains_key("acme-v2"));
        assert!(kernel.core.views.contains_key("host-v"));
        assert!(
            kernel
                .view(
                    ViewRequest {
                        view: "acme-v1".into(),
                        ..ViewRequest::default()
                    },
                    now,
                )
                .is_err(),
            "removed bundle View must no longer be served"
        );
        let rule_ids: Vec<&str> = kernel
            .core
            .router
            .as_ref()
            .unwrap()
            .rules()
            .map(|r| r.id.as_str())
            .collect();
        assert_eq!(rule_ids, vec!["host-rule"]);

        // Collision with host-owned View fails atomically without removing acme-v2.
        let err = kernel
            .replace_bundle_declarations("acme", vec![view_decl("host-v", "acme.read.v1")], vec![])
            .expect_err("host View collision must fail");
        assert!(err.to_string().contains("host-v"));
        assert!(kernel.core.views.contains_key("acme-v2"));

        // Collision with host-owned notification rule fails atomically without removing acme-v2.
        let err = kernel
            .replace_bundle_declarations(
                "acme",
                vec![],
                vec![rule_decl("host-rule", "acme.read.v1")],
            )
            .expect_err("host rule collision must fail");
        assert!(err.to_string().contains("host-rule"));
        assert!(kernel.core.views.contains_key("acme-v2"));
    }
}
