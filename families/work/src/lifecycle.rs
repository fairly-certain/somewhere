//! Workspace lifecycle seams, recipe catalog, in-memory work state, E3 `implements`/`focuses`
//! claim builders, and E4 `delivers` subscriber (facts-and-offers.md F6; edges.md E3, E4).
//!
//! Zero compute, network, code-host, ticket or registry kind names appear here (Rule 14).

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_bundle::network_role::{OwnedResource, ServiceTarget};
use sw_bundle::ticket_role::{DynTicketSource, TicketLink, TicketLookupResult};
use sw_conditions::{
    AccessChecker, AccessDecision, ConditionRow, DEFAULT_SCOPE, Recipe, RecipeNeeds,
};
use sw_kernel_types::EffectFuture;

/// Maximum automatic re-plans per waiting step before requiring human action
/// (facts-and-offers.md, "Risks").
pub const MAX_REPLANS: u32 = 2;

/// Built-in org-neutral recipe name installed in [`StaticRecipeCatalog::default`].
pub const DEFAULT_RECIPE_NAME: &str = "default";

/// Returns the built-in org-neutral default recipe used when no organisation pack or explicit
/// recipe overrides it.
pub fn builtin_default_recipe() -> Recipe {
    Recipe {
        recipe: DEFAULT_RECIPE_NAME.into(),
        version: 1,
        scope: DEFAULT_SCOPE.into(),
        capture: false,
        inputs: BTreeMap::new(),
        needs: RecipeNeeds::default(),
        steps: Vec::new(),
        ready: Vec::new(),
        provides: Vec::new(),
    }
}

/// Selects a recipe document from configuration rules (project/component -> recipe name).
pub trait RecipeCatalog: Send + Sync + fmt::Debug {
    fn resolve(
        &self,
        project: Option<&str>,
        components: &[String],
        requested: Option<&str>,
    ) -> Option<Recipe>;
}

/// Static configuration-backed [`RecipeCatalog`].
#[derive(Debug, Clone)]
pub struct StaticRecipeCatalog {
    pub recipes: BTreeMap<String, Recipe>,
    pub project_rules: BTreeMap<String, String>,
    pub component_rules: BTreeMap<String, String>,
    pub default_recipe: Option<String>,
}

impl Default for StaticRecipeCatalog {
    fn default() -> Self {
        Self::empty()
            .with_recipe(builtin_default_recipe())
            .with_default(DEFAULT_RECIPE_NAME)
    }
}

impl StaticRecipeCatalog {
    /// Creates an empty recipe catalog with no built-in default recipe.
    pub fn empty() -> Self {
        Self {
            recipes: BTreeMap::new(),
            project_rules: BTreeMap::new(),
            component_rules: BTreeMap::new(),
            default_recipe: None,
        }
    }

    pub fn with_recipe(mut self, recipe: Recipe) -> Self {
        self.recipes.insert(recipe.recipe.clone(), recipe);
        self
    }

    pub fn with_project_rule(
        mut self,
        project: impl Into<String>,
        recipe: impl Into<String>,
    ) -> Self {
        self.project_rules.insert(project.into(), recipe.into());
        self
    }

    pub fn with_default(mut self, recipe: impl Into<String>) -> Self {
        self.default_recipe = Some(recipe.into());
        self
    }
}

impl RecipeCatalog for StaticRecipeCatalog {
    fn resolve(
        &self,
        project: Option<&str>,
        components: &[String],
        requested: Option<&str>,
    ) -> Option<Recipe> {
        if let Some(name) = requested.filter(|s| !s.is_empty()) {
            return self.recipes.get(name).cloned();
        }
        if let Some(proj) = project
            && let Some(name) = self.project_rules.get(proj)
            && let Some(r) = self.recipes.get(name)
        {
            return Some(r.clone());
        }
        for comp in components {
            if let Some(name) = self.component_rules.get(comp)
                && let Some(r) = self.recipes.get(name)
            {
                return Some(r.clone());
            }
        }
        self.default_recipe
            .as_deref()
            .and_then(|name| self.recipes.get(name))
            .cloned()
    }
}

/// Uncommitted work and local data reported by `work.finish.v1`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UncommittedReport {
    pub dirty_files: usize,
    pub unpushed_commits: usize,
    #[serde(default)]
    pub local_data: Vec<String>,
}

/// Composition-provided hooks bridging `work.*` to network paths, recipe execution, and
/// workspace cleanliness checks without coupling `family-work` to any other family (Rule 5).
pub trait WorkspaceHooks: Send + Sync + fmt::Debug {
    fn establish_network<'a>(
        &'a self,
        attempt_key: &'a str,
        subject: &'a str,
        offer: &'a str,
        instance: &'a str,
        services: &'a [ServiceTarget],
    ) -> EffectFuture<'a, Result<Vec<OwnedResource>, String>>;

    fn release_network<'a>(
        &'a self,
        attempt_key: &'a str,
        subject: &'a str,
        instance: &'a str,
    ) -> EffectFuture<'a, Result<Vec<OwnedResource>, String>>;

    fn apply_recipe<'a>(
        &'a self,
        attempt_key: &'a str,
        subject: &'a str,
        recipe: &'a Recipe,
    ) -> EffectFuture<'a, Result<Vec<ConditionRow>, String>>;

    fn check_uncommitted<'a>(
        &'a self,
        subject: &'a str,
    ) -> EffectFuture<'a, Result<UncommittedReport, String>>;
}

/// Default no-op hooks used when no concrete network/recipe runtime is wired.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopWorkspaceHooks;

impl WorkspaceHooks for NoopWorkspaceHooks {
    fn establish_network<'a>(
        &'a self,
        _attempt_key: &'a str,
        _subject: &'a str,
        _offer: &'a str,
        _instance: &'a str,
        _services: &'a [ServiceTarget],
    ) -> EffectFuture<'a, Result<Vec<OwnedResource>, String>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn release_network<'a>(
        &'a self,
        _attempt_key: &'a str,
        _subject: &'a str,
        _instance: &'a str,
    ) -> EffectFuture<'a, Result<Vec<OwnedResource>, String>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn apply_recipe<'a>(
        &'a self,
        _attempt_key: &'a str,
        _subject: &'a str,
        _recipe: &'a Recipe,
    ) -> EffectFuture<'a, Result<Vec<ConditionRow>, String>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn check_uncommitted<'a>(
        &'a self,
        _subject: &'a str,
    ) -> EffectFuture<'a, Result<UncommittedReport, String>> {
        Box::pin(async { Ok(UncommittedReport::default()) })
    }
}

/// One ticket's workspace lifecycle row folded into the `workspaces` View.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkRecord {
    pub ticket: String,
    pub subject: String,
    pub scope: String,
    pub placement: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_offer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_instance: Option<String>,
    pub recipe: String,
    pub recipe_digest: String,
    pub plan_digest: String,
    pub state: String,
    pub ready: bool,
    #[serde(default)]
    pub owned_resources: Vec<OwnedResource>,
    #[serde(default)]
    pub cleanup_pending: Vec<String>,
    pub replan_count: u32,
    #[serde(default)]
    pub without: Vec<String>,
    #[serde(default)]
    pub preferences: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub focus_owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uncommitted: Option<UncommittedReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention: Option<String>,
    pub implements_claim: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub focuses_claim: Option<Value>,
    pub updated_at: String,
}

type PersistFn = Arc<dyn Fn(&Path, &[u8]) + Send + Sync>;

/// Shared state table tracking active work items by ticket key, optionally backed by a durable
/// JSON state file on disk (and rehydrated from the kernel `workspaces` View across restarts).
#[derive(Default)]
pub struct WorkStore {
    entries: Mutex<BTreeMap<String, WorkRecord>>,
    state_path: Option<PathBuf>,
    persist: Option<PersistFn>,
}

impl fmt::Debug for WorkStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkStore")
            .field("state_path", &self.state_path)
            .finish_non_exhaustive()
    }
}

impl WorkStore {
    /// Opens a file-backed [`WorkStore`] using a caller-supplied durable writer (such as
    /// `sw_store::durable::replace`), loading any previously persisted records from `path`.
    pub fn open_durable(
        path: impl Into<PathBuf>,
        persist: impl Fn(&Path, &[u8]) + Send + Sync + 'static,
    ) -> Self {
        let path = path.into();
        let entries = std::fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<BTreeMap<String, WorkRecord>>(&bytes).ok())
            .unwrap_or_default();
        Self {
            entries: Mutex::new(entries),
            state_path: Some(path),
            persist: Some(Arc::new(persist)),
        }
    }

    pub fn get(&self, ticket: &str) -> Option<WorkRecord> {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(ticket)
            .cloned()
    }

    pub fn upsert(&self, record: WorkRecord) {
        let snapshot = {
            let mut g = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            g.insert(record.ticket.clone(), record);
            self.state_path.as_ref().map(|_| g.clone())
        };
        if let (Some(path), Some(persist), Some(map)) = (&self.state_path, &self.persist, snapshot)
            && let Ok(bytes) = serde_json::to_vec(&map)
        {
            persist(path, &bytes);
        }
    }
}

/// Builds the E3 `implements` claim linking a workspace subject to its canonical ticket.
pub fn implements_claim_value(subject: &str, ticket: &str) -> Value {
    json!({
        "subject": subject,
        "type": "implements",
        "object": {"kind": "reference", "source": "tickets", "id": ticket},
    })
}

/// Builds the E3 `focuses` claim linking an owner Lease or agent run to a workspace subject.
pub fn focuses_claim_value(owner: &str, subject: &str, ticket: &str) -> Value {
    json!({
        "subject": owner,
        "type": "focuses",
        "object": {"kind": "subject", "subject": subject},
        "ticket": ticket,
    })
}

/// Outcome of the E4 `delivers` subscriber linking a change request onto a ticket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum DeliverOutcome {
    Linked {
        ticket: String,
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        decision_id: Option<String>,
    },
    AlreadyLinked {
        ticket: String,
        url: String,
    },
    NeedsApproval {
        resource: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        save_pattern: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        decision_id: Option<String>,
    },
    Denied {
        reason: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        decision_id: Option<String>,
    },
}

/// Track E4 `delivers` subscriber: evaluates the Decision lattice for linking a change request
/// onto `ticket_id`, asks when no approval is saved, and calls `TicketKind::link` at most once
/// idempotently across retries.
pub async fn deliver_change_link(
    tickets: &dyn DynTicketSource,
    access: &dyn AccessChecker,
    attempt_key: &str,
    owner_principal: &str,
    ticket_id: &str,
    link: &TicketLink,
    scope: &str,
) -> Result<DeliverOutcome, String> {
    let destination = format!("tickets:{ticket_id}/link");
    match access.check(owner_principal, &destination, scope) {
        AccessDecision::Ask {
            resource,
            save_pattern,
            decision_id,
        } => Ok(DeliverOutcome::NeedsApproval {
            resource,
            save_pattern,
            decision_id,
        }),
        AccessDecision::Deny {
            reason,
            decision_id,
        } => Ok(DeliverOutcome::Denied {
            reason,
            decision_id,
        }),
        AccessDecision::Allow { decision_id } => {
            if let TicketLookupResult::Linked(_) = tickets
                .lookup(ticket_id, &link.url)
                .await
                .map_err(|e| format!("ticket lookup {ticket_id}: {e}"))?
            {
                return Ok(DeliverOutcome::AlreadyLinked {
                    ticket: ticket_id.to_owned(),
                    url: link.url.clone(),
                });
            }
            tickets
                .link(attempt_key, ticket_id, link)
                .await
                .map_err(|e| format!("ticket link {ticket_id}: {e}"))?;
            Ok(DeliverOutcome::Linked {
                ticket: ticket_id.to_owned(),
                url: link.url.clone(),
                decision_id,
            })
        }
    }
}
