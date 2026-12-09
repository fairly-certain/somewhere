//! Bundles in the registry and the modules that run them (capabilities.md, "Registration and
//! discovery" and "Module lifecycle"). The composition's registry is the built-in bundle,
//! whose digest the composition root generates from its registrations; every other bundle
//! is offered by a [`BundleSource`] and loaded, withheld and unloaded by the daemon's own
//! lifecycle Operations, `kernel.module.start.v1`, `drain`, `stop` and `uninstall`. The
//! kernel folds each of their results into the module's standing, [`ModuleAt`], so the
//! `modules` View and what the registry admits are a fold of the log, rebuilt the same on
//! every open. Loading, upgrading and unloading each move the registry Generation once; an
//! Operation pins the bundle Generation of the capability it runs, keeps it until it
//! settles, and runs under that Generation's handler even after an upgrade replaced it.
//!
//! The readings picked where the design is open:
//!
//! - A lifecycle change is checked at admission, so a refused one records nothing, as a
//!   refused submission records nothing: a start whose capability another bundle or this
//!   build already registers (`SW_BUNDLE_COLLISION`), an upgrade that changes a kept
//!   capability's input schema (`SW_BUNDLE_SCHEMA_INCOMPATIBLE`), a start whose required
//!   capability is not ready (`SW_MODULE_DEPENDENCY_MISSING`), and a stop or uninstall
//!   while an Operation in flight pins one of the bundle's capabilities
//!   (`SW_MODULE_RETAINED`). Go recorded a refused change as a failed Operation and made
//!   a stop wait for the Operations in flight.
//! - The handler does the host's work, a process spawned or a start hook run, and answers
//!   the module's row as its output's `module` member. A start's row names the digest it
//!   started, which the kernel loads
//!   from the source; a stop that names a failure leaves the module failed with its
//!   registrations kept, so recovery still finds the handler.
//! - A module whose host holds something while it runs, a process or a start hook's handles,
//!   is withheld as starting after a restart until a start in this epoch settles: a ready
//!   one refuses with `SW_MODULE_STARTING`, a draining one keeps refusing as draining.
//!   That start keeps the standing it found, so a draining module started again stays
//!   draining.
//! - A capability's requirements are its bundle's. Before each run the kernel hands the
//!   handler the ones that are not ready ([`crate::EffectCall::missing`]), and the handler
//!   pauses on `capability:<id>:ready`, which a start that loads that capability announces
//!   to every Operation waiting on it.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sw_digest::{Bundle as BundleKind, Digest};

use crate::effect::{Effect, Execute};
use crate::entry::{Admitted, Body, NewEntry, ResultRecorded};
use crate::error::{Code, Refusal};
use crate::id::OperationId;
use crate::intent::Intent;
use crate::lease::{Mode, ResourceKind};
use crate::operation::Operation;
use crate::principal::CapabilityName;
use crate::reason::{self, Reason};
use crate::registry::{CapabilityDecl, LeaseDecl, Registry, RegistryError, SchemaDoc};
use crate::state::{TerminalKind, WaitSubject};

/// The lifecycle capabilities, the daemon's own.
pub const START: &str = "kernel.module.start.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): the kernel's own name, which no registry row gives
// ast-grep-ignore: no-capability-literal-rust -- home(names): the kernel's own name, which no registry row gives
pub const DRAIN: &str = "kernel.module.drain.v1";
// ast-grep-ignore: no-capability-literal-rust -- home(names): the kernel's own name, which no registry row gives
pub const STOP: &str = "kernel.module.stop.v1";
// ast-grep-ignore: no-capability-literal-rust -- home(names): the kernel's own name, which no registry row gives
pub const UNINSTALL: &str = "kernel.module.uninstall.v1";
// ast-grep-ignore: no-capability-literal-rust -- home(names): the kernel's own name, which no registry row gives
pub const UPGRADE: &str = "kernel.module.upgrade.v1";

/// The `modules` View's name.
pub const VIEW: &str = "modules";

/// Where a bundle's capabilities run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Host {
    Compiled,
    Subprocess,
    Component,
}

impl Host {
    pub fn as_str(self) -> &'static str {
        match self {
            Host::Compiled => "compiled",
            Host::Subprocess => "subprocess",
            Host::Component => "component",
        }
    }
}

/// One bundle Generation as its source offers it: its manifest's identity, its host, what
/// it requires, whether its host holds something while it runs, the renderer each
/// capability names, and each capability's declaration with its handler.
#[derive(Debug, Clone)]
pub struct Bundle {
    pub id: String,
    pub version: String,
    pub digest: Digest<BundleKind>,
    pub host: Host,
    pub requires: Vec<CapabilityName>,
    // ast-grep-ignore: no-new-state-flag -- ok(flag): a declared property of the bundle
    pub holds: bool,
    pub renderers: BTreeMap<CapabilityName, String>,
    pub decls: Vec<CapabilityDecl>,
}

impl Bundle {
    /// The bundle as `id@version`.
    pub fn reference(&self) -> String {
        format!("{}@{}", self.id, self.version)
    }
}

/// A Generation a source offers, without its code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offered {
    pub id: String,
    pub version: String,
    pub digest: Digest<BundleKind>,
}

/// A scoped bundle failure observed outside a succeeded lifecycle transition (such as a
/// malformed boot-rejected install or a Context-scoped start refusal).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleFailure {
    pub bundle: String,
    pub context: Option<crate::context::ContextId>,
    pub attempted_digest: Option<String>,
    pub running_digest: Option<String>,
    pub input_revision: Option<String>,
    pub reason: Reason,
    pub detail: String,
    pub since: Timestamp,
    pub attempts: u32,
}

/// The bundles this daemon can run: the compiled ones and the ones installed beside its
/// configuration. A source builds a Generation's declarations when the kernel asks, at a
/// start's admission and when its result is folded.
pub trait BundleSource: Send + Sync + fmt::Debug {
    fn offered(&self) -> Vec<Offered>;
    fn bundle(&self, digest: &Digest<BundleKind>) -> Option<Bundle>;
    /// Scoped boot-scan or runtime failure records surfaced in the `modules` View without
    /// fabricating fake lifecycle `OperationId`s.
    fn boot_failures(&self) -> Vec<BundleFailure> {
        Vec::new()
    }
    /// Context-scoped failure lookup so single-Context `modules` View reads avoid host-wide scans.
    fn boot_failures_for_context(
        &self,
        _context: Option<&crate::context::ContextId>,
    ) -> Vec<BundleFailure> {
        self.boot_failures()
    }
}

/// The built-in bundle: the digest of the manifest the composition root generates from its
/// registrations, and its `id@version`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Builtin {
    pub digest: Digest<BundleKind>,
    pub reference: String,
}

/// The handlers of the four lifecycle capabilities, which a composition's module host
/// supplies: each does the host's work and answers the module's row.
#[derive(Clone)]
pub struct ModuleHandlers {
    pub start: Arc<dyn Execute>,
    pub drain: Arc<dyn Execute>,
    pub stop: Arc<dyn Execute>,
    pub uninstall: Arc<dyn Execute>,
}

impl fmt::Debug for ModuleHandlers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ModuleHandlers")
    }
}

/// A lifecycle Intent's arguments: the bundle, the digest a start names, and the failure a
/// stop the daemon submits after an exit carries.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Arguments {
    pub bundle: String,
    #[serde(default)]
    pub digest: Option<String>,
    #[serde(default)]
    pub failure: Option<Failure>,
}

/// Why a module failed while it ran: the start Operation whose host ended, the reason and
/// a sentence.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Failure {
    pub start: String,
    pub reason: String,
    pub detail: String,
}

/// Which lifecycle change a capability is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Start,
    Drain,
    Stop,
    Uninstall,
}

impl Change {
    pub fn of(capability: &str) -> Option<Change> {
        match capability {
            START => Some(Change::Start),
            DRAIN => Some(Change::Drain),
            STOP => Some(Change::Stop),
            UNINSTALL => Some(Change::Uninstall),
            _ => None,
        }
    }
}

/// A loaded Generation: what it registers and how.
#[derive(Debug, Clone)]
pub(crate) struct Loaded {
    pub(crate) id: String,
    pub(crate) version: String,
    pub(crate) digest: Digest<BundleKind>,
    pub(crate) host: Host,
    pub(crate) requires: Vec<CapabilityName>,
    // ast-grep-ignore: no-new-state-flag -- ok(flag): a declared property of the bundle
    pub(crate) holds: bool,
    pub(crate) renderers: BTreeMap<CapabilityName, String>,
    pub(crate) decls: BTreeMap<CapabilityName, Arc<CapabilityDecl>>,
}

impl Loaded {
    fn of(bundle: Bundle) -> Loaded {
        Loaded {
            id: bundle.id,
            version: bundle.version,
            digest: bundle.digest,
            host: bundle.host,
            requires: bundle.requires,
            holds: bundle.holds,
            renderers: bundle.renderers,
            decls: bundle
                .decls
                .into_iter()
                .map(|d| (d.name.clone(), Arc::new(d)))
                .collect(),
        }
    }

    pub(crate) fn reference(&self) -> String {
        format!("{}@{}", self.id, self.version)
    }
}

/// A module's lifecycle (contract `ModuleState`), as an enum with named transitions. The
/// `starting` of a restart is the epoch's [`Modules::restarting`] beside it; `resolving` and
/// `starting` of a first start are the start Operation in flight; a Generation an upgrade
/// replaced is [`Modules::replaced`].
#[derive(Debug, Clone)]
pub(crate) enum ModuleAt {
    /// Known to this build; nothing of it is registered.
    Declared,
    /// Registered and admitting Intents.
    Ready(Loaded),
    /// Admitting nothing new; its Operations in flight finish on their pinned Generation.
    Draining(Loaded),
    /// Drained and its host's handles released; its registrations stay for recovery.
    Stopped(Loaded),
    /// A start failed with nothing loaded, or the module's host ended while it ran, which
    /// keeps its registrations, withheld, for recovery.
    Failed(Option<Loaded>),
}

impl ModuleAt {
    pub(crate) fn name(&self) -> &'static str {
        match self {
            ModuleAt::Declared => "declared",
            ModuleAt::Ready(_) => "ready",
            ModuleAt::Draining(_) => "draining",
            ModuleAt::Stopped(_) => "stopped",
            ModuleAt::Failed(_) => "failed",
        }
    }

    pub(crate) fn loaded(&self) -> Option<&Loaded> {
        match self {
            ModuleAt::Ready(l) | ModuleAt::Draining(l) | ModuleAt::Stopped(l) => Some(l),
            ModuleAt::Failed(l) => l.as_ref(),
            ModuleAt::Declared => None,
        }
    }

    /// `start`: the Generation registered and admitting, and the one it replaced when it
    /// is another.
    fn started(self, loaded: Loaded) -> (ModuleAt, Option<Loaded>) {
        let replaced = self.loaded().filter(|l| l.digest != loaded.digest).cloned();
        (ModuleAt::Ready(loaded), replaced)
    }

    /// `restarted`: a held module started again in a new epoch keeps the standing it had.
    fn restarted(self) -> ModuleAt {
        self
    }

    /// `drain`: a ready module admits nothing new.
    fn drained(self) -> ModuleAt {
        match self {
            ModuleAt::Ready(l) => ModuleAt::Draining(l),
            other @ (ModuleAt::Declared
            | ModuleAt::Draining(_)
            | ModuleAt::Stopped(_)
            | ModuleAt::Failed(_)) => other,
        }
    }

    /// `stop`: a ready or draining module releases its host's handles.
    fn stopped(self) -> ModuleAt {
        match self {
            ModuleAt::Ready(l) | ModuleAt::Draining(l) => ModuleAt::Stopped(l),
            other @ (ModuleAt::Declared | ModuleAt::Stopped(_) | ModuleAt::Failed(_)) => other,
        }
    }

    /// `fail`: the host ended or a start failed; what was registered stays, withheld.
    fn failed(self) -> ModuleAt {
        match self {
            ModuleAt::Ready(l) | ModuleAt::Draining(l) | ModuleAt::Stopped(l) => {
                ModuleAt::Failed(Some(l))
            }
            ModuleAt::Failed(l) => ModuleAt::Failed(l),
            ModuleAt::Declared => ModuleAt::Failed(None),
        }
    }

    /// `uninstall`: nothing registered; the Generation it unloads.
    fn uninstalled(self) -> (ModuleAt, Option<Loaded>) {
        let unloaded = self.loaded().cloned();
        (ModuleAt::Declared, unloaded)
    }
}

/// A loaded capability as Discover lists it: its declaration, its bundle as `id@version`
/// and digest, its host and the renderer it names.
#[derive(Debug, Clone)]
pub(crate) struct Listed {
    pub(crate) decl: Arc<CapabilityDecl>,
    pub(crate) reference: String,
    pub(crate) digest: Digest<BundleKind>,
    pub(crate) host: Host,
    pub(crate) renderer: Option<String>,
}

/// One module: its standing and the row's bookkeeping.
#[derive(Debug, Clone)]
pub(crate) struct Module {
    pub(crate) at: ModuleAt,
    /// The Generation the row last named, kept once a module is uninstalled.
    pub(crate) last: Option<Loaded>,
    /// The Generation digest a failed start attempted, preserved even when no longer offered.
    pub(crate) attempted_digest: Option<Digest<BundleKind>>,
    /// Non-default Context scoping a Context-private module row; `None` for shared/default rows.
    pub(crate) context: Option<crate::context::ContextId>,
    pub(crate) generation: u64,
    pub(crate) registry: u64,
    pub(crate) operation: OperationId,
    pub(crate) changed_at: Timestamp,
    pub(crate) previous: Option<Digest<BundleKind>>,
    pub(crate) reason: Option<String>,
    pub(crate) detail: Option<String>,
    pub(crate) isolation: Option<Value>,
}

/// Every module the log has changed, the Generations upgrades replaced, the registry moves
/// they made, and the modules a restart withholds until they are started again.
#[derive(Debug, Default)]
pub(crate) struct Modules {
    pub(crate) source: Option<Arc<dyn BundleSource>>,
    pub(crate) builtin: Option<Builtin>,
    // ast-grep-ignore: no-new-state-flag -- ok(flag): a configuration switch, set once
    pub(crate) enabled: bool,
    /// Lifecycle rows keyed by `(ContextId, bundle_id)` so Context A's `ready` state never
    /// masks Context B's failure and `modules` View reads one Context in O(log N + k).
    pub(crate) rows: BTreeMap<(crate::context::ContextId, String), Module>,
    /// Generations an upgrade or an uninstall replaced, whose handlers Operations pinned to
    /// them still run under.
    pub(crate) replaced: BTreeMap<Digest<BundleKind>, Loaded>,
    moves: u64,
    /// Held `(ContextId, bundle_id)` rows found ready or draining at open, until a start
    /// settles in this epoch.
    pub(crate) restarting: BTreeSet<(crate::context::ContextId, String)>,
}

/// Why a module refuses a new Intent for one of its capabilities.
pub(crate) fn withheld(
    at: &ModuleAt,
    restarting: bool,
    cap: &str,
    suffix: &str,
) -> Option<Refusal> {
    let (reason, what) = match at {
        ModuleAt::Ready(_) if restarting => (
            reason::SW_MODULE_STARTING,
            "is starting again after the daemon restarted",
        ),
        ModuleAt::Ready(_) | ModuleAt::Declared => return None,
        ModuleAt::Draining(_) => (reason::SW_MODULE_DRAINING, "is draining"),
        ModuleAt::Stopped(_) => (reason::SW_MODULE_STOPPED, "is stopped"),
        ModuleAt::Failed(_) => (reason::SW_MODULE_FAILED, "failed"),
    };
    let bundle = at.loaded().map(Loaded::reference).unwrap_or_default();
    let msg = format!("{cap} is not admitted: its module {bundle} {what}{suffix}");
    let hint = "Nothing ran. Start the module again with kernel.module.start.v1, or wait until the modules View shows it ready.";
    Some(Refusal::new(Code::Failed, reason, msg).with_hint(hint))
}

impl Modules {
    pub(crate) fn new(source: Option<Arc<dyn BundleSource>>, builtin: Option<Builtin>) -> Self {
        Modules {
            enabled: source.is_some(),
            source,
            builtin,
            ..Modules::default()
        }
    }

    /// The registry Generation: the composition's, moved once by each load, upgrade and
    /// unload.
    pub(crate) fn generation(&self, registry: &Registry) -> u64 {
        registry.generation() + self.moves
    }

    pub(crate) fn provider_in(
        &self,
        context: &crate::context::ContextId,
        capability: &CapabilityName,
    ) -> Option<(&crate::context::ContextId, &Module, &Loaded)> {
        // 1. Exact Context match wins unconditionally so Context A's state/Generation never
        //    masks Context B's state/Generation.
        for (ctx, _, m) in self.rows_for_context(context) {
            if let Some(l) = m.at.loaded().filter(|l| l.decls.contains_key(capability)) {
                return Some((ctx, m, l));
            }
        }
        // 2. If `context` has no explicit row, inherit host-default (`ContextId::default()`).
        if !context.is_default() {
            let default_ctx = crate::context::ContextId::default();
            for (ctx, _, m) in self.rows_for_context(&default_ctx) {
                if let Some(l) = m.at.loaded().filter(|l| l.decls.contains_key(capability)) {
                    return Some((ctx, m, l));
                }
            }
        }
        // 3. When neither `context` nor `default` has a row, allow fallback ONLY if all ready
        //    siblings agree on one unambiguous Generation (never pick an arbitrary sibling).
        let mut unique: Option<(&crate::context::ContextId, &Module, &Loaded)> = None;
        for ((ctx, _), m) in &self.rows {
            let Some(l) = m.at.loaded().filter(|l| l.decls.contains_key(capability)) else {
                continue;
            };
            if !matches!(m.at, ModuleAt::Ready(_))
                || self.restarting.contains(&(ctx.clone(), l.id.clone()))
            {
                continue;
            }
            match unique {
                None => unique = Some((ctx, m, l)),
                Some((_, _, prev)) if prev.digest == l.digest => {}
                Some(_) => return None,
            }
        }
        unique
    }

    /// The declaration of `capability` in the Generation `digest`, loaded or replaced.
    pub(crate) fn pinned(
        &self,
        capability: &CapabilityName,
        digest: &Digest<BundleKind>,
    ) -> Option<Arc<CapabilityDecl>> {
        self.rows
            .values()
            .filter_map(|m| m.at.loaded())
            .chain(self.replaced.values())
            .find(|l| &l.digest == digest)
            .and_then(|l| l.decls.get(capability).cloned())
    }

    pub(crate) fn listed(&self) -> Vec<Listed> {
        let mut seen: BTreeSet<CapabilityName> = BTreeSet::new();
        self.rows
            .values()
            .filter_map(|m| m.at.loaded())
            .flat_map(|l| l.decls.values().map(move |d| (l, d)))
            .filter(|(_, d)| seen.insert(d.name.clone()))
            .map(|(l, d)| Listed {
                decl: d.clone(),
                reference: l.reference(),
                digest: l.digest,
                host: l.host,
                renderer: l.renderers.get(&d.name).cloned(),
            })
            .collect()
    }

    /// The module of `bundle` in `context`, falling back to `default` (or any loaded row)
    /// when `context` inherits a host-wide start.
    fn module(&self, context: &crate::context::ContextId, bundle: &str) -> Option<&Module> {
        if let Some(exact) = self.rows.get(&(context.clone(), bundle.to_owned())) {
            return Some(exact);
        }
        let default_key = (crate::context::ContextId::default(), bundle.to_owned());
        if let Some(def) = self.rows.get(&default_key) {
            return Some(def);
        }
        self.rows
            .iter()
            .find(|((_, id), m)| id == bundle && m.at.loaded().is_some())
            .map(|(_, m)| m)
    }

    /// Withholds every held module the log leaves ready or draining, as the daemon opens.
    pub(crate) fn opened(&mut self) {
        self.restarting = self
            .rows
            .iter()
            .filter(|(_, m)| {
                matches!(m.at, ModuleAt::Ready(ref l) | ModuleAt::Draining(ref l) if l.holds)
            })
            .map(|(key, _)| key.clone())
            .collect();
    }

    /// Folds a lifecycle Operation's result into its `(ContextId, bundle)` module row.
    pub(crate) fn apply(
        &mut self,
        record: &Operation,
        result: &ResultRecorded,
        registry: &Registry,
        at: Timestamp,
    ) {
        let Some(change) = Change::of(record.capability.as_str()) else {
            return;
        };
        let Ok(arguments) = serde_json::from_value::<Arguments>(record.arguments.clone()) else {
            return;
        };
        let succeeded = result.state == TerminalKind::Succeeded;
        let id = arguments.bundle.clone();
        let still_ready_stop = change == Change::Stop
            && succeeded
            && result
                .output
                .get("module")
                .and_then(|m| m.get("state"))
                .and_then(Value::as_str)
                == Some("ready");
        let own_key = (record.context.clone(), id.clone());
        if still_ready_stop && !self.rows.contains_key(&own_key) {
            return;
        }
        let default_key = (crate::context::ContextId::default(), id.clone());
        let key = if !self.rows.contains_key(&own_key)
            && matches!(change, Change::Drain | Change::Stop | Change::Uninstall)
            && arguments.failure.is_none()
            && self.rows.contains_key(&default_key)
        {
            default_key
        } else {
            own_key
        };
        let inherited_loaded = if !self.rows.contains_key(&key) && arguments.failure.is_some() {
            self.module(&record.context, &id)
                .and_then(|m| m.at.loaded())
                .cloned()
        } else {
            None
        };
        let module = self.rows.remove(&key);
        let mut module = module.unwrap_or(Module {
            at: inherited_loaded
                .map(ModuleAt::Ready)
                .unwrap_or(ModuleAt::Declared),
            last: None,
            attempted_digest: None,
            context: Some(key.0.clone()),
            generation: 0,
            registry: 0,
            operation: record.id,
            changed_at: at,
            previous: None,
            reason: None,
            detail: None,
            isolation: None,
        });
        module.context = Some(key.0.clone());
        let restarting = self.restarting.remove(&key);
        let mut at_now = std::mem::replace(&mut module.at, ModuleAt::Declared);
        let mut moved = false;
        module.reason = None;
        module.detail = None;
        match (change, succeeded) {
            (Change::Start, true) => {
                let started = result
                    .output
                    .get("module")
                    .and_then(|m| m.get("digest"))
                    .and_then(Value::as_str)
                    .and_then(|d| d.parse::<Digest<BundleKind>>().ok())
                    .and_then(|d| self.source.as_ref().and_then(|s| s.bundle(&d)));
                match started {
                    Some(bundle) if bundle.id == id => {
                        let same = at_now.loaded().is_some_and(|l| l.digest == bundle.digest);
                        if same && restarting {
                            at_now = at_now.restarted();
                        } else if same {
                            at_now = at_now.started(Loaded::of(bundle)).0;
                        } else {
                            let (next, replaced) = at_now.started(Loaded::of(bundle));
                            if let Some(old) = replaced {
                                module.previous = Some(old.digest);
                                self.replaced.insert(old.digest, old);
                            }
                            at_now = next;
                            moved = true;
                        }
                        module.isolation = result
                            .output
                            .get("module")
                            .and_then(|m| m.get("isolation"))
                            .cloned();
                        module.attempted_digest = None;
                    }
                    _ => {
                        at_now = at_now.failed();
                        module.reason = Some(reason::SW_BUNDLE_UNKNOWN.to_string());
                        module.detail =
                            Some("the start named a Generation this build does not offer".into());
                    }
                }
            }
            (Change::Start, false) => {
                // A failed upgrade leaves the ready Generation as it was; any other failed
                // start leaves the module failed.
                if restarting || !matches!(at_now, ModuleAt::Ready(_)) {
                    at_now = at_now.failed();
                }
                // A first start that failed still names the Generation it tried, so the row
                // says which (even if that digest is later replaced on disk before reopen).
                if module.last.is_none() {
                    module.last = self.attempted(&arguments);
                }
                module.attempted_digest = arguments
                    .digest
                    .as_deref()
                    .and_then(|d| d.parse::<Digest<BundleKind>>().ok())
                    .or_else(|| module.last.as_ref().map(|l| l.digest))
                    .or_else(|| {
                        self.source.as_ref().and_then(|s| {
                            s.offered()
                                .into_iter()
                                .find(|o| o.id == id)
                                .map(|o| o.digest)
                        })
                    });
                if let Some(error) = &result.error {
                    module.reason = Some(error.reason.to_string());
                    module.detail = Some(error.message.clone());
                }
            }
            (Change::Drain, true) => at_now = at_now.drained(),
            (Change::Stop, true) => {
                let still_ready = result
                    .output
                    .get("module")
                    .and_then(|m| m.get("state"))
                    .and_then(Value::as_str)
                    == Some("ready");
                match &arguments.failure {
                    _ if still_ready => {}
                    Some(failure) => {
                        at_now = at_now.failed();
                        module.reason = Some(failure.reason.clone());
                        module.detail = Some(failure.detail.clone());
                    }
                    None => at_now = at_now.stopped(),
                }
            }
            (Change::Uninstall, true) => {
                let (next, unloaded) = at_now.uninstalled();
                if let Some(old) = unloaded {
                    self.replaced.insert(old.digest, old);
                    moved = true;
                }
                at_now = next;
            }
            (Change::Drain | Change::Stop | Change::Uninstall, false) => {
                if let Some(error) = &result.error {
                    module.reason = Some(error.reason.to_string());
                    module.detail = Some(error.message.clone());
                }
            }
        }
        if moved {
            self.moves += 1;
        }
        if let Some(l) = at_now.loaded() {
            module.last = Some(l.clone());
        }
        module.at = at_now;
        module.generation += 1;
        module.registry = self.generation(registry);
        module.operation = record.id;
        module.changed_at = at;
        self.rows.insert(key, module);
    }

    /// The Generation a start named: its digest, or the only one offered of its bundle.
    fn attempted(&self, arguments: &Arguments) -> Option<Loaded> {
        let source = self.source.as_ref()?;
        let digest = match &arguments.digest {
            Some(text) => text.parse::<Digest<BundleKind>>().ok()?,
            None => {
                let offered: Vec<Offered> = source
                    .offered()
                    .into_iter()
                    .filter(|o| o.id == arguments.bundle)
                    .collect();
                match offered.as_slice() {
                    [only] => only.digest,
                    _ => return None,
                }
            }
        };
        source.bundle(&digest).map(Loaded::of)
    }

    pub(crate) fn iter_rows(
        &self,
    ) -> impl Iterator<Item = (&crate::context::ContextId, &String, &Module)> {
        self.rows.iter().map(|((ctx, id), m)| (ctx, id, m))
    }

    /// Iterates only module rows belonging to `context` in O(log N + k) via BTreeMap range scan.
    pub(crate) fn rows_for_context<'a>(
        &'a self,
        context: &crate::context::ContextId,
    ) -> impl Iterator<Item = (&'a crate::context::ContextId, &'a String, &'a Module)> {
        let target = context.clone();
        self.rows
            .range((target.clone(), String::new())..)
            .take_while(move |((ctx, _), _)| *ctx == target)
            .map(|((ctx, id), m)| (ctx, id, m))
    }

    pub(crate) fn is_restarting(&self, context: &crate::context::ContextId, id: &str) -> bool {
        self.restarting.contains(&(context.clone(), id.to_owned()))
    }

    pub(crate) fn is_capability_ready(
        &self,
        capability: &CapabilityName,
        registry: &Registry,
    ) -> bool {
        self.ready_in(&crate::context::ContextId::default(), capability, registry)
    }

    pub(crate) fn to_restart(&self) -> Vec<(String, Digest<BundleKind>)> {
        self.restarting
            .iter()
            .filter_map(|k| {
                self.rows
                    .get(k)
                    .and_then(|m| m.at.loaded())
                    .map(|l| (k.1.clone(), l.digest))
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }
}

fn refused(reason: Reason, message: String, hint: &str) -> Refusal {
    Refusal::new(Code::Failed, reason, message).with_hint(hint)
}

use crate::bundle_view::{retained, retaining};

/// The Generation a start names: its digest, the one loaded, or the only one offered.
fn generation_of(
    modules: &Modules,
    source: &dyn BundleSource,
    context: &crate::context::ContextId,
    arguments: &Arguments,
) -> Result<Bundle, Refusal> {
    let offered: Vec<Offered> = source
        .offered()
        .into_iter()
        .filter(|o| o.id == arguments.bundle)
        .collect();
    let unknown = |message: String| {
        refused(
            reason::SW_MODULE_UNKNOWN,
            message,
            "Read the modules View and the bundles installed beside config.toml.",
        )
    };
    let digest = match &arguments.digest {
        Some(text) => text
            .parse::<Digest<BundleKind>>()
            .ok()
            .filter(|d| offered.iter().any(|o| &o.digest == d))
            .ok_or_else(|| {
                unknown(format!(
                    "{} has no Generation {text} this build can run",
                    arguments.bundle
                ))
            })?,
        None => match modules
            .module(context, &arguments.bundle)
            .and_then(|m| m.at.loaded())
        {
            Some(loaded) if offered.iter().any(|o| o.digest == loaded.digest) => loaded.digest,
            _ => match offered.as_slice() {
                [only] => only.digest,
                [] => {
                    return Err(unknown(format!(
                        "no bundle {} is compiled in or installed",
                        arguments.bundle
                    )));
                }
                _ => {
                    return Err(refused(
                        reason::SW_MODULE_STATE,
                        format!(
                            "{} has {} Generations; name the digest to start",
                            arguments.bundle,
                            offered.len()
                        ),
                        "Name the digest of the Generation to start.",
                    ));
                }
            },
        },
    };
    source
        .bundle(&digest)
        .ok_or_else(|| unknown(format!("{digest} could not be built")))
}

/// A lifecycle Intent checked before it is accepted: what it changes must be possible now.
pub(crate) fn admit<'a>(
    modules: &Modules,
    registry: &Registry,
    records: impl Iterator<Item = &'a Operation> + Clone,
    intent: &Intent,
) -> Result<(), Refusal> {
    let Some(change) = Change::of(intent.capability.as_str()) else {
        return Ok(());
    };
    let arguments: Arguments = serde_json::from_value(intent.arguments.clone()).map_err(|e| {
        Refusal::new(
            Code::Failed,
            reason::SW_ARGUMENTS_INVALID,
            format!("the arguments: {e}"),
        )
    })?;
    let Some(source) = modules.source.as_deref() else {
        return Err(Refusal::new(
            Code::UnknownCapability,
            reason::SW_CAPABILITY_UNKNOWN,
            "this daemon runs no bundles",
        ));
    };
    let module = modules.module(&intent.context, &arguments.bundle);
    let loaded = module.and_then(|m| m.at.loaded());
    let state = |want: &str| {
        refused(
            reason::SW_MODULE_STATE,
            format!(
                "{} is {}; {want}",
                arguments.bundle,
                module.map_or("declared", |m| m.at.name())
            ),
            "Read the modules View for the module's state.",
        )
    };
    match change {
        Change::Start => {
            let bundle = generation_of(modules, source, &intent.context, &arguments)?;
            let reference = bundle.reference();
            let missing: Vec<String> = bundle
                .requires
                .iter()
                .filter(|r| !modules.ready_in(&intent.context, r, registry))
                .map(ToString::to_string)
                .collect();
            if !missing.is_empty() {
                return Err(refused(
                    reason::SW_MODULE_DEPENDENCY_MISSING,
                    format!(
                        "{reference} requires {}, which is not ready",
                        missing.join(", ")
                    ),
                    "Nothing was loaded. Start the module that provides it first.",
                ));
            }
            for decl in &bundle.decls {
                let held_by = if decl.name.as_str().starts_with("kernel.")
                    || registry.get(&decl.name).is_some()
                {
                    Some("this build".to_owned())
                } else {
                    modules
                        .provider_in(&intent.context, &decl.name)
                        .filter(|(_, _, l)| l.id != bundle.id)
                        .map(|(_, _, l)| l.reference())
                };
                if let Some(held_by) = held_by {
                    return Err(refused(
                        reason::SW_BUNDLE_COLLISION,
                        format!(
                            "{reference} cannot load: {} is registered by {held_by}",
                            decl.name
                        ),
                        "Nothing from the bundle was loaded. Load order never replaces an implementation; give the capability another ID.",
                    ));
                }
            }
            if let Some(old) = loaded.filter(|l| l.digest != bundle.digest) {
                let kept: BTreeMap<&CapabilityName, &CapabilityDecl> =
                    bundle.decls.iter().map(|d| (&d.name, d)).collect();
                for (name, decl) in &old.decls {
                    if let Some(new) = kept.get(name)
                        && new.input.digest() != decl.input.digest()
                    {
                        return Err(refused(
                            reason::SW_BUNDLE_SCHEMA_INCOMPATIBLE,
                            format!(
                                "{reference} cannot load: it changes {name}'s input schema from {}'s",
                                old.reference()
                            ),
                            "Nothing from the bundle was loaded. An incompatible input schema is a new registration under a new version suffix.",
                        ));
                    }
                }
                let dropped: BTreeSet<&CapabilityName> =
                    old.decls.keys().filter(|n| !kept.contains_key(n)).collect();
                let held = retaining(records, &old.digest, &dropped);
                if let Some(refusal) = retained(&old.reference(), &held) {
                    return Err(refusal);
                }
            }
            Ok(())
        }
        Change::Drain => match module.map(|m| &m.at) {
            Some(ModuleAt::Ready(_) | ModuleAt::Draining(_)) => Ok(()),
            _ => Err(state("only a ready module drains")),
        },
        Change::Stop | Change::Uninstall => {
            let Some(loaded) = loaded else {
                return match change {
                    Change::Uninstall if module.is_some() => Ok(()),
                    Change::Start | Change::Drain | Change::Stop | Change::Uninstall => {
                        Err(state("nothing of it is loaded"))
                    }
                };
            };
            if change == Change::Stop
                && arguments.failure.is_none()
                && !matches!(
                    module.map(|m| &m.at),
                    Some(ModuleAt::Ready(_) | ModuleAt::Draining(_))
                )
            {
                return Err(state("only a ready or draining module stops"));
            }
            if change == Change::Stop && arguments.failure.is_some() {
                return Ok(());
            }
            let names: BTreeSet<&CapabilityName> = loaded.decls.keys().collect();
            let held = retaining(records, &loaded.digest, &names);
            match retained(&loaded.reference(), &held) {
                Some(refusal) => Err(refusal),
                None => Ok(()),
            }
        }
    }
}

/// Wakes every Operation waiting on a capability a start just made ready: an admitted
/// event naming `capability:<id>:ready` on each waiter's journal, in the transaction that
/// records the start's result.
pub(crate) fn announce(
    wake: &crate::wake::WakeIndex,
    source: Option<&dyn BundleSource>,
    output: &Map<String, Value>,
    now: Timestamp,
) -> Result<Vec<NewEntry>, crate::entry::TooLarge> {
    let Some(bundle) = output
        .get("module")
        .and_then(|m| m.get("digest"))
        .and_then(Value::as_str)
        .and_then(|d| d.parse::<Digest<BundleKind>>().ok())
        .and_then(|d| source.and_then(|s| s.bundle(&d)))
    else {
        return Ok(Vec::new());
    };
    let mut entries = Vec::new();
    for decl in &bundle.decls {
        let Ok(subject) = ready_subject(&decl.name) else {
            continue;
        };
        for waiter in wake.waiting_on(&subject) {
            entries.push(NewEntry::new(
                waiter,
                now,
                Body::Admitted(Admitted::Event {
                    subject: subject.clone(),
                    failed: false,
                }),
            )?);
        }
    }
    Ok(entries)
}

/// `capability:<id>:ready`, which a start that loads the capability announces.
pub fn ready_subject(
    capability: &CapabilityName,
) -> Result<WaitSubject, crate::state::ParseSubjectError> {
    format!("capability:{capability}:ready").parse()
}

const LIFECYCLE_INPUT: &str = r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","required":["bundle"],"additionalProperties":false,"properties":{"bundle":{"type":"string","pattern":"^[a-z][a-z0-9-]*$"},"digest":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"},"failure":{"type":"object","required":["start","reason","detail"],"additionalProperties":false,"properties":{"start":{"type":"string"},"reason":{"type":"string"},"detail":{"type":"string"}}}}}"#;

const LIFECYCLE_OUTPUT: &str = r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","required":["module"],"properties":{"module":{"type":"object","required":["bundle","state"],"properties":{"bundle":{"type":"string"},"version":{"type":"string"},"digest":{"type":"string"},"state":{"type":"string"},"host":{"type":"string"},"isolation":{"type":"object"},"detail":{"type":"string"}}}}}"#;

/// The four lifecycle capabilities over `handlers`: idempotent writes that the kernel runs
/// on the `extensions` bulkhead, each waiting on its module's workflow Lease, so two changes
/// to one module run one after the other.
pub(crate) fn capabilities(
    handlers: &ModuleHandlers,
) -> Result<Vec<CapabilityDecl>, RegistryError> {
    let input = SchemaDoc::parse(LIFECYCLE_INPUT)?;
    let output = SchemaDoc::parse(LIFECYCLE_OUTPUT)?;
    let described = |summary: &str, use_when: &str| crate::describe::Describe {
        summary: summary.into(),
        use_when: Some(use_when.into()),
        example: Some(json!({"bundle": "sw-test-connector"})),
        arguments: crate::describe::arguments(&[
            ("bundle", "The bundle's ID, as the modules View lists it."),
            (
                "digest",
                "For a start: the Generation to start; the only one installed when absent.",
            ),
            (
                "failure",
                "The daemon's own: why a supervised process ended. Never send it.",
            ),
        ]),
        ..Default::default()
    };
    [
        (
            START,
            &handlers.start,
            "Start a bundle's module: resolve, start its host and register its capabilities.",
            "A bundle is installed and its capabilities are needed. The daemon's own.",
        ),
        (
            DRAIN,
            &handlers.drain,
            "Drain a module: refuse new Intents while its Operations in flight finish.",
            "A module must go without failing its work in flight. The daemon's own.",
        ),
        (
            STOP,
            &handlers.stop,
            "Stop a module: release its host once nothing in flight needs it.",
            "A module was drained. The daemon's own.",
        ),
        (
            UNINSTALL,
            &handlers.uninstall,
            "Unload a module's registrations once nothing in flight retains them.",
            "A module is no longer wanted. The daemon's own.",
        ),
    ]
    .into_iter()
    .map(|(name, handler, summary, use_when)| {
        let name = CapabilityName::new(name).map_err(|e| RegistryError::Schema(e.to_string()))?;
        let mut decl = CapabilityDecl::new(
            name,
            input.clone(),
            output.clone(),
            Effect::IdempotentWrite(handler.clone()),
            "extensions",
        );
        decl.leases = vec![
            LeaseDecl::member(
                ResourceKind::Workflow,
                Mode::ExclusiveWrite,
                "/bundle",
                SignedDuration::from_mins(10),
            )
            .naming("the module")
            .waiting(),
        ];
        decl.timeout = SignedDuration::from_mins(2);
        decl.describe = described(summary, use_when);
        Ok(decl)
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn loaded(version: &str) -> Loaded {
        Loaded {
            id: "ext-connector".into(),
            version: version.into(),
            digest: sw_digest::digest(&format!(
                r#"{{"bundle":"ext-connector","version":"{version}"}}"#
            ))
            .unwrap(),
            host: Host::Compiled,
            requires: Vec::new(),
            holds: false,
            renderers: BTreeMap::new(),
            decls: BTreeMap::new(),
        }
    }

    #[test]
    fn a_module_moves_only_by_its_named_transitions() {
        let (ready, replaced) = ModuleAt::Declared.started(loaded("0.1.0"));
        assert_eq!(ready.name(), "ready");
        assert!(replaced.is_none());
        let (upgraded, replaced) = ready.clone().started(loaded("0.2.0"));
        assert_eq!(upgraded.loaded().map(|l| l.version.as_str()), Some("0.2.0"));
        assert_eq!(replaced.map(|l| l.version), Some("0.1.0".into()));
        let draining = upgraded.drained();
        assert_eq!(draining.name(), "draining");
        assert_eq!(draining.clone().drained().name(), "draining");
        assert_eq!(draining.clone().restarted().name(), "draining");
        let stopped = draining.stopped();
        assert_eq!(stopped.name(), "stopped");
        assert_eq!(stopped.clone().drained().name(), "stopped");
        let failed = stopped.failed();
        assert!(matches!(failed, ModuleAt::Failed(Some(_))));
        let (declared, unloaded) = failed.uninstalled();
        assert_eq!(declared.name(), "declared");
        assert!(unloaded.is_some());
        assert!(matches!(
            ModuleAt::Declared.failed(),
            ModuleAt::Failed(None)
        ));
    }

    #[test]
    fn a_withheld_module_refuses_with_its_reason() {
        let ready = ModuleAt::Ready(loaded("0.1.0"));
        assert!(withheld(&ready, false, "ext.http.probe.v1", "").is_none());
        let starting = withheld(&ready, true, "ext.http.probe.v1", "").unwrap();
        assert_eq!(starting.reason, reason::SW_MODULE_STARTING);
        let draining = withheld(&ready.clone().drained(), true, "ext.http.probe.v1", "").unwrap();
        assert_eq!(draining.reason, reason::SW_MODULE_DRAINING);
        assert!(draining.message.contains("ext-connector@0.1.0"));
        let stopped = withheld(&ready.clone().drained().stopped(), false, "x.y.v1", "").unwrap();
        assert_eq!(stopped.reason, reason::SW_MODULE_STOPPED);
        let failed = withheld(&ready.failed(), false, "x.y.v1", " (SW_EXTENSION_DIGEST)").unwrap();
        assert_eq!(failed.reason, reason::SW_MODULE_FAILED);
        assert!(failed.message.contains("SW_EXTENSION_DIGEST"));
    }
}
