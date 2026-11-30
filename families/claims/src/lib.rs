//! The claims family (edges.md): owns the `claims` View, `claims.assert.v1`,
//! `claims.retract.v1`, and the generic walker `Packet`s (`claims-walk`, `machine-summary`,
//! `work`).
//!
//! No compiled crate in Forge registers Git, ticket, or worktree types; domain plugins and
//! families register claim types and named walks as data in [`ClaimTypeRegistry`], and the
//! walker reads every registered type without naming any of them.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

mod failure;
mod verbs;
mod walker;

use std::sync::Arc;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use sw_claims::{ClaimTypeRegistry, NamedWalk, Reference};
use sw_compose::FamilyRegistrar as Composer;
use sw_kernel_types::{
    CapabilityName, DynamicFeed, FoldSpec, InvalidCapability, PacketDecl, RegistryError,
    ResourceAt, ViewDecl,
};
use sw_verb::{Invalid, Verb, complete, declare};

pub use failure::reason::{self, CLASSES, HINTS};
pub use walker::WalkPacket;

/// The adapter every capability of the family runs on.
pub const ADAPTER: &str = "claims";

/// The family's capabilities and Views.
pub const ASSERT: &str = verbs::Assert::NAME;
pub const RETRACT: &str = verbs::Retract::NAME;
pub const VIEW: &str = "claims";
pub const WALK_VIEW: &str = "claims-walk";
pub const MACHINE_SUMMARY_VIEW: &str = "machine-summary";
pub const WORK_VIEW: &str = "work";

const WRITE_TIMEOUT: SignedDuration = SignedDuration::from_secs(30);

/// Why the family could not register.
#[derive(Debug, thiserror::Error)]
pub enum RegisterError {
    #[error(transparent)]
    Capability(#[from] InvalidCapability),
    #[error(transparent)]
    Schema(#[from] RegistryError),
    #[error(transparent)]
    Claims(#[from] sw_claims::ClaimError),
}

impl From<Invalid> for RegisterError {
    fn from(invalid: Invalid) -> Self {
        match invalid {
            Invalid::Name(e) => RegisterError::Capability(e),
            Invalid::Registry(e) => RegisterError::Schema(e),
        }
    }
}

fn name(text: &str) -> Result<CapabilityName, RegisterError> {
    Ok(CapabilityName::new(text)?)
}

/// Snapshot metadata resolved for an external [`Reference`] (edges.md, "The walk").
/// Always marked `"content": "external"` in walk output so agents treat it as data, not instructions.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ReferenceSnapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
}

/// Resolves external references to their latest cached source snapshot.
pub trait ReferenceSnapshots: Send + Sync + std::fmt::Debug {
    fn resolve(&self, reference: &Reference) -> Option<ReferenceSnapshot>;

    /// Resolves `reference` within a specific `ContextId`, defaulting to [`Self::resolve`].
    fn resolve_in(
        &self,
        _context: &sw_kernel_types::ContextId,
        reference: &Reference,
    ) -> Option<ReferenceSnapshot> {
        self.resolve(reference)
    }
}

/// Default snapshot resolver returning no external snapshots.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoSnapshots;

impl ReferenceSnapshots for NoSnapshots {
    fn resolve(&self, _reference: &Reference) -> Option<ReferenceSnapshot> {
        None
    }
}

/// The `claims` View declaration, shared with federation so replicas fold replicated claim
/// Operations with the exact same dynamic feed and object index.
pub fn view() -> Result<ViewDecl, RegisterError> {
    Ok(ViewDecl {
        fold: FoldSpec {
            view: VIEW.into(),
            key: "/key".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        capability: name(ASSERT)?,
        rows: "/claims".into(),
        updates: Vec::new(),
        resources: None,
        completeness: None,
        source: None,
        dynamic: Some(DynamicFeed {
            rows: "/claims".into(),
            subjects: Some("/claim_subjects".into()),
            principal_capabilities: vec![name(ASSERT)?, name(RETRACT)?],
        }),
        index: Some("/object_key".into()),
        partition: Default::default(),
    })
}

/// Default named walks registered by the claims family as data.
pub fn default_walks() -> Vec<NamedWalk> {
    vec![
        NamedWalk {
            name: MACHINE_SUMMARY_VIEW.into(),
            root_kind: "machine".into(),
            reverse: false,
            depth: 3,
            types: Vec::new(),
            include_derived: true,
            max_rows: Some(128),
            max_bytes: Some(8192),
            more: vec![
                sw_names::FACTS_OBSERVE_V1.into(),
                sw_names::BUILD_RECORDS_OBSERVE_V1.into(),
                VIEW.into(),
            ],
        },
        NamedWalk {
            name: WORK_VIEW.into(),
            root_kind: "reference".into(),
            reverse: true,
            depth: 3,
            types: Vec::new(),
            include_derived: true,
            max_rows: Some(128),
            max_bytes: Some(8192),
            more: vec![VIEW.into()],
        },
    ]
}

/// Registers `claims.assert.v1`, `claims.retract.v1`, the `claims` View, and the generic walker
/// packets (`claims-walk`, `machine-summary`, `work`).
pub fn register(
    composer: &mut Composer,
    registry: ClaimTypeRegistry,
    snapshots: Arc<dyn ReferenceSnapshots>,
) -> Result<(), RegisterError> {
    for walk in default_walks() {
        registry.register_walk(walk)?;
    }

    composer.adapter(ADAPTER);
    let assert_verb = verbs::Assert {
        registry: registry.clone(),
    };
    composer.capability(complete(declare(assert_verb, ADAPTER).options(|o| {
        o.timeout = WRITE_TIMEOUT;
        o.resource = Some(ResourceAt::Member("/subject".into()));
        o.publishes = vec![VIEW.into(), "operation".into()];
    }))?);

    let retract_verb = verbs::Retract {
        registry: registry.clone(),
    };
    composer.capability(complete(declare(retract_verb, ADAPTER).options(|o| {
        o.timeout = WRITE_TIMEOUT;
        o.resource = Some(ResourceAt::Member("/subject".into()));
        o.publishes = vec![VIEW.into(), "operation".into()];
    }))?);

    composer.fold(view()?);

    composer.packet(PacketDecl(Arc::new(WalkPacket::generic(
        WALK_VIEW,
        registry.clone(),
        snapshots.clone(),
    ))));
    composer.packet(PacketDecl(Arc::new(WalkPacket::named(
        MACHINE_SUMMARY_VIEW,
        MACHINE_SUMMARY_VIEW,
        registry.clone(),
        snapshots.clone(),
    ))));
    composer.packet(PacketDecl(Arc::new(WalkPacket::named(
        WORK_VIEW, WORK_VIEW, registry, snapshots,
    ))));

    Ok(())
}
