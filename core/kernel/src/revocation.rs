//! Source access revocation, artifact lineage queries, declared cache access-validity, and
//! delivered-evidence tracking (Slice 8, F26 & F33, scenario S7).
//!
//! All state persists inside the store's existing `meta` table under disjoint prefixes
//! (`revocation:`, `delivered:`, `cache_validity:`), keeping the SQLite catalogue digest
//! unchanged from the M6 cut while surviving every crash boundary.

use std::collections::BTreeMap;

use jiff::Timestamp;
use rusqlite::OptionalExtension;
use serde_json::{Value, json};
use sw_store::{Full, Reader, StoreError, Txn};

use crate::KernelError;
use crate::evidence::{
    Artifact, CachePolicy, CacheValidity, DeliveredEvidence, DeliveryRecall, DerivedFrom,
    SourceRevocation,
};
use crate::id::{DecisionId, EvidenceId, OperationId};
use crate::policy::{Layer, PolicyError, Question};
use crate::principal::Principal;
use crate::state::EffectClass;
use crate::{Code, Kernel, Refusal, reason};

const REVOCATION_PREFIX: &str = "revocation:";
const DELIVERED_PREFIX: &str = "delivered:";
const CACHE_VALIDITY_PREFIX: &str = "cache_validity:";

/// The kernel policy layer joined into evidence-transfer Decisions when upstream source
/// access has been revoked. Because the policy lattice joins with `max`, this `deny`
/// overrides any `allow` statement and leaves a standard Decision trace in the journal.
pub(crate) fn source_revoked_layer() -> Result<Layer, PolicyError> {
    Layer::parse(
        "kernel-revocation",
        r#"layer: organisation
version: 1
statements:
  - id: source-access-revoked
    final: true
    when:
      action: "information.transfer"
      facts:
        source_revoked: "true"
    effect: deny
    reason: "Access to the source document was revoked."
"#,
    )
}

fn revocation_key(principal: &Principal, instance: &str, object: &str) -> String {
    format!("{REVOCATION_PREFIX}{principal}|{instance}|{object}")
}

fn cache_validity_key(reference: EvidenceId, principal: &Principal) -> String {
    format!("{CACHE_VALIDITY_PREFIX}{reference}|{principal}")
}

fn delivered_prefix(reference: EvidenceId) -> String {
    format!("{DELIVERED_PREFIX}{reference}|")
}

fn delivered_key(decision_id: DecisionId, delivered: &DeliveredEvidence) -> String {
    format!(
        "{DELIVERED_PREFIX}{}|{}|{}|{}",
        delivered.reference,
        delivered.principal,
        crate::entry::print_at(delivered.delivered_at),
        decision_id
    )
}

fn to_sql_err(err: serde_json::Error) -> StoreError {
    StoreError::Statement(rusqlite::Error::ToSqlConversionFailure(Box::new(err)))
}

/// Persists a source-access revocation atomically inside `tx`.
pub(crate) fn record_revocation(
    tx: &mut Txn<'_, Full>,
    revocation: &SourceRevocation,
) -> Result<(), StoreError> {
    let key = revocation_key(
        &revocation.principal,
        &revocation.instance,
        &revocation.object,
    );
    let value = serde_json::to_string(revocation).map_err(to_sql_err)?;
    tx.execute(
        "INSERT INTO meta (key, value) VALUES (?1, ?2)
         ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        (key, value),
    )?;
    Ok(())
}

/// Returns the active revocation for `principal` on `derived_from`, if any.
pub(crate) fn is_revoked(
    reader: &Reader,
    principal: &Principal,
    derived_from: &DerivedFrom,
) -> Result<Option<SourceRevocation>, KernelError> {
    let key = revocation_key(principal, &derived_from.instance, &derived_from.object);
    let raw: Option<String> = reader
        .query_row("SELECT value FROM meta WHERE key = ?1", [key], |row| {
            row.get(0)
        })
        .optional()?;
    raw.map(|text| {
        serde_json::from_str(&text)
            .map_err(|e| KernelError::Corrupt(format!("source revocation: {e}")))
    })
    .transpose()
}

/// Persists a declared cache access-validity window atomically inside `tx`.
pub(crate) fn record_cache_validity(
    tx: &mut Txn<'_, Full>,
    validity: &CacheValidity,
) -> Result<(), StoreError> {
    let key = cache_validity_key(validity.reference, &validity.principal);
    let value = serde_json::to_string(validity).map_err(to_sql_err)?;
    tx.execute(
        "INSERT INTO meta (key, value) VALUES (?1, ?2)
         ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        (key, value),
    )?;
    Ok(())
}

/// Returns the declared cache access-validity window if offline/cached serving is allowed
/// and `now <= valid_until`.
pub(crate) fn cache_valid_at(
    reader: &Reader,
    reference: EvidenceId,
    principal: &Principal,
    now: Timestamp,
) -> Result<Option<CacheValidity>, KernelError> {
    let key = cache_validity_key(reference, principal);
    let raw: Option<String> = reader
        .query_row("SELECT value FROM meta WHERE key = ?1", [key], |row| {
            row.get(0)
        })
        .optional()?;
    let Some(text) = raw else {
        return Ok(None);
    };
    let validity: CacheValidity = serde_json::from_str(&text)
        .map_err(|e| KernelError::Corrupt(format!("cache validity: {e}")))?;
    Ok(
        (validity.policy == CachePolicy::OfflineAllowed && now <= validity.valid_until)
            .then_some(validity),
    )
}

/// Records that an artifact was delivered to `(principal, destination)` at `delivered_at`.
pub(crate) fn record_delivered(
    tx: &mut Txn<'_, Full>,
    decision_id: DecisionId,
    delivered: &DeliveredEvidence,
) -> Result<(), StoreError> {
    let key = delivered_key(decision_id, delivered);
    let value = serde_json::to_string(delivered).map_err(to_sql_err)?;
    tx.execute(
        "INSERT OR IGNORE INTO meta (key, value) VALUES (?1, ?2)",
        (key, value),
    )?;
    Ok(())
}

/// Lists every recorded delivery of `reference`, each explicitly marked `recallable: false`.
pub(crate) fn delivered_for(
    reader: &Reader,
    reference: EvidenceId,
) -> Result<Vec<DeliveredEvidence>, KernelError> {
    let pattern = format!("{}%", delivered_prefix(reference));
    let mut statement =
        reader.prepare("SELECT value FROM meta WHERE key LIKE ?1 ORDER BY key ASC")?;
    let rows = statement
        .query_map([pattern], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<String>>>()?;
    let mut out = Vec::with_capacity(rows.len());
    for raw in rows {
        let item: DeliveredEvidence = serde_json::from_str(&raw)
            .map_err(|e| KernelError::Corrupt(format!("delivered evidence: {e}")))?;
        out.push(item);
    }
    Ok(out)
}

/// Retains a read's evidence body along with any valid F33 `derived_from` lineage carried on it.
pub(crate) fn retain_evidence(
    core: &mut crate::kernel::Core,
    tx: &mut Txn<'_, Full>,
    operation: OperationId,
    now: Timestamp,
    whole: &Value,
) -> Result<crate::entry::ArtifactRef, StoreError> {
    let derived_from = whole
        .get("derived_from")
        .and_then(|v| serde_json::from_value::<DerivedFrom>(v.clone()).ok());
    let id = core.new_id(now);
    core.writer
        .retain_with_lineage(tx, id, operation, now, whole, derived_from.as_ref())
}

/// Outcome of checking cache validity and evaluating the `information.transfer` Decision for
/// an `evidence` View read.
pub(crate) enum EvidenceAccess {
    Cached,
    Decided(DecisionId),
}

/// Checks declared cache validity, upstream source revocation (including F33 lineage), and
/// policy placement for reading `artifact`, recording the Decision and non-recallable
/// delivery receipt when evaluated fresh.
pub(crate) fn authorize_evidence_read(
    kernel: &mut Kernel,
    artifact: &Artifact,
    principal: &Principal,
    destination: &str,
    cached_requested: bool,
    now: Timestamp,
) -> Result<EvidenceAccess, Refusal> {
    if cached_requested && !destination.starts_with("model:") {
        let store_reader = kernel
            .store_reader()
            .map_err(|e| Refusal::new(Code::Failed, reason::SW_STORE, e.to_string()))?;
        if cache_valid_at(&store_reader, artifact.reference, principal, now)
            .map_err(|e| Refusal::new(Code::Failed, reason::SW_STORE, e.to_string()))?
            .is_some()
        {
            return Ok(EvidenceAccess::Cached);
        }
    }
    let revoked = if let Some(lineage) = &artifact.derived_from {
        let store_reader = kernel
            .store_reader()
            .map_err(|e| Refusal::new(Code::Failed, reason::SW_STORE, e.to_string()))?;
        is_revoked(&store_reader, principal, lineage)
            .map_err(|e| Refusal::new(Code::Failed, reason::SW_STORE, e.to_string()))?
    } else {
        None
    };
    let revoked_layer = if revoked.is_some() {
        Some(source_revoked_layer().map_err(|e| {
            Refusal::new(
                Code::Failed,
                reason::SW_STORE,
                format!("source revocation policy: {e}"),
            )
        })?)
    } else {
        None
    };
    let secret = kernel.artifact_is_secret(artifact.operation);
    let reference = artifact.reference;
    let operation = artifact.operation;
    let decision = kernel
        .run_in_tx(|core, tx| {
            let id: DecisionId = core.new_id(now);
            let question = Question {
                principal: principal.clone(),
                delegation: None,
                action: crate::evidence::TRANSFER.into(),
                effect_class: Some(EffectClass::RepeatableRead),
                resources: vec![reference.to_string()],
                destination: Some(destination.to_owned()),
                facts: Default::default(),
                intent: None,
                context: core
                    .operation_of(operation)
                    .map(|r| r.context.clone())
                    .unwrap_or_default(),
            };
            let mut fact_map = BTreeMap::new();
            if secret {
                fact_map.insert("content_class".to_owned(), json!("secret"));
            }
            if let Some(rev) = &revoked {
                fact_map.insert("source_revoked".to_owned(), json!("true"));
                fact_map.insert(
                    "revoked_source".to_owned(),
                    json!(format!("{}/{}", rev.instance, rev.object)),
                );
            }
            let facts: Vec<crate::policy::ModuleFacts> = (!fact_map.is_empty())
                .then_some(crate::policy::ModuleFacts {
                    source: "kernel".into(),
                    facts: fact_map,
                })
                .into_iter()
                .collect();
            let decision = if let Some(layer) = revoked_layer.clone() {
                let mut policy = core.policy.clone();
                policy.layers.push(layer);
                crate::policy::evaluate(&question, &facts, &policy, id, now)
            } else {
                crate::policy::evaluate(&question, &facts, &core.policy, id, now)
            };
            core.record_decision(tx, &decision, operation)?;
            if decision.outcome == crate::policy::Effect::Allow {
                record_delivered(
                    tx,
                    decision.id,
                    &DeliveredEvidence {
                        reference,
                        operation,
                        principal: principal.clone(),
                        destination: destination.to_owned(),
                        delivered_at: now,
                        recall: DeliveryRecall::OutsideRecall,
                    },
                )?;
            }
            Ok(decision)
        })
        .map_err(|e| match e {
            KernelError::Refused(refusal) => refusal,
            other @ (KernelError::Store(_) | KernelError::Corrupt(_)) => {
                Refusal::new(Code::Failed, reason::SW_STORE, other.to_string())
            }
            #[cfg(feature = "faults")]
            other @ KernelError::Killed(_) => {
                Refusal::new(Code::Failed, reason::SW_STORE, other.to_string())
            }
        })?;
    if decision.outcome != crate::policy::Effect::Allow {
        if let Some(rev) = revoked {
            return Err(Refusal::new(
                Code::DecisionDenied,
                reason::SW_ACCESS_REVOKED,
                format!(
                    "{principal} lost access to {}/{} ({})",
                    rev.instance, rev.object, rev.reason
                ),
            ));
        }
        return Err(Refusal::new(
            Code::DecisionDenied,
            reason::SW_DECISION_DENIED,
            format!("{principal} may not read {reference} to {destination}"),
        ));
    }
    Ok(EvidenceAccess::Decided(decision.id))
}

impl Kernel {
    /// Records upstream revocation of `revocation.principal`'s access to
    /// `(revocation.instance, revocation.object)` durably in the store and returns every
    /// retained artifact whose F33 `derived_from` lineage names that source object.
    pub fn revoke_source_access(
        &mut self,
        revocation: SourceRevocation,
    ) -> Result<Vec<EvidenceId>, KernelError> {
        let instance = revocation.instance.clone();
        let object = revocation.object.clone();
        self.run_in_tx(|_, tx| {
            record_revocation(tx, &revocation)?;
            Ok(())
        })?;
        self.reader()?.artifacts_derived_from(&instance, &object)
    }

    /// Records a declared cache access-validity window for `validity.reference` (Slice 8, S7).
    pub fn set_cache_validity(&mut self, validity: CacheValidity) -> Result<(), KernelError> {
        self.run_in_tx(|_, tx| {
            record_cache_validity(tx, &validity)?;
            Ok(())
        })
    }

    /// Lists every pre-revocation delivery recorded for `reference`, each explicitly marked
    /// `recallable: false`.
    pub fn delivered_evidence(
        &self,
        reference: EvidenceId,
    ) -> Result<Vec<DeliveredEvidence>, KernelError> {
        let reader = self.store_reader()?;
        delivered_for(&reader, reference)
    }

    /// Lists every retained artifact whose F33 `derived_from` lineage names `(instance, object)`.
    pub fn artifacts_derived_from(
        &self,
        instance: &str,
        object: &str,
    ) -> Result<Vec<EvidenceId>, KernelError> {
        self.reader()?.artifacts_derived_from(instance, object)
    }
}

/// Evaluates policy (including the run's delegation ceiling) before admitting a run-scoped
/// capability registration (S13) and appends the `Admitted::Register` entry on allow.
pub(crate) fn admit_run_registration(
    core: &mut crate::kernel::Core,
    tx: &mut Txn<'_, Full>,
    run: &Principal,
    grant: &crate::delegation::Grant,
    manifest: crate::delegation::RunManifest,
    now: Timestamp,
) -> Result<u64, crate::kernel::Abort> {
    let id: DecisionId = core.new_id(now);
    let question = Question {
        principal: run.clone(),
        delegation: Some(grant.delegation.clone()),
        action: manifest.capability.as_str().to_owned(),
        effect_class: Some(EffectClass::NonReplayable),
        resources: manifest.resources.clone(),
        destination: Some(crate::evidence::destination(run)),
        facts: Default::default(),
        intent: None,
        context: core
            .operation_of(grant.operation)
            .map(|r| r.context.clone())
            .unwrap_or_default(),
    };
    let decision = crate::policy::evaluate(&question, &[], &core.policy, id, now);
    if decision.outcome == crate::policy::Effect::Deny {
        core.record_decision(tx, &decision, grant.operation)?;
        let detail = decision
            .trace
            .ceiling_check
            .as_ref()
            .filter(|c| !c.within)
            .map(|c| {
                format!(
                    "{} requests resources outside ceiling {}",
                    manifest.capability, c.ceiling
                )
            })
            .unwrap_or_else(|| format!("policy denied registering {}", manifest.capability));
        return Err(crate::kernel::Abort::Refused(Box::new(Refusal::new(
            Code::DecisionDenied,
            reason::SW_DECISION_DENIED,
            detail,
        ))));
    }
    let generation = core
        .runs
        .get(run)
        .filter(|r| r.grant == grant.operation)
        .map_or(0, |r| r.generation)
        + 1;
    let entry = crate::entry::NewEntry::new(
        grant.operation,
        now,
        crate::entry::Body::Admitted(crate::entry::Admitted::Register {
            run: run.clone(),
            manifest,
        }),
    )?;
    core.append(tx, vec![entry])?;
    Ok(generation)
}
