//! Incremental content-addressed tree sync verbs in the workspace family:
//! - `workspace.sync.plan.v1`: dry-run 3-way incremental sync plan without writing any bytes.
//! - `workspace.sync.v1`: executes incremental CAS sync over `GuestCas` (fast path) or
//!   `FileTransfer` (universal fallback) under the workspace's exclusive writer Lease.

use std::collections::BTreeMap;
use std::path::{Component, Path};

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sw_compose::FamilyRegistrar as Composer;
use sw_compute::{
    CasConflictPolicy, CasSyncBaseline, DEFAULT_CAS_CHUNK_BYTES, FileTransferReply,
    GuestCasManifestEntry, GuestCasManifestRequest, LocalTreeSource, OperationContext,
    TransferEntryKind, TransferStatRequest, plan_cas_sync, sync_tree_negotiated,
};
use sw_kernel_types::{EffectCall, LeaseDecl, LeaseOn, Mode, ResourceKind};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, NonReplayable, Plain, Ran, RepeatableRead, Verb, complete, declare};

use crate::failure::WorkspaceFailure;
use crate::{Instances, LEASE, RegisterError};

pub const SYNC_PLAN: &str = <SyncPlan as Verb>::NAME;
pub const SYNC: &str = <SyncRun as Verb>::NAME;

const PLAN_TIMEOUT: SignedDuration = SignedDuration::from_mins(2);
const SYNC_TIMEOUT: SignedDuration = SignedDuration::from_mins(20);

fn parse_policy(raw: Option<&str>) -> Result<CasConflictPolicy, WorkspaceFailure> {
    match raw.map(str::trim).unwrap_or("fail") {
        "fail" => Ok(CasConflictPolicy::Fail),
        "overwrite" => Ok(CasConflictPolicy::Overwrite),
        "keep_both" => Ok(CasConflictPolicy::KeepBoth),
        other => Err(WorkspaceFailure::Arguments(format!(
            "conflict_policy {other:?} must be `fail`, `overwrite`, or `keep_both`"
        ))),
    }
}

fn validate_local_root(raw: &str) -> Result<&Path, WorkspaceFailure> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(WorkspaceFailure::Arguments(
            "local_root must be a clean absolute directory path".into(),
        ));
    }
    let path = Path::new(trimmed);
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(WorkspaceFailure::Arguments(format!(
            "local_root {raw:?} must be absolute without `..`"
        )));
    }
    Ok(path)
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceSyncArguments {
    pub machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub instance: Option<String>,
    pub local_root: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub guest_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub conflict_policy: Option<String>,
    #[serde(default)]
    pub allow_delete: bool,
    #[serde(default)]
    pub baseline: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub chunk_size: Option<u32>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
pub struct SyncConflictView {
    pub path: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
pub struct WorkspaceSyncPlanOutput {
    pub machine: String,
    pub guest_root: String,
    pub planned_writes: usize,
    pub unchanged: u32,
    pub planned_deletes: usize,
    pub needed_chunks: usize,
    pub total_source_bytes: u64,
    pub planned_write_bytes: u64,
    pub conflicts: Vec<SyncConflictView>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
pub struct WorkspaceSyncOutput {
    pub machine: String,
    pub guest_root: String,
    pub applied: bool,
    pub written: u32,
    pub unchanged: u32,
    pub deleted: u32,
    pub chunks_sent: u32,
    pub chunks_reused: u32,
    pub payload_bytes_sent: u64,
    pub conflicts: Vec<SyncConflictView>,
    pub updated_baseline: BTreeMap<String, String>,
}

pub(crate) struct SyncPlan {
    instances: Instances,
}

fn canonical_sync_root(
    machine: &str,
    instance: Option<&str>,
    guest_root: Option<&str>,
) -> Result<String, WorkspaceFailure> {
    let scope = crate::fs::Scope {
        machine: machine.to_owned(),
        instance: instance.map(str::to_owned),
        repository: None,
        repositories: Vec::new(),
        root: guest_root.map(str::to_owned),
    };
    match scope.dir()? {
        sw_compute::RunDir::Home => Ok(String::new()),
        sw_compute::RunDir::UnderHome(path) => Ok(path.as_str().to_owned()),
    }
}

impl Verb for SyncPlan {
    const NAME: &'static str = "workspace.sync.plan.v1";
    type Input = WorkspaceSyncArguments;
    type Output = WorkspaceSyncPlanOutput;
    type Class = RepeatableRead;
    type Failure = WorkspaceFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Plan an incremental content-addressed tree sync against a running machine without writing bytes.",
            "Checking which files, chunks, deletes, and conflicts a workspace.sync.v1 call would apply.",
        )
        .example(json!({
            "machine": "local/vm-1",
            "local_root": "/home/dev/project",
            "guest_root": "project"
        }))
    }

    async fn run(
        &self,
        input: WorkspaceSyncArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<WorkspaceSyncPlanOutput>, WorkspaceFailure> {
        let local_root = validate_local_root(&input.local_root)?;
        let policy = parse_policy(input.conflict_policy.as_deref())?;
        let guest_root = canonical_sync_root(
            &input.machine,
            input.instance.as_deref(),
            input.guest_root.as_deref(),
        )?;
        let (reach, name) = self
            .instances
            .reach(&input.machine, input.instance.as_deref())?;
        let chunk_size = input.chunk_size.unwrap_or(DEFAULT_CAS_CHUNK_BYTES);
        let (_, src_entries) =
            LocalTreeSource::scan(local_root, name, chunk_size as usize).map_err(provider_err)?;
        let op = OperationContext::of(&call, None);

        let mut cas_manifest: Option<Vec<GuestCasManifestEntry>> = None;
        if let Some(cas) = &reach.guest_cas {
            match cas
                .manifest(
                    &op,
                    GuestCasManifestRequest {
                        machine: name.to_owned(),
                        root: guest_root.clone(),
                        max_entries: 100_000,
                        chunk_size,
                    },
                )
                .await
            {
                Ok(FileTransferReply::NotRunning(state)) => {
                    return Err(WorkspaceFailure::AtRest {
                        machine: input.machine,
                        state: state.word().to_owned(),
                    });
                }
                Ok(FileTransferReply::Ok(m)) => {
                    if m.truncated {
                        return Err(WorkspaceFailure::Arguments(format!(
                            "guest manifest for {guest_root:?} was truncated; refusing unsafe sync plan"
                        )));
                    }
                    cas_manifest = Some(m.entries);
                }
                Err(sw_compute::ProviderError::Refused(r))
                    if (r.reason == sw_compute::reason::SW_PROVIDER_ACTION_UNSUPPORTED
                        || r.reason == sw_compute::transfer::reason::SW_TRANSFER_UNSUPPORTED)
                        && reach.file_transfer.is_some() =>
                {
                    // Older guest lacks cas.manifest; fall back to FileTransfer stat probe.
                }
                Err(err) => return Err(provider_err(err)),
            }
        }
        let target_entries: Vec<GuestCasManifestEntry> = if let Some(entries) = cas_manifest {
            entries
        } else if let Some(ft) = &reach.file_transfer {
            let mut stat_paths: std::collections::BTreeSet<String> =
                src_entries.iter().map(|e| e.path.clone()).collect();
            if input.allow_delete {
                for base_path in input.baseline.keys() {
                    stat_paths.insert(base_path.clone());
                }
            }
            let mut found = Vec::new();
            for rel_path in &stat_paths {
                let remote = if guest_root.trim().is_empty() {
                    rel_path.clone()
                } else {
                    format!("{}/{}", guest_root.trim_end_matches('/'), rel_path)
                };
                match ft
                    .stat_file(
                        &op,
                        TransferStatRequest {
                            machine: name.to_owned(),
                            path: remote,
                        },
                    )
                    .await
                    .map_err(provider_err)?
                {
                    FileTransferReply::NotRunning(state) => {
                        return Err(WorkspaceFailure::AtRest {
                            machine: input.machine,
                            state: state.word().to_owned(),
                        });
                    }
                    FileTransferReply::Ok(st)
                        if st.exists && st.kind == Some(TransferEntryKind::Regular) =>
                    {
                        if let Some(sha) = st.sha256 {
                            found.push(GuestCasManifestEntry {
                                path: rel_path.clone(),
                                size: st.size,
                                mode: st.mode.unwrap_or(0o644),
                                sha256: sha,
                                chunks: vec![],
                            });
                        }
                    }
                    FileTransferReply::Ok(_) => {}
                }
            }
            found
        } else {
            return Err(WorkspaceFailure::Unreachable {
                machine: input.machine,
            });
        };

        let baseline = CasSyncBaseline {
            entries: input.baseline,
        };
        let plan = plan_cas_sync(
            name,
            &src_entries,
            &target_entries,
            &baseline,
            policy,
            input.allow_delete,
        )
        .map_err(provider_err)?;
        let out = WorkspaceSyncPlanOutput {
            machine: input.machine.clone(),
            guest_root,
            planned_writes: plan.writes.len(),
            unchanged: plan.unchanged,
            planned_deletes: plan.deletes.len(),
            needed_chunks: plan.needed_chunks.len(),
            total_source_bytes: plan.total_source_bytes,
            planned_write_bytes: plan.planned_write_bytes,
            conflicts: plan
                .conflicts
                .into_iter()
                .map(|c| SyncConflictView {
                    path: c.path,
                    reason: c.reason,
                    target_sha256: c.target_sha256,
                })
                .collect(),
        };
        Ok(Ran::new(
            out,
            json!({"writes": plan.writes.len(), "unchanged": plan.unchanged}),
            format!("planned incremental sync for {}", input.machine),
        ))
    }
}

pub(crate) struct SyncRun {
    instances: Instances,
}

impl Verb for SyncRun {
    const NAME: &'static str = "workspace.sync.v1";
    type Input = WorkspaceSyncArguments;
    type Output = WorkspaceSyncOutput;
    type Class = NonReplayable;
    type Failure = WorkspaceFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Synchronise a local directory tree incrementally into a running machine using content-addressed chunks and 3-way conflict checks.",
            "Syncing a local working tree into a workspace while skipping unchanged files and refusing blind overwrites.",
        )
        .example(json!({
            "machine": "local/vm-1",
            "local_root": "/home/dev/project",
            "guest_root": "project"
        }))
    }

    async fn run(
        &self,
        input: WorkspaceSyncArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<WorkspaceSyncOutput>, WorkspaceFailure> {
        let local_root = validate_local_root(&input.local_root)?;
        let policy = parse_policy(input.conflict_policy.as_deref())?;
        let guest_root = canonical_sync_root(
            &input.machine,
            input.instance.as_deref(),
            input.guest_root.as_deref(),
        )?;
        let (reach, name) = self
            .instances
            .reach(&input.machine, input.instance.as_deref())?;
        let baseline = CasSyncBaseline {
            entries: input.baseline,
        };
        let chunk_size = input.chunk_size.unwrap_or(DEFAULT_CAS_CHUNK_BYTES);
        let op = OperationContext::of(&call, None);

        let prefix = format!(
            "ws_{}",
            call.attempt.operation.to_string().trim_start_matches("op_")
        );
        if reach.guest_cas.is_none() && reach.file_transfer.is_none() {
            return Err(WorkspaceFailure::Unreachable {
                machine: input.machine,
            });
        }
        let reply = sync_tree_negotiated(
            reach.guest_cas.as_deref(),
            reach.file_transfer.as_deref(),
            &op,
            name,
            &guest_root,
            local_root,
            &baseline,
            policy,
            input.allow_delete,
            chunk_size,
            &prefix,
        )
        .await
        .map_err(provider_err)?;

        let report = match reply {
            FileTransferReply::NotRunning(state) => {
                return Err(WorkspaceFailure::AtRest {
                    machine: input.machine,
                    state: state.word().to_owned(),
                });
            }
            FileTransferReply::Ok(r) => r,
        };

        let out = WorkspaceSyncOutput {
            machine: input.machine.clone(),
            guest_root,
            applied: report.applied,
            written: report.written,
            unchanged: report.unchanged,
            deleted: report.deleted,
            chunks_sent: report.chunks_sent,
            chunks_reused: report.chunks_reused,
            payload_bytes_sent: report.payload_bytes_sent,
            conflicts: report
                .conflicts
                .into_iter()
                .map(|c| SyncConflictView {
                    path: c.path,
                    reason: c.reason,
                    target_sha256: c.target_sha256,
                })
                .collect(),
            updated_baseline: report.updated_baseline.entries,
        };
        Ok(Ran::new(
            out,
            json!({
                "applied": report.applied,
                "written": report.written,
                "unchanged": report.unchanged,
                "payload_bytes_sent": report.payload_bytes_sent
            }),
            format!(
                "synced {} ({} written, {} unchanged, {} bytes)",
                input.machine, report.written, report.unchanged, report.payload_bytes_sent
            ),
        ))
    }
}

fn provider_err(err: sw_compute::ProviderError) -> WorkspaceFailure {
    WorkspaceFailure::Provider(err)
}

pub(crate) fn sync_writer_lease() -> LeaseDecl {
    LeaseDecl::on(
        ResourceKind::Workspace,
        Mode::ExclusiveWrite,
        LeaseOn::Derived(sw_kernel_types::DeriveLease(std::sync::Arc::new(
            |arguments, names| {
                let machine = arguments.get("machine").and_then(|v| v.as_str())?;
                let instance = arguments
                    .get("instance")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned);
                let root = arguments
                    .get("guest_root")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned);
                let scope = crate::fs::Scope {
                    machine: machine.to_owned(),
                    instance,
                    repository: None,
                    repositories: Vec::new(),
                    root,
                };
                scope.dir().ok()?;
                Some(scope.workspace(names))
            },
        ))),
        LEASE,
    )
    .naming("the workspace's one writer")
    .waiting()
}

pub(crate) fn register(
    composer: &mut Composer,
    host: &str,
    instances: &Instances,
) -> Result<(), RegisterError> {
    let selectors = instances.selectors();
    composer.capability(complete(
        declare(
            SyncPlan {
                instances: instances.clone(),
            },
            host,
        )
        .options(|o| {
            o.admits = Some(selectors.clone());
            o.resource = Some("/machine".into());
            o.timeout = PLAN_TIMEOUT;
        }),
    )?);
    composer.capability(complete(
        declare(
            SyncRun {
                instances: instances.clone(),
            },
            host,
        )
        .options(|o| {
            o.admits = Some(selectors);
            o.leases = vec![sync_writer_lease()];
            o.resource = Some("/machine".into());
            o.timeout = SYNC_TIMEOUT;
        }),
    )?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sw_kernel_types::AsWritten;

    #[test]
    fn absolute_guest_root_refused_consistently_by_lease_and_execution_and_provider_err_preserves_code()
     {
        // H4: absolute root refused by both sync_writer_lease and canonical_sync_root
        let lease = sync_writer_lease();
        assert_eq!(
            lease.resource_in(
                &json!({"machine": "local/vm-1", "guest_root": "/home/user/stack/app"}),
                &AsWritten
            ),
            None
        );
        assert!(canonical_sync_root("local/vm-1", None, Some("/home/user/stack/app")).is_err());
        assert_eq!(
            canonical_sync_root("local/vm-1", None, Some("~/stack/app/")).unwrap(),
            "stack/app"
        );

        // H6: provider_err preserves WorkspaceFailure::Provider (retaining SW_TRANSFER_UNSUPPORTED)
        let err = sw_compute::ProviderError::Refused(Box::new(
            sw_compute::ProviderRefusal::new(
                sw_compute::transfer::reason::SW_TRANSFER_UNSUPPORTED,
                "fallback deletion unsupported",
            )
            .action(sw_compute::Action::EXEC)
            .resource("vm-1"),
        ));
        assert!(matches!(provider_err(err), WorkspaceFailure::Provider(_)));
    }
}
