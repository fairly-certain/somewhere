//! Bounded host `WorkspaceFs` strictly confined to an enrolled folder's `canonical_root`.

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use jiff::SignedDuration;
use sha2::{Digest as _, Sha256};
use sw_compute::workspace_fs::{
    FsFuture, FsMeta, FsProblem, ListReply, ListRequest, PatchReply, PatchRequest,
    READ_HARD_CAP_BYTES, READ_TOTAL_BYTES, ReadReply, ReadRequest, SearchReply, SearchRequest,
    StatReply, StatRequest, StepResult, WarmExecReply, WarmExecRequest, WorkspaceFs,
    WorkspaceFsReply,
};
use sw_compute::{
    Action, Clock, InstanceId, MachineState, OperationContext, ProviderError, ProviderRefusal,
    RunDir, reason,
};

use crate::exec::{DEFAULT_OUTPUT_CAP_BYTES, run_argv};
use crate::fs_patch::apply_patch;
use crate::fs_read::read_one;
use crate::fs_search::{DEFAULT_SEARCH_TIMEOUT, list_dir, search_dir, stat_one};
use crate::registry::HostdirRegistry;

pub(crate) const BINARY_PROBE: usize = 8000;
const FORBIDDEN_SUBPATHS: &[&[&str]] = &[
    &[".config", "somewhere"],
    &[".local", "state", "somewhere"],
    &[".ssh"],
];

pub(crate) struct HostdirWorkspaceFs {
    id: InstanceId,
    registry: HostdirRegistry,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for HostdirWorkspaceFs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostdirWorkspaceFs")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl HostdirWorkspaceFs {
    pub(crate) fn new(id: InstanceId, registry: HostdirRegistry, clock: Arc<dyn Clock>) -> Self {
        Self {
            id,
            registry,
            clock,
        }
    }

    fn lookup_roots(
        &self,
        machine: &str,
        root: &RunDir,
    ) -> Result<Result<(PathBuf, PathBuf), MachineState>, ProviderError> {
        let Some(entry) = self.registry.get(machine) else {
            return Err(ProviderRefusal::new(
                reason::SW_PROVIDER_TARGET_ABSENT,
                format!("{} lists no enrolled hostdir {machine}", self.id),
            )
            .action(Action::EXEC)
            .resource(machine)
            .into());
        };
        if !entry.canonical_root.is_dir() {
            return Ok(Err(MachineState::Stopped));
        }
        let base = resolve_dir_confined(&entry.canonical_root, root).map_err(|p| {
            ProviderRefusal::new(reason::SW_PROVIDER_CONFIGURATION, p.message)
                .action(Action::EXEC)
                .resource(machine)
        })?;
        Ok(Ok((entry.canonical_root, base)))
    }
}

pub(crate) fn sha256_tagged(data: &[u8]) -> String {
    let hex: String = Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("sha256:{hex}")
}

pub(crate) fn is_binary(data: &[u8]) -> bool {
    data.get(..data.len().min(BINARY_PROBE))
        .is_some_and(|p| p.contains(&0))
}

pub(crate) fn line_starts(data: &[u8]) -> Vec<usize> {
    if data.is_empty() {
        return Vec::new();
    }
    let mut starts = vec![0];
    starts.extend(
        data.iter()
            .enumerate()
            .filter(|(_, b)| **b == b'\n')
            .map(|(i, _)| i + 1)
            .filter(|i| *i < data.len()),
    );
    starts
}

pub(crate) fn has_forbidden_subpath(rel: &Path) -> bool {
    let parts: Vec<&str> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect();
    FORBIDDEN_SUBPATHS
        .iter()
        .any(|prefix| parts.len() >= prefix.len() && parts[..prefix.len()] == **prefix)
}

/// Resolves `RunDir` inside `canonical_root` with symlink and sensitive-subpath checks.
pub(crate) fn resolve_dir_confined(
    canonical_root: &Path,
    dir: &RunDir,
) -> Result<PathBuf, FsProblem> {
    match dir {
        RunDir::Home => Ok(canonical_root.to_path_buf()),
        RunDir::UnderHome(sub) => {
            let resolved =
                resolve_path_confined(canonical_root, canonical_root, sub.as_str(), false)?;
            if !resolved.is_dir() {
                return Err(FsProblem::new(
                    "not_found",
                    format!("directory {} does not exist", sub.as_str()),
                ));
            }
            Ok(resolved)
        }
    }
}

/// Resolves `raw_path` relative to `base_root` (or absolute inside `canonical_root`),
/// refusing `..` traversal, escapes outside `canonical_root`, symlinks resolving outside
/// `canonical_root`, and forbidden sensitive subpaths.
pub(crate) fn resolve_path_confined(
    canonical_root: &Path,
    base_root: &Path,
    raw_path: &str,
    allow_empty: bool,
) -> Result<PathBuf, FsProblem> {
    if raw_path.contains('\0') {
        return Err(FsProblem::new("invalid_path", "path contains NUL byte"));
    }
    if raw_path.is_empty() {
        return if allow_empty {
            Ok(base_root.to_path_buf())
        } else {
            Err(FsProblem::new("invalid_path", "path must not be empty"))
        };
    }
    let candidate = Path::new(raw_path);
    let joined = if candidate.is_absolute() {
        if !candidate.starts_with(canonical_root) {
            return Err(FsProblem::new(
                "escape_refused",
                format!("{raw_path} is outside enrolled root"),
            ));
        }
        let rel = candidate.strip_prefix(canonical_root).map_err(|_| {
            FsProblem::new(
                "escape_refused",
                format!("{raw_path} is outside enrolled root"),
            )
        })?;
        check_components(rel, raw_path)?;
        canonical_root.join(rel)
    } else {
        check_components(candidate, raw_path)?;
        base_root.join(candidate)
    };
    let rel_to_root = joined.strip_prefix(canonical_root).map_err(|_| {
        FsProblem::new(
            "escape_refused",
            format!("{raw_path} escapes enrolled root"),
        )
    })?;
    if has_forbidden_subpath(rel_to_root) {
        return Err(FsProblem::new(
            "escape_refused",
            format!("{raw_path} targets a forbidden sensitive subpath"),
        ));
    }
    let mut cur = canonical_root.to_path_buf();
    for comp in rel_to_root.components() {
        cur.push(comp);
        if let Ok(meta) = std::fs::symlink_metadata(&cur)
            && meta.file_type().is_symlink()
        {
            match std::fs::canonicalize(&cur) {
                Ok(target) if target.starts_with(canonical_root) => {
                    if let Ok(target_rel) = target.strip_prefix(canonical_root)
                        && has_forbidden_subpath(target_rel)
                    {
                        return Err(FsProblem::new(
                            "escape_refused",
                            format!("{raw_path} resolves into a forbidden sensitive subpath"),
                        ));
                    }
                }
                _ => {
                    return Err(FsProblem::new(
                        "escape_refused",
                        format!("{raw_path} traverses a symlink escaping enrolled root"),
                    ));
                }
            }
        }
    }
    Ok(joined)
}

fn check_components(rel: &Path, raw: &str) -> Result<(), FsProblem> {
    for comp in rel.components() {
        match comp {
            Component::Normal(_) => {}
            Component::ParentDir => {
                return Err(FsProblem::new(
                    "escape_refused",
                    format!("{raw} must not contain '..'"),
                ));
            }
            Component::CurDir | Component::RootDir | Component::Prefix(_) => {
                return Err(FsProblem::new(
                    "invalid_path",
                    format!("{raw} contains disallowed path component"),
                ));
            }
        }
    }
    Ok(())
}

impl WorkspaceFs for HostdirWorkspaceFs {
    fn read<'a>(
        &'a self,
        _op: &'a OperationContext,
        request: ReadRequest,
    ) -> FsFuture<'a, ReadReply> {
        Box::pin(async move {
            let (canon, base) = match self.lookup_roots(&request.machine, &request.root)? {
                Ok(roots) => roots,
                Err(state) => return Ok(WorkspaceFsReply::NotRunning(state)),
            };
            let mut tasks = tokio::task::JoinSet::new();
            tasks.spawn_blocking(move || {
                let mut budget = request
                    .max_total_bytes
                    .unwrap_or(READ_TOTAL_BYTES)
                    .min(READ_HARD_CAP_BYTES);
                let mut reply = ReadReply::default();
                for item in &request.items {
                    let (res, used) =
                        read_one(&canon, &base, item, budget, request.include_line_numbers);
                    budget = budget.saturating_sub(used);
                    reply.total_bytes += used;
                    reply.items.push(res);
                }
                reply
            });
            let reply = tasks
                .join_next()
                .await
                .ok_or_else(|| ProviderError::Failed {
                    reason: reason::SW_PROVIDER_FAILED,
                    message: "read task ended without result".to_owned(),
                })?
                .map_err(|e| ProviderError::Failed {
                    reason: reason::SW_PROVIDER_FAILED,
                    message: format!("read task failed: {e}"),
                })?;
            Ok(WorkspaceFsReply::Ok(reply))
        })
    }

    fn patch<'a>(
        &'a self,
        _op: &'a OperationContext,
        request: PatchRequest,
    ) -> FsFuture<'a, PatchReply> {
        Box::pin(async move {
            let (canon, base) = match self.lookup_roots(&request.machine, &request.root)? {
                Ok(roots) => roots,
                Err(state) => return Ok(WorkspaceFsReply::NotRunning(state)),
            };
            Ok(WorkspaceFsReply::Ok(apply_patch(&canon, &base, &request)))
        })
    }

    fn search<'a>(
        &'a self,
        op: &'a OperationContext,
        request: SearchRequest,
    ) -> FsFuture<'a, SearchReply> {
        let op_deadline = op.deadline;
        Box::pin(async move {
            let (canon, base) = match self.lookup_roots(&request.machine, &request.root)? {
                Ok(roots) => roots,
                Err(state) => return Ok(WorkspaceFsReply::NotRunning(state)),
            };
            let clock = self.clock.clone();
            let req_timeout = if request.timeout > SignedDuration::ZERO {
                request.timeout.min(DEFAULT_SEARCH_TIMEOUT)
            } else {
                DEFAULT_SEARCH_TIMEOUT
            };
            let capped = clock.now().checked_add(req_timeout).ok();
            let deadline = match (op_deadline, capped) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };
            let mut tasks = tokio::task::JoinSet::new();
            tasks.spawn_blocking(move || {
                search_dir(&canon, &base, &request, clock.as_ref(), deadline)
            });
            let reply = tasks
                .join_next()
                .await
                .ok_or_else(|| ProviderError::Failed {
                    reason: reason::SW_PROVIDER_FAILED,
                    message: "search task ended without result".to_owned(),
                })?
                .map_err(|e| ProviderError::Failed {
                    reason: reason::SW_PROVIDER_FAILED,
                    message: format!("search task failed: {e}"),
                })?;
            Ok(WorkspaceFsReply::Ok(reply))
        })
    }

    fn stat<'a>(
        &'a self,
        _op: &'a OperationContext,
        request: StatRequest,
    ) -> FsFuture<'a, StatReply> {
        Box::pin(async move {
            let (canon, base) = match self.lookup_roots(&request.machine, &request.root)? {
                Ok(roots) => roots,
                Err(state) => return Ok(WorkspaceFsReply::NotRunning(state)),
            };
            let items = request
                .paths
                .iter()
                .map(|p| match resolve_path_confined(&canon, &base, p, false) {
                    Ok(abs) => stat_one(p, &abs, request.include_sha256),
                    Err(err) => FsMeta {
                        path: p.clone(),
                        error: Some(err),
                        ..FsMeta::default()
                    },
                })
                .collect();
            Ok(WorkspaceFsReply::Ok(StatReply { items }))
        })
    }

    fn list<'a>(
        &'a self,
        _op: &'a OperationContext,
        request: ListRequest,
    ) -> FsFuture<'a, ListReply> {
        Box::pin(async move {
            let (canon, base) = match self.lookup_roots(&request.machine, &request.root)? {
                Ok(roots) => roots,
                Err(state) => return Ok(WorkspaceFsReply::NotRunning(state)),
            };
            Ok(WorkspaceFsReply::Ok(list_dir(&canon, &base, &request)))
        })
    }

    fn warm_exec<'a>(
        &'a self,
        _op: &'a OperationContext,
        request: WarmExecRequest,
    ) -> FsFuture<'a, WarmExecReply> {
        Box::pin(async move {
            let initial_res = self.registry.begin_exec(&request.machine).map_err(|_| {
                ProviderRefusal::new(
                    reason::SW_PROVIDER_TARGET_ABSENT,
                    format!("{} lists no enrolled hostdir {}", self.id, request.machine),
                )
                .action(Action::EXEC)
                .resource(&request.machine)
            })?;
            let initial_gen = initial_res.generation();
            if !initial_res.canonical_root().is_dir() {
                return Ok(WorkspaceFsReply::NotRunning(MachineState::Stopped));
            }
            let base =
                resolve_dir_confined(initial_res.canonical_root(), &request.root).map_err(|p| {
                    ProviderRefusal::new(reason::SW_PROVIDER_CONFIGURATION, p.message)
                        .action(Action::EXEC)
                        .resource(&request.machine)
                })?;
            drop(initial_res);

            let stop_on_error = request.stop_on_error.unwrap_or(true);
            let default_timeout = request.step_timeout.unwrap_or(request.timeout);
            let cap = request
                .max_output_bytes
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(DEFAULT_OUTPUT_CAP_BYTES);
            let start = self.clock.now();
            let batch_deadline = start.checked_add(request.timeout).ok();
            let mut remaining_budget = request.timeout;
            let mut results = Vec::with_capacity(request.steps.len());
            let mut all_ok = true;

            for step in &request.steps {
                let reservation = self.registry.begin_exec(&request.machine).map_err(|_| {
                    ProviderRefusal::new(
                        reason::SW_PROVIDER_TARGET_ABSENT,
                        format!(
                            "hostdir {} was detached during warm_exec batch",
                            request.machine
                        ),
                    )
                    .action(Action::EXEC)
                    .resource(&request.machine)
                })?;
                if reservation.generation() != initial_gen {
                    return Err(ProviderRefusal::new(
                        reason::SW_PROVIDER_TARGET_ABSENT,
                        format!(
                            "hostdir {} was re-enrolled during warm_exec batch",
                            request.machine
                        ),
                    )
                    .action(Action::EXEC)
                    .resource(&request.machine)
                    .into());
                }
                let canon = reservation.canonical_root().to_path_buf();

                let clock_remaining = batch_deadline
                    .map(|d| d.duration_since(self.clock.now()))
                    .unwrap_or(remaining_budget);
                let remaining = remaining_budget.min(clock_remaining);
                if remaining <= SignedDuration::ZERO {
                    all_ok = false;
                    if results.is_empty() {
                        results.push(StepResult {
                            argv: step.argv.clone(),
                            exit_code: -1,
                            timed_out: true,
                            error: Some(FsProblem::new(
                                "timeout",
                                format!("batch timeout ({}) exceeded", request.timeout),
                            )),
                            ..StepResult::default()
                        });
                    }
                    break;
                }

                let cwd = match &step.directory {
                    Some(sub) => match resolve_path_confined(&canon, &base, sub.as_str(), false) {
                        Ok(p) if p.is_dir() => p,
                        Ok(_) => {
                            all_ok = false;
                            results.push(StepResult {
                                argv: step.argv.clone(),
                                exit_code: -1,
                                error: Some(FsProblem::new(
                                    "not_found",
                                    format!("directory {} does not exist", sub.as_str()),
                                )),
                                ..StepResult::default()
                            });
                            if stop_on_error {
                                break;
                            }
                            continue;
                        }
                        Err(p) => {
                            all_ok = false;
                            results.push(StepResult {
                                argv: step.argv.clone(),
                                exit_code: -1,
                                error: Some(p),
                                ..StepResult::default()
                            });
                            if stop_on_error {
                                break;
                            }
                            continue;
                        }
                    },
                    None => base.clone(),
                };
                let mut env = request.env.clone();
                env.extend(step.env.clone());
                let step_limit = step.timeout.unwrap_or(default_timeout).min(remaining);
                match run_argv(
                    &self.registry,
                    &self.clock,
                    &request.machine,
                    reservation.generation(),
                    &cwd,
                    &step.argv,
                    &env,
                    None,
                    step_limit,
                    cap,
                )
                .await
                {
                    Ok(out) => {
                        if out.timed_out {
                            remaining_budget = SignedDuration::ZERO;
                        } else {
                            let spent = SignedDuration::from_millis(
                                i64::try_from(out.duration_ms).unwrap_or(i64::MAX),
                            );
                            remaining_budget = remaining_budget.saturating_sub(spent);
                        }
                        if out.status != 0 || out.timed_out {
                            all_ok = false;
                        }
                        let timed_out = out.timed_out;
                        results.push(StepResult {
                            argv: step.argv.clone(),
                            exit_code: i64::from(out.status),
                            timed_out,
                            duration_ms: out.duration_ms,
                            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
                            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
                            stdout_truncated: out.stdout_truncated,
                            stderr_truncated: out.stderr_truncated,
                            error: None,
                        });
                        if timed_out || (!all_ok && stop_on_error) {
                            break;
                        }
                    }
                    Err(ProviderError::Refused(r))
                        if r.reason == reason::SW_PROVIDER_TARGET_ABSENT =>
                    {
                        return Err(ProviderError::Refused(r));
                    }
                    Err(e) => {
                        all_ok = false;
                        results.push(StepResult {
                            argv: step.argv.clone(),
                            exit_code: -1,
                            error: Some(FsProblem::new("io", e.to_string())),
                            ..StepResult::default()
                        });
                        if stop_on_error {
                            break;
                        }
                    }
                }
            }
            let duration_ms = self
                .clock
                .now()
                .duration_since(start)
                .as_millis()
                .max(0)
                .try_into()
                .unwrap_or(u64::MAX);
            Ok(WorkspaceFsReply::Ok(WarmExecReply {
                steps: results,
                ok: all_ok,
                duration_ms,
            }))
        })
    }
}
