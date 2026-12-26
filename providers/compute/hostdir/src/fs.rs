//! Bounded host `WorkspaceFs` strictly confined to an enrolled folder's `canonical_root`.

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use sha2::{Digest as _, Sha256};
use sw_compute::workspace_fs::{
    FsFuture, FsMeta, FsProblem, ListReply, ListRequest, PatchReply, PatchRequest,
    READ_HARD_CAP_BYTES, READ_ITEM_BYTES, READ_TOTAL_BYTES, ReadItem, ReadReply, ReadRequest,
    ReadResult, SearchReply, SearchRequest, StatReply, StatRequest, StepResult, WarmExecReply,
    WarmExecRequest, WorkspaceFs, WorkspaceFsReply,
};
use sw_compute::{
    Action, Clock, InstanceId, MachineState, OperationContext, ProviderError, ProviderRefusal,
    RunDir, reason,
};

use crate::exec::{DEFAULT_OUTPUT_CAP_BYTES, run_argv};
use crate::fs_patch::apply_patch;
use crate::fs_search::{list_dir, search_dir, stat_one};
use crate::registry::HostdirRegistry;

const BINARY_PROBE: usize = 8000;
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

fn read_one(
    canonical_root: &Path,
    base_root: &Path,
    item: &ReadItem,
    budget: u64,
    line_numbers: bool,
) -> (ReadResult, u64) {
    let mut out = ReadResult {
        path: item.path.clone(),
        ..ReadResult::default()
    };
    let abs = match resolve_path_confined(canonical_root, base_root, &item.path, false) {
        Ok(p) => p,
        Err(p) => {
            out.error = Some(p);
            return (out, 0);
        }
    };
    let meta = match std::fs::metadata(&abs) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            out.error = Some(FsProblem::new(
                "not_found",
                format!("{} does not exist", item.path),
            ));
            return (out, 0);
        }
        Err(e) => {
            out.error = Some(FsProblem::new("io", e.to_string()));
            return (out, 0);
        }
    };
    out.exists = true;
    if meta.is_dir() {
        out.error = Some(FsProblem::new(
            "is_directory",
            format!("{} is a directory", item.path),
        ));
        return (out, 0);
    }
    if !meta.file_type().is_file() {
        out.error = Some(FsProblem::new(
            "not_regular",
            format!("{} is not a regular file", item.path),
        ));
        return (out, 0);
    }
    let data = match std::fs::read(&abs) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            out.error = Some(FsProblem::new("permission_denied", e.to_string()));
            return (out, 0);
        }
        Err(e) => {
            out.error = Some(FsProblem::new("io", e.to_string()));
            return (out, 0);
        }
    };
    out.size = Some(data.len() as u64);
    out.sha256 = Some(sha256_tagged(&data));
    let Ok(text) = std::str::from_utf8(&data) else {
        out.error = Some(FsProblem::new(
            "binary_file",
            format!("{} is not UTF-8", item.path),
        ));
        return (out, 0);
    };
    if is_binary(&data) {
        out.error = Some(FsProblem::new(
            "binary_file",
            format!("{} is binary", item.path),
        ));
        return (out, 0);
    }
    let starts = line_starts(&data);
    let total = starts.len() as u64;
    out.total_lines = Some(total);
    let (start, end) = match item.byte_offset {
        Some(off) => {
            let mut at = usize::try_from(off).unwrap_or(usize::MAX).min(text.len());
            while at < text.len() && !text.is_char_boundary(at) {
                at += 1;
            }
            (at, text.len())
        }
        None => {
            let first = item.start_line.unwrap_or(1).max(1);
            let last = item.end_line.unwrap_or(total).min(total);
            if total == 0 {
                (0, 0)
            } else if first > total || last < first {
                out.error = Some(FsProblem::new(
                    "range_out_of_bounds",
                    format!("lines {first}..={last} are outside 1..={total}"),
                ));
                return (out, 0);
            } else {
                (
                    starts.get((first - 1) as usize).copied().unwrap_or(0),
                    starts.get(last as usize).copied().unwrap_or(text.len()),
                )
            }
        }
    };
    let limit = item
        .max_bytes
        .unwrap_or(READ_ITEM_BYTES)
        .min(READ_HARD_CAP_BYTES)
        .min(budget) as usize;
    let mut cut = end;
    if end - start > limit {
        let mut hard = start + limit;
        while !text.is_char_boundary(hard) {
            hard -= 1;
        }
        cut = text[start..hard]
            .rfind('\n')
            .map_or(hard, |at| start + at + 1);
        out.truncated = true;
        out.next_byte_offset = Some(cut as u64);
    }
    let slice = &text[start..cut];
    if !slice.is_empty() {
        let first = starts.partition_point(|s| *s <= start).max(1) as u64;
        out.start_line = Some(first);
        out.end_line = Some(starts.partition_point(|s| *s < cut).max(1) as u64);
        out.content = if line_numbers {
            slice
                .split_inclusive('\n')
                .enumerate()
                .map(|(i, line)| format!("{:>6}\t{line}", first + i as u64))
                .collect()
        } else {
            slice.to_owned()
        };
    }
    (out, (cut - start) as u64)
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
        _op: &'a OperationContext,
        request: SearchRequest,
    ) -> FsFuture<'a, SearchReply> {
        Box::pin(async move {
            let (canon, base) = match self.lookup_roots(&request.machine, &request.root)? {
                Ok(roots) => roots,
                Err(state) => return Ok(WorkspaceFsReply::NotRunning(state)),
            };
            Ok(WorkspaceFsReply::Ok(search_dir(&canon, &base, &request)))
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
            let (canon, base) = match self.lookup_roots(&request.machine, &request.root)? {
                Ok(roots) => roots,
                Err(state) => return Ok(WorkspaceFsReply::NotRunning(state)),
            };
            let stop_on_error = request.stop_on_error.unwrap_or(true);
            let default_timeout = request.step_timeout.unwrap_or(request.timeout);
            let cap = request
                .max_output_bytes
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(DEFAULT_OUTPUT_CAP_BYTES);
            let start = self.clock.now();
            let mut results = Vec::with_capacity(request.steps.len());
            let mut all_ok = true;
            for step in &request.steps {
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
                let timeout = step.timeout.unwrap_or(default_timeout);
                match run_argv(
                    &self.registry,
                    &self.clock,
                    &request.machine,
                    &cwd,
                    &step.argv,
                    &env,
                    None,
                    timeout,
                    cap,
                )
                .await
                {
                    Ok(out) => {
                        if out.status != 0 || out.timed_out {
                            all_ok = false;
                        }
                        results.push(StepResult {
                            argv: step.argv.clone(),
                            exit_code: i64::from(out.status),
                            timed_out: out.timed_out,
                            duration_ms: out.duration_ms,
                            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
                            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
                            stdout_truncated: out.stdout_truncated,
                            stderr_truncated: out.stderr_truncated,
                            error: None,
                        });
                        if !all_ok && stop_on_error {
                            break;
                        }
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
