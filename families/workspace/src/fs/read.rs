//! `workspace.read.v1`, `workspace.search.v1` and `workspace.list.v1`: repeatable reads that
//! take no Lease and change nothing. Each verb's effect and the stateless fast path
//! ([`super::fast`]) serve a call through the same function here.

use serde_json::json;
use sw_compute::workspace_fs::{
    FsProblem, ListRequest, READ_HARD_CAP_BYTES, ReadRequest, SearchRequest,
};
use sw_compute::{GuestPath, OperationContext, RunDir};
use sw_kernel_types::EffectCall;
use sw_verb::{Described, Plain, Ran, RepeatableRead, Verb};

use super::args::{ListArguments, ReadArguments, SearchArguments};
use super::out::{ListOut, ReadOut, SearchOut};
use super::prefetch::Wanted;
use super::{READ_TIMEOUT, running};
use crate::Instances;
use crate::failure::WorkspaceFailure;

/// What the scope members every file verb takes mean.
pub(super) const SCOPE: [(&str, &str); 4] = [
    (
        "machine",
        "As the machines View names it, such as apple/int-9313.",
    ),
    (
        "instance",
        "The provider instance; the host's own when absent.",
    ),
    (
        "repository",
        "Its path under ~/stack, such as services/api.",
    ),
    (
        "root",
        "Instead of a repository, a directory under the home that paths are relative to, such as ~/work; the home when neither is named.",
    ),
];

/// A read needs its machine running: it starts nothing.
pub(super) const RUNNING: &str = "the machine is running";

/// `workspace.read.v1`.
pub(crate) struct Read {
    pub(crate) instances: Instances,
}

/// `workspace.search.v1`.
pub(crate) struct Search {
    pub(crate) instances: Instances,
}

/// `workspace.list.v1`.
pub(crate) struct List {
    pub(crate) instances: Instances,
}

/// Default byte budget for `workspace.read.v1` when the caller omits `max_total_bytes`:
/// kept at 38 KiB so default batched MCP reads fit cleanly inside inline tool-result limits
/// without spilling to temp files (callers may still request up to `READ_HARD_CAP_BYTES`).
const DEFAULT_READ_BATCH_BYTES: u64 = 38 << 10;

/// Serves one read batch.
pub(crate) async fn read(
    instances: &Instances,
    op: &OperationContext,
    arguments: ReadArguments,
) -> Result<Ran<ReadOut>, WorkspaceFailure> {
    let scope = arguments.scope();
    let root = scope.dir()?;
    if arguments.items.is_empty() {
        return Err(WorkspaceFailure::Arguments(
            "a read names at least one item".into(),
        ));
    }
    let reached = instances.fs(&scope)?;
    let request = ReadRequest {
        machine: reached.name.clone(),
        root,
        items: arguments.items.into_iter().map(Into::into).collect(),
        max_total_bytes: Some(
            arguments
                .max_total_bytes
                .unwrap_or(DEFAULT_READ_BATCH_BYTES)
                .min(READ_HARD_CAP_BYTES),
        ),
        include_line_numbers: arguments.include_line_numbers,
        timeout: READ_TIMEOUT,
    };
    let fs = reached
        .prefetched(op, &[Wanted::Read(request.clone())], None)
        .await?;
    let reply = running(&reached.machine, fs.read(op, request).await?)?;
    let found = reply.items.iter().filter(|i| i.exists).count();
    let summary = format!(
        "Read {found} of {} files ({} bytes) in {} on {}.",
        reply.items.len(),
        reply.total_bytes,
        scope.label(),
        reached.machine
    );
    let output = ReadOut {
        machine: reached.machine,
        root: scope.label(),
        items: reply.items,
        total_bytes: reply.total_bytes,
    };
    Ok(Ran::new(output, json!({"read": found}), summary))
}

/// Normalises a relative subpath under the scope root, returning `None` for the root itself.
fn clean_subpath(path: Option<&str>) -> Option<&str> {
    path.map(|p| p.trim_matches('/'))
        .filter(|p| !p.is_empty() && *p != ".")
}

/// The directory a search runs in: the scope's, or `path` under it.
fn under(root: RunDir, path: Option<&str>) -> Result<RunDir, WorkspaceFailure> {
    let Some(path) = clean_subpath(path) else {
        return Ok(root);
    };
    let joined = match &root {
        RunDir::Home => path.to_owned(),
        RunDir::UnderHome(dir) => format!("{dir}/{path}"),
    };
    GuestPath::new(joined)
        .map(RunDir::UnderHome)
        .map_err(|e| WorkspaceFailure::Arguments(e.to_string()))
}

/// Serves one search.
pub(crate) async fn search(
    instances: &Instances,
    op: &OperationContext,
    arguments: SearchArguments,
) -> Result<Ran<SearchOut>, WorkspaceFailure> {
    let scope = arguments.scope();
    let subpath = clean_subpath(arguments.path.as_deref()).map(str::to_owned);
    let root = under(scope.dir()?, subpath.as_deref())?;
    if arguments.pattern.is_empty() {
        return Err(WorkspaceFailure::Arguments(
            "a search names a non-empty pattern".into(),
        ));
    }
    let reached = instances.fs(&scope)?;
    let request = SearchRequest {
        machine: reached.name.clone(),
        root,
        pattern: arguments.pattern.clone(),
        literal: arguments.literal,
        case_sensitive: arguments.case_sensitive,
        globs: arguments.globs.clone(),
        max_matches: arguments.max_matches,
        context_lines: arguments.context_lines,
        max_bytes: arguments.max_bytes,
        timeout: READ_TIMEOUT,
    };
    let mut prefix = subpath.clone();
    let first = reached.fs.search(op, request).await;
    let not_a_dir = match &first {
        Ok(sw_compute::WorkspaceFsReply::Ok(r)) => r
            .error
            .as_ref()
            .is_some_and(|e| e.code == "not_a_directory"),
        Err(sw_compute::ProviderError::Failed { message, .. }) => {
            message.contains("not_a_directory")
        }
        _ => false,
    };
    let mut reply = if not_a_dir && let Some(target_file) = subpath.as_deref() {
        // When `path` names a single file rather than a directory, search its parent directory
        // filtered to that exact file name so callers can scope searches to one file.
        let (parent, file) = match target_file.rsplit_once('/') {
            Some((dir, name)) => (Some(dir), name),
            None => (None, target_file),
        };
        prefix = parent.map(str::to_owned);
        let retry_root = under(scope.dir()?, parent)?;
        let retry = SearchRequest {
            machine: reached.name.clone(),
            root: retry_root,
            pattern: arguments.pattern,
            literal: arguments.literal,
            case_sensitive: arguments.case_sensitive,
            globs: vec![file.to_owned()],
            max_matches: arguments.max_matches,
            context_lines: arguments.context_lines,
            max_bytes: arguments.max_bytes,
            timeout: READ_TIMEOUT,
        };
        running(&reached.machine, reached.fs.search(op, retry).await?)?
    } else {
        running(&reached.machine, first?)?
    };
    // The provider ran inside `<root>/<prefix>`; rebase every match path back to `<root>`
    // so callers can hand matches straight to `workspace.read.v1` and `workspace.patch.v1`.
    if let Some(prefix) = prefix.as_deref() {
        for m in &mut reply.matches {
            let rel = m.path.trim_start_matches("./").trim_start_matches('/');
            m.path = if rel.is_empty() {
                prefix.to_owned()
            } else {
                format!("{prefix}/{rel}")
            };
        }
    }
    let count = reply.matches.len() as u64;
    let summary = format!(
        "Found {count} matches{} in {} files under {} on {}.",
        if reply.truncated { ", truncated," } else { "" },
        reply.files_searched,
        scope.label(),
        reached.machine
    );
    let output = SearchOut {
        machine: reached.machine,
        root: scope.label(),
        matches: reply.matches,
        match_count: count,
        truncated: reply.truncated,
        files_searched: reply.files_searched,
        engine: reply.engine,
        error: reply.error,
    };
    Ok(Ran::new(output, json!({"matches": count}), summary))
}

/// Serves one listing.
pub(crate) async fn list(
    instances: &Instances,
    op: &OperationContext,
    arguments: ListArguments,
) -> Result<Ran<ListOut>, WorkspaceFailure> {
    let scope = arguments.scope();
    let root = scope.dir()?;
    let reached = instances.fs(&scope)?;
    if arguments.path.starts_with('/') {
        let output = ListOut {
            machine: reached.machine.clone(),
            root: scope.label(),
            path: arguments.path.clone(),
            entries: Vec::new(),
            truncated: false,
            skipped: Vec::new(),
            error: Some(FsProblem::new(
                "escape_refused",
                format!(
                    "{:?} leaves the root; name a path under it with no `..` part",
                    arguments.path
                ),
            )),
        };
        let summary = format!(
            "Refused listing {} under {} on {}: escape_refused.",
            arguments.path,
            scope.label(),
            reached.machine
        );
        return Ok(Ran::new(output, json!({"entries": 0}), summary));
    }
    let path = match arguments.path.trim_end_matches('/') {
        "." => String::new(),
        other => other.to_owned(),
    };
    let request = ListRequest {
        machine: reached.name.clone(),
        root,
        path: path.clone(),
        depth: arguments.depth,
        max_entries: arguments.max_entries,
        include_hidden: arguments.include_hidden,
        skip: arguments.skip,
        timeout: READ_TIMEOUT,
    };
    let reply = running(&reached.machine, reached.fs.list(op, request).await?)?;
    let summary = format!(
        "Listed {} entries{} under {}/{path} on {}.",
        reply.entries.len(),
        if reply.truncated { ", truncated," } else { "" },
        scope.label(),
        reached.machine
    );
    let entries = reply.entries.len();
    let output = ListOut {
        machine: reached.machine,
        root: scope.label(),
        path,
        entries: reply.entries,
        truncated: reply.truncated,
        skipped: reply.skipped,
        error: reply.error,
    };
    Ok(Ran::new(output, json!({"entries": entries}), summary))
}

/// The scope members' meanings followed by the verb's own.
fn arguments(own: &[(&'static str, &'static str)]) -> Vec<(&'static str, &'static str)> {
    [&SCOPE[..], own].concat()
}

impl Verb for Read {
    const NAME: &'static str = "workspace.read.v1";
    type Input = ReadArguments;
    type Output = ReadOut;
    type Class = RepeatableRead;
    type Failure = WorkspaceFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Read several files, or line ranges of them, in a running machine in one call, each with its SHA-256 digest.",
            "Reading guest source before an edit: pass a file's sha256 to workspace.patch.v1 as expected_sha256.",
        )
        .prerequisite(RUNNING, None)
        .example(json!({"machine": "firecracker/int-9313", "repository": "frontends/frontend",
            "items": [{"path": "src/app.ts", "start_line": 1, "end_line": 120}],
            "include_line_numbers": true}))
        .arguments(&arguments(&[
            (
                "items",
                "Files to read: path, and start_line and end_line, or byte_offset from a truncated item's next_byte_offset.",
            ),
            (
                "max_total_bytes",
                "The batch's byte budget: 65536 by default, 131072 at most.",
            ),
            (
                "include_line_numbers",
                "Prefix each line with its number and a tab.",
            ),
        ]))
    }

    async fn run(
        &self,
        input: ReadArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<ReadOut>, WorkspaceFailure> {
        read(&self.instances, &OperationContext::of(&call, None), input).await
    }
}

impl Verb for Search {
    const NAME: &'static str = "workspace.search.v1";
    type Input = SearchArguments;
    type Output = SearchOut;
    type Class = RepeatableRead;
    type Failure = WorkspaceFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Search code in a running machine's checkout for a pattern, answering each match's path, line and text.",
            "Finding a symbol or string in guest code instead of running rg through a shell.",
        )
        .prerequisite(RUNNING, None)
        .example(json!({"machine": "firecracker/int-9313", "repository": "frontends/frontend",
            "pattern": "deriveDeskPhase", "literal": true, "globs": ["*.ts"]}))
        .arguments(&arguments(&[
            ("pattern", "A regular expression, or a literal string with literal: true."),
            ("path", "A directory under the scope to search; all of it by default."),
            ("literal", "Match the pattern as written."),
            ("case_sensitive", "True by default."),
            ("globs", "Globs selecting the files searched, such as *.ts or !dist/**."),
            ("max_matches", "The most matches to answer."),
            ("context_lines", "Lines of context before and after each match."),
            ("max_bytes", "The most bytes of matches to answer."),
        ]))
    }

    async fn run(
        &self,
        input: SearchArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<SearchOut>, WorkspaceFailure> {
        search(&self.instances, &OperationContext::of(&call, None), input).await
    }
}

impl Verb for List {
    const NAME: &'static str = "workspace.list.v1";
    type Input = ListArguments;
    type Output = ListOut;
    type Class = RepeatableRead;
    type Failure = WorkspaceFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "List a directory in a running machine, with each entry's kind, size, mode and modification time.",
            "Seeing what a guest directory holds instead of running ls or find through a shell.",
        )
        .prerequisite(RUNNING, None)
        .example(json!({"machine": "firecracker/int-9313", "repository": "frontends/frontend",
            "path": "src", "depth": 2}))
        .arguments(&arguments(&[
            ("path", "The directory under the scope; the scope itself by default."),
            ("depth", "How deep to walk: 1, the directory's own entries, by default."),
            ("max_entries", "The most entries to answer."),
            ("include_hidden", "True by default."),
            ("skip", "Names never listed or entered: .git and node_modules by default."),
        ]))
    }

    async fn run(
        &self,
        input: ListArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<ListOut>, WorkspaceFailure> {
        list(&self.instances, &OperationContext::of(&call, None), input).await
    }
}
