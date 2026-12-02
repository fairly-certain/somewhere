//! `workspace.outline.v1`: fast structural symbol outlines across files or a directory,
//! served on the stateless read fast path over `WorkspaceFs::{list,read}`. Gives agents
//! exported types, interfaces, classes, functions, components and exact 1-based line ranges
//! plus each file's `sha256` in a few kilobytes instead of reading dozens of full files.

use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::task::Poll;

use serde_json::json;
use sw_compute::OperationContext;
use sw_compute::workspace_fs::{
    ListRequest, READ_HARD_CAP_BYTES, ReadItem, ReadReply, ReadRequest,
};
use sw_kernel_types::EffectCall;
use sw_verb::{Described, Plain, Ran, RepeatableRead, Verb};

use super::args::OutlineArguments;
use super::out::{FileOutline, OutlineOut};
use super::read::{RUNNING, SCOPE};
use super::{READ_TIMEOUT, running};
use crate::Instances;
use crate::failure::WorkspaceFailure;

mod parse;

pub(crate) use parse::extract_outline;
use parse::{is_source_file, is_test_file};

/// Default maximum files outlined in one directory call.
const DEFAULT_MAX_FILES: usize = 30;
/// Hard ceiling on files outlined in one call.
const HARD_MAX_FILES: usize = 60;
/// Default directory traversal depth when outlining a directory.
const DEFAULT_DEPTH: u64 = 4;
/// Files per `WorkspaceFs::read` batch.
const READ_BATCH_FILES: usize = 12;

/// `workspace.outline.v1`.
pub(crate) struct Outline {
    pub(crate) instances: Instances,
}

impl Verb for Outline {
    const NAME: &'static str = "workspace.outline.v1";
    type Input = OutlineArguments;
    type Output = OutlineOut;
    type Class = RepeatableRead;
    type Failure = WorkspaceFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Extract compact structural symbol outlines (exports, types, interfaces, classes, functions, components, line ranges and sha256 digests) across files or a directory in a running machine.",
            "Surveying a module or directory before reading full files: returns symbol skeletons, line ranges and sha256 digests across dozens of files in one fast call.",
        )
        .avoid_when("Reading full function bodies, which is workspace.read.v1.")
        .prerequisite(RUNNING, None)
        .example(json!({
            "machine": "docker/dev-box",
            "repository": "packages/web",
            "path": "src/routes/billing"
        }))
        .arguments(
            &[
                &SCOPE[..],
                &[
                    (
                        "paths",
                        "Explicit relative file paths to outline; omit to outline source files under path.",
                    ),
                    (
                        "path",
                        "Directory under the scope to outline when paths is empty (e.g. src/routes/billing).",
                    ),
                    ("depth", "Directory traversal depth when using path (default 4)."),
                    ("max_files", "Maximum files to outline (default 30, max 60)."),
                    (
                        "include_imports",
                        "Also list import/use lines per file (false by default).",
                    ),
                    (
                        "exclude_tests",
                        "Skip test/spec files (*.test.*, *.spec.*, __tests__/*) when outlining a directory (false by default).",
                    ),
                    (
                        "exported_only",
                        "Return only exported/public symbols for ultra-compact outlines (false by default).",
                    ),
                ],
            ]
            .concat(),
        )
    }

    async fn run(
        &self,
        arguments: OutlineArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<OutlineOut>, WorkspaceFailure> {
        let op = OperationContext::of(&call, None);
        outline(&self.instances, &op, arguments).await
    }
}

/// Serves one `workspace.outline.v1` call (used by both the Verb and `FastReads`).
pub(crate) async fn outline(
    instances: &Instances,
    op: &OperationContext,
    arguments: OutlineArguments,
) -> Result<Ran<OutlineOut>, WorkspaceFailure> {
    let scope = arguments.scope();
    let root = scope.dir()?;
    let reached = instances.fs(&scope)?;
    let max_files = usize::try_from(
        arguments
            .max_files
            .unwrap_or(DEFAULT_MAX_FILES as u64)
            .clamp(1, HARD_MAX_FILES as u64),
    )
    .unwrap_or(DEFAULT_MAX_FILES);

    let (mut target_paths, mut truncated) = if !arguments.paths.is_empty() {
        let trunc = arguments.paths.len() > max_files;
        let paths: Vec<String> = arguments.paths.into_iter().take(max_files).collect();
        (paths, trunc)
    } else {
        let dir_path = match arguments.path.as_deref().map(|p| p.trim_matches('/')) {
            Some("." | "") | None => String::new(),
            Some(other) => other.to_owned(),
        };
        let list_req = ListRequest {
            machine: reached.name.clone(),
            root: root.clone(),
            path: dir_path,
            depth: Some(arguments.depth.unwrap_or(DEFAULT_DEPTH).min(8)),
            max_entries: Some(500),
            include_hidden: Some(false),
            skip: Some(
                super::capsule::SKIP
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect(),
            ),
            timeout: READ_TIMEOUT,
        };
        let listed = running(&reached.machine, reached.fs.list(op, list_req).await?)?;
        if let Some(err) = listed.error {
            return Err(WorkspaceFailure::Arguments(format!(
                "{}: {}",
                err.code, err.message
            )));
        }
        let mut sources: Vec<String> = listed
            .entries
            .into_iter()
            .filter(|e| {
                e.kind.as_deref() == Some("file")
                    && is_source_file(&e.path)
                    && (!arguments.exclude_tests || !is_test_file(&e.path))
            })
            .map(|e| e.path)
            .collect();
        sources.sort();
        let trunc = listed.truncated || sources.len() > max_files;
        sources.truncate(max_files);
        (sources, trunc)
    };

    let chunk_futures: Vec<BoxFuture<'_, Result<ReadReply, WorkspaceFailure>>> = target_paths
        .chunks(READ_BATCH_FILES)
        .map(|chunk| {
            let items: Vec<ReadItem> = chunk
                .iter()
                .map(|path| ReadItem {
                    path: path.clone(),
                    ..ReadItem::default()
                })
                .collect();
            let read_req = ReadRequest {
                machine: reached.name.clone(),
                root: root.clone(),
                items,
                max_total_bytes: Some(READ_HARD_CAP_BYTES),
                include_line_numbers: false,
                timeout: READ_TIMEOUT,
            };
            let machine = reached.machine.clone();
            let fs = &reached.fs;
            Box::pin(async move { running(&machine, fs.read(op, read_req).await?) })
                as BoxFuture<'_, Result<ReadReply, WorkspaceFailure>>
        })
        .collect();
    let replies = join_all(chunk_futures).await;

    let mut files = Vec::with_capacity(target_paths.len());
    for reply in replies {
        let reply = reply?;
        for item in reply.items {
            if let Some(error) = item.error {
                files.push(FileOutline {
                    path: item.path,
                    lines: item.total_lines,
                    sha256: item.sha256,
                    imports: Vec::new(),
                    symbols: Vec::new(),
                    error: Some(error),
                });
                continue;
            }
            let (mut symbols, imports) =
                extract_outline(&item.path, &item.content, arguments.include_imports);
            if arguments.exported_only {
                symbols.retain(|s| s.exported);
            }
            files.push(FileOutline {
                path: item.path,
                lines: item.total_lines,
                sha256: item.sha256,
                imports,
                symbols,
                error: None,
            });
        }
    }

    target_paths.clear();
    let file_count = files.len() as u64;
    let total_symbols: usize = files.iter().map(|f| f.symbols.len()).sum();
    if file_count == 0 {
        truncated = false;
    }
    let summary = format!(
        "Outlined {file_count} files ({total_symbols} symbols){} in {} on {}.",
        if truncated { ", truncated," } else { "" },
        scope.label(),
        reached.machine
    );
    let output = OutlineOut {
        machine: reached.machine,
        root: scope.label(),
        files,
        file_count,
        truncated,
    };
    Ok(Ran::new(
        output,
        json!({"files": file_count, "symbols": total_symbols}),
        summary,
    ))
}

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

async fn join_all<T>(mut futures: Vec<BoxFuture<'_, T>>) -> Vec<T> {
    let mut outputs: Vec<Option<T>> = (0..futures.len()).map(|_| None).collect();
    poll_fn(|cx| {
        let mut pending = false;
        for (slot, fut) in outputs.iter_mut().zip(futures.iter_mut()) {
            if slot.is_some() {
                continue;
            }
            match fut.as_mut().poll(cx) {
                Poll::Ready(val) => *slot = Some(val),
                Poll::Pending => pending = true,
            }
        }
        if pending {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
    .await;
    outputs.into_iter().flatten().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_ts_exports_components_hooks_and_class_methods() {
        let src = r#"import { useState } from 'react';
export interface DeskProps {
  enabled: boolean;
}
export type Cue = 'saved' | 'check' | 'problem';
export function useCueSound(id: string) {
  const [on, setOn] = useState(true);
  return { on, setOn };
}
export const DeskToolbar = ({ enabled }: DeskProps) => {
  return enabled ? null : null;
};
export class DeskSession {
  start() {
    return true;
  }
  private dispose() {
    return;
  }
}
"#;
        let (symbols, imports) = extract_outline("desk-controls.tsx", src, true);
        assert_eq!(imports, vec!["import { useState } from 'react';"]);
        let names: Vec<(&str, &str, bool)> = symbols
            .iter()
            .map(|s| (s.kind.as_str(), s.name.as_str(), s.exported))
            .collect();
        assert_eq!(
            names,
            vec![
                ("interface", "DeskProps", true),
                ("type", "Cue", true),
                ("function", "useCueSound", true),
                ("const", "DeskToolbar", true),
                ("class", "DeskSession", true),
                ("method", "start", true),
                ("method", "dispose", false),
            ]
        );
        assert_eq!(symbols[2].line, 6);
        assert_eq!(symbols[2].end_line, 9);
    }

    #[tokio::test]
    async fn outline_reads_chunks_concurrently_preserving_order_and_reuses_capsule_skip() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex, PoisonError};
        use sw_compute::workspace_fs::{
            FsFuture, FsMeta, ListReply, PatchReply, PatchRequest, ReadResult, SearchReply,
            SearchRequest, StatReply, StatRequest, WarmExecReply, WarmExecRequest,
        };
        use sw_compute::{InstanceId, ProviderKind, WorkspaceFs, WorkspaceFsReply};
        use sw_kernel_types::{CapabilityName, DaemonId, DaemonIdentity, OperationId};

        struct ConcurrentMockFs {
            seen_skip: Mutex<Option<Vec<String>>>,
            in_flight: AtomicUsize,
            max_in_flight: AtomicUsize,
            barrier: Arc<tokio::sync::Barrier>,
        }

        impl WorkspaceFs for ConcurrentMockFs {
            fn list<'a>(
                &'a self,
                _: &'a OperationContext,
                request: ListRequest,
            ) -> FsFuture<'a, ListReply> {
                *self
                    .seen_skip
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = request.skip;
                let entries: Vec<FsMeta> = (0..15)
                    .map(|i| FsMeta {
                        path: format!("src/f{i:02}.ts"),
                        exists: true,
                        kind: Some("file".into()),
                        ..FsMeta::default()
                    })
                    .collect();
                Box::pin(async move {
                    Ok(WorkspaceFsReply::Ok(ListReply {
                        entries,
                        ..ListReply::default()
                    }))
                })
            }

            fn read<'a>(
                &'a self,
                _: &'a OperationContext,
                request: ReadRequest,
            ) -> FsFuture<'a, ReadReply> {
                Box::pin(async move {
                    let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                    self.max_in_flight.fetch_max(cur, Ordering::SeqCst);
                    // Both chunks (12 files + 3 files) must arrive concurrently.
                    self.barrier.wait().await;
                    let items = request
                        .items
                        .into_iter()
                        .map(|item| {
                            let stem = item
                                .path
                                .trim_start_matches("src/")
                                .trim_end_matches(".ts")
                                .to_owned();
                            ReadResult {
                                path: item.path,
                                exists: true,
                                total_lines: Some(1),
                                content: format!("export function fn_{stem}() {{ return 1; }}\n"),
                                ..ReadResult::default()
                            }
                        })
                        .collect();
                    self.in_flight.fetch_sub(1, Ordering::SeqCst);
                    Ok(WorkspaceFsReply::Ok(ReadReply {
                        items,
                        total_bytes: 0,
                    }))
                })
            }

            fn stat<'a>(
                &'a self,
                _: &'a OperationContext,
                _: StatRequest,
            ) -> FsFuture<'a, StatReply> {
                Box::pin(async { Ok(WorkspaceFsReply::Ok(StatReply::default())) })
            }

            fn search<'a>(
                &'a self,
                _: &'a OperationContext,
                _: SearchRequest,
            ) -> FsFuture<'a, SearchReply> {
                Box::pin(async { Ok(WorkspaceFsReply::Ok(SearchReply::default())) })
            }

            fn patch<'a>(
                &'a self,
                _: &'a OperationContext,
                _: PatchRequest,
            ) -> FsFuture<'a, PatchReply> {
                Box::pin(async { Ok(WorkspaceFsReply::Ok(PatchReply::default())) })
            }

            fn warm_exec<'a>(
                &'a self,
                _: &'a OperationContext,
                _: WarmExecRequest,
            ) -> FsFuture<'a, WarmExecReply> {
                Box::pin(async { Ok(WorkspaceFsReply::Ok(WarmExecReply::default())) })
            }
        }

        let fs = Arc::new(ConcurrentMockFs {
            seen_skip: Mutex::new(None),
            in_flight: AtomicUsize::new(0),
            max_in_flight: AtomicUsize::new(0),
            barrier: Arc::new(tokio::sync::Barrier::new(2)),
        });
        let id = InstanceId::new("local").unwrap();
        let instances = Instances {
            all: vec![crate::Reach {
                id: id.clone(),
                kind: ProviderKind::new("fake").unwrap(),
                checkouts: None,
                fs: Some(fs.clone()),
            }],
            host: Some(id),
        };
        let now: jiff::Timestamp = "2026-11-08T12:00:00Z".parse().unwrap();
        let op = OperationContext::unleased(
            OperationId::from_parts(now, 1),
            DaemonIdentity::alone(DaemonId::from_parts(now, 1)),
            CapabilityName::new(Outline::NAME).unwrap(),
            None,
        );
        let args: OutlineArguments =
            serde_json::from_value(json!({"machine": "fake/box", "root": "app"})).unwrap();
        let ran = outline(&instances, &op, args).await.unwrap();

        assert_eq!(
            fs.max_in_flight.load(Ordering::SeqCst),
            2,
            "outline must read chunks concurrently"
        );
        let skip = fs
            .seen_skip
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .expect("list_req.skip must be populated");
        for dir in super::super::capsule::SKIP {
            assert!(
                skip.iter().any(|s| s == dir),
                "missing capsule::SKIP dir {dir} in {skip:?}"
            );
        }
        let paths: Vec<&str> = ran.output.files.iter().map(|f| f.path.as_str()).collect();
        let expected: Vec<String> = (0..15).map(|i| format!("src/f{i:02}.ts")).collect();
        assert_eq!(
            paths, expected,
            "file order must be preserved across chunks"
        );
    }
}
