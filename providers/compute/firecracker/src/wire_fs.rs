//! The workspace calls of `forge-compute` in `forge-guest-protocol`'s v2 wire types and back,
//! field for field.

use sw_compute::RunDir;
use sw_compute::workspace_fs as fs;
use sw_guest_protocol::wire;

/// A root in the wire's form: home-relative, empty for the home itself.
fn root(dir: &RunDir) -> String {
    match dir {
        RunDir::Home => String::new(),
        RunDir::UnderHome(path) => path.as_str().to_owned(),
    }
}

fn millis(span: jiff::SignedDuration) -> u64 {
    u64::try_from(span.as_millis()).unwrap_or(0)
}

fn problem(p: Option<wire::Problem>) -> Option<fs::FsProblem> {
    p.map(|p| fs::FsProblem {
        code: p.code,
        message: p.message,
    })
}

pub(crate) fn read_request(r: &fs::ReadRequest) -> wire::ReadRequest {
    wire::ReadRequest {
        root: root(&r.root),
        items: r
            .items
            .iter()
            .map(|i| wire::ReadItem {
                path: i.path.clone(),
                start_line: i.start_line,
                end_line: i.end_line,
                byte_offset: i.byte_offset,
                max_bytes: i.max_bytes,
            })
            .collect(),
        max_total_bytes: r.max_total_bytes,
        include_line_numbers: r.include_line_numbers,
    }
}

pub(crate) fn read_reply(r: wire::ReadResponse) -> fs::ReadReply {
    fs::ReadReply {
        items: r
            .items
            .into_iter()
            .map(|i| fs::ReadResult {
                path: i.path,
                exists: i.exists,
                size: i.size,
                sha256: i.sha256,
                total_lines: i.total_lines,
                start_line: i.start_line,
                end_line: i.end_line,
                truncated: i.truncated,
                next_byte_offset: i.next_byte_offset,
                content: i.content,
                error: problem(i.error),
            })
            .collect(),
        total_bytes: r.total_bytes,
    }
}

fn edit_op(op: &fs::EditOp) -> wire::EditOp {
    match op.clone() {
        fs::EditOp::ReplaceExact {
            target,
            replacement,
            expected_matches,
            replace_all,
        } => wire::EditOp::ReplaceExact {
            target,
            replacement,
            expected_matches,
            replace_all,
        },
        fs::EditOp::ReplaceRange {
            start_line,
            end_line,
            replacement,
        } => wire::EditOp::ReplaceRange {
            start_line,
            end_line,
            replacement,
        },
        fs::EditOp::WriteFile {
            content,
            create_parents,
            overwrite,
        } => wire::EditOp::WriteFile {
            content,
            create_parents,
            overwrite,
        },
        fs::EditOp::DeleteFile => wire::EditOp::DeleteFile,
    }
}

pub(crate) fn patch_request(r: &fs::PatchRequest) -> wire::PatchRequest {
    wire::PatchRequest {
        root: root(&r.root),
        edits: r
            .edits
            .iter()
            .map(|e| wire::Edit {
                path: e.path.clone(),
                expected_sha256: e.expected_sha256.clone(),
                op: edit_op(&e.op),
            })
            .collect(),
        return_before_bytes_limit: r.return_before_bytes_limit,
        fsync: r.fsync,
    }
}

pub(crate) fn patch_reply(r: wire::PatchResponse) -> fs::PatchReply {
    fs::PatchReply {
        applied: r.applied,
        touched: r.touched,
        before_snapshots: r
            .before_snapshots
            .into_iter()
            .map(|s| fs::BeforeSnapshot {
                path: s.path,
                existed: s.existed,
                sha256: s.sha256,
                mode: s.mode,
                content: s.content,
                omitted: s.omitted,
            })
            .collect(),
        after_digests: r
            .after_digests
            .into_iter()
            .map(|d| fs::AfterDigest {
                path: d.path,
                exists: d.exists,
                sha256: d.sha256,
            })
            .collect(),
        error: r.error.map(|e| fs::PatchProblem {
            code: e.code,
            message: e.message,
            edit_index: e.edit_index,
            path: e.path,
            count: e.count,
            lines: e.lines,
            context: e
                .context
                .into_iter()
                .map(|c| fs::ContextLine {
                    line: c.line,
                    text: c.text,
                })
                .collect(),
        }),
    }
}

pub(crate) fn search_request(r: &fs::SearchRequest) -> wire::SearchRequest {
    wire::SearchRequest {
        root: root(&r.root),
        pattern: r.pattern.clone(),
        literal: r.literal,
        case_sensitive: r.case_sensitive,
        globs: r.globs.clone(),
        max_matches: r.max_matches,
        context_lines: r.context_lines,
        max_bytes: r.max_bytes,
        engine: None,
    }
}

pub(crate) fn search_reply(r: wire::SearchResponse) -> fs::SearchReply {
    fs::SearchReply {
        matches: r
            .matches
            .into_iter()
            .map(|m| fs::SearchMatch {
                path: m.path,
                line: m.line,
                column: m.column,
                text: m.text,
                context_before: m.context_before,
                context_after: m.context_after,
            })
            .collect(),
        truncated: r.truncated,
        files_searched: r.files_searched,
        engine: r.engine,
        error: problem(r.error),
    }
}

fn meta(m: wire::Meta) -> fs::FsMeta {
    fs::FsMeta {
        path: m.path,
        exists: m.exists,
        kind: m.kind,
        size: m.size,
        mode: m.mode,
        mtime_ms: m.mtime_ms,
        sha256: m.sha256,
        error: problem(m.error),
    }
}

pub(crate) fn stat_request(r: &fs::StatRequest) -> wire::StatRequest {
    wire::StatRequest {
        root: root(&r.root),
        paths: r.paths.clone(),
        include_sha256: r.include_sha256,
    }
}

pub(crate) fn stat_reply(r: wire::StatResponse) -> fs::StatReply {
    fs::StatReply {
        items: r.items.into_iter().map(meta).collect(),
    }
}

pub(crate) fn list_request(r: &fs::ListRequest) -> wire::ListRequest {
    wire::ListRequest {
        root: root(&r.root),
        path: r.path.clone(),
        depth: r.depth,
        max_entries: r.max_entries,
        include_hidden: r.include_hidden,
        skip: r.skip.clone(),
    }
}

pub(crate) fn list_reply(r: wire::ListResponse) -> fs::ListReply {
    fs::ListReply {
        entries: r.entries.into_iter().map(meta).collect(),
        truncated: r.truncated,
        skipped: r.skipped,
        error: problem(r.error),
    }
}

/// The request as v2 sends it. No step's limit passes the batch's own: a step's timeout,
/// and the default every other step takes, are each capped at the batch timeout, which is
/// all the batch has left when it is sent, so a 2 s step never outlives a 1 s batch.
pub(crate) fn exec_request(r: &fs::WarmExecRequest) -> wire::ExecRequest {
    let capped = |limit: jiff::SignedDuration| millis(limit.min(r.timeout));
    wire::ExecRequest {
        root: root(&r.root),
        steps: r
            .steps
            .iter()
            .map(|s| wire::Step {
                argv: s.argv.clone(),
                env: s.env.clone(),
                timeout_ms: s.timeout.map(capped),
                directory: s.directory.as_ref().map(|d| d.as_str().to_owned()),
            })
            .collect(),
        stop_on_error: r.stop_on_error,
        env: r.env.clone(),
        timeout_ms: Some(capped(r.step_timeout.unwrap_or(r.timeout))),
        max_output_bytes: r.max_output_bytes,
    }
}

pub(crate) fn exec_reply(r: wire::ExecResponse) -> fs::WarmExecReply {
    fs::WarmExecReply {
        steps: r
            .steps
            .into_iter()
            .map(|s| fs::StepResult {
                argv: s.argv,
                exit_code: s.exit_code,
                timed_out: s.timed_out,
                duration_ms: s.duration_ms,
                stdout: s.stdout,
                stderr: s.stderr,
                stdout_truncated: s.stdout_truncated,
                stderr_truncated: s.stderr_truncated,
                error: problem(s.error),
            })
            .collect(),
        ok: r.ok,
        duration_ms: r.duration_ms,
    }
}

#[cfg(test)]
mod tests {
    use jiff::SignedDuration;
    use sw_compute::GuestPath;
    use sw_guest_protocol::wire::Wire;

    use super::*;

    #[test]
    fn no_step_sent_over_v2_outlives_its_batch() {
        let step = |argv: &str, timeout: Option<SignedDuration>| fs::ExecStep {
            argv: vec![argv.into()],
            env: Default::default(),
            timeout,
            directory: None,
        };
        let request = fs::WarmExecRequest {
            machine: "m".into(),
            root: RunDir::Home,
            steps: vec![
                step("slow", Some(SignedDuration::from_secs(2))),
                step("quick", Some(SignedDuration::from_millis(500))),
                step("default", None),
            ],
            stop_on_error: None,
            env: Default::default(),
            step_timeout: Some(SignedDuration::from_secs(30)),
            max_output_bytes: None,
            timeout: SignedDuration::from_secs(1),
        };
        let wire = exec_request(&request);
        let limits: Vec<Option<u64>> = wire.steps.iter().map(|s| s.timeout_ms).collect();
        assert_eq!(
            limits,
            [Some(1_000), Some(500), None],
            "a 2 s step is capped at the 1 s batch, a shorter one kept"
        );
        assert_eq!(
            wire.timeout_ms,
            Some(1_000),
            "the default a step takes is capped at the batch too"
        );
    }

    #[test]
    fn a_patch_and_its_reply_keep_every_field() {
        let request = fs::PatchRequest {
            machine: "m".into(),
            root: RunDir::UnderHome(GuestPath::new("work/app").unwrap()),
            edits: vec![fs::PatchEdit {
                path: "a.txt".into(),
                expected_sha256: Some("sha256:00".into()),
                op: fs::EditOp::WriteFile {
                    content: vec![0, 1],
                    create_parents: true,
                    overwrite: true,
                },
            }],
            return_before_bytes_limit: Some(9),
            fsync: true,
            timeout: SignedDuration::from_secs(1),
        };
        let wire = patch_request(&request);
        assert_eq!(wire.root, "work/app");
        let decoded = wire::PatchRequest::from_json(&wire.encode()).unwrap();
        assert_eq!(decoded, wire);
        let home = read_request(&fs::ReadRequest {
            machine: "m".into(),
            root: RunDir::Home,
            items: Vec::new(),
            max_total_bytes: None,
            include_line_numbers: false,
            timeout: SignedDuration::from_secs(1),
        });
        assert_eq!(home.root, "");
        let reply = patch_reply(wire::PatchResponse {
            applied: false,
            error: Some(wire::PatchError {
                code: "ambiguous_match".into(),
                count: Some(2),
                lines: vec![3, 9],
                ..wire::PatchError::default()
            }),
            ..wire::PatchResponse::default()
        });
        let error = reply.error.unwrap();
        assert_eq!(
            (error.code.as_str(), error.count, error.lines),
            ("ambiguous_match", Some(2), vec![3, 9])
        );
    }
}
