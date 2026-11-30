//! `fs.patch` in the workspace worker, in two phases. Validate: resolve every target to its
//! canonical identity, refuse two different paths that reach one file, read every target,
//! check its expected digest and apply every edit in memory within a byte budget; then check
//! that the whole reply fits one message. Any failure writes nothing. Commit
//! ([`crate::patch_commit`]): write each changed file beside itself and rename it into place,
//! rolling back on a failure part-way.

use crate::exec_warm::Cancel;
use crate::fs_read::MAX_FILE_BYTES;
use crate::fsys::{self, Stat};
use crate::patch_commit;
use crate::patch_ops::{self, Refused, error};
use crate::path_guard::{self, Root};
use std::fs::File;
use std::io::Read;
use std::os::fd::OwnedFd;
use sw_guest_protocol::sha256;
use sw_guest_protocol::v2::MAX_MESSAGE;
use sw_guest_protocol::wire::fs_patch::DEFAULT_BEFORE_BYTES_LIMIT;
use sw_guest_protocol::wire::{
    AfterDigest, BeforeSnapshot, Edit, EditOp, PatchError, PatchRequest, PatchResponse, Problem,
    Wire,
};

/// The most bytes one batch holds in memory: every file's old and new contents.
pub(crate) const MAX_STAGED_BYTES: usize = 64 << 20;

/// One file the batch touches.
pub(crate) struct Staged {
    /// Canonical path relative to the root.
    pub(crate) path: String,
    /// The request path's components: later edits spelled the same way edit the same file.
    spelling: Vec<String>,
    /// The deepest existing directory on the way, and the missing ones below it.
    pub(crate) dir: OwnedFd,
    pub(crate) missing: Vec<String>,
    pub(crate) name: String,
    pub(crate) original: Option<Vec<u8>>,
    /// The file as it was read: mode, owner, group and identity.
    pub(crate) stat: Option<Stat>,
    pub(crate) current: Option<Vec<u8>>,
}

impl Staged {
    pub(crate) fn changed(&self) -> bool {
        self.current != self.original
    }

    fn bytes(&self) -> usize {
        self.original.as_ref().map_or(0, Vec::len) + self.current.as_ref().map_or(0, Vec::len)
    }
}

fn from_problem(problem: Problem, path: &str) -> Refused {
    error(&problem.code, path, problem.message)
}

/// Reads the regular file `name` in `dir`, if it exists. Nothing but a regular file is opened.
pub(crate) fn read_entry(
    dir: &OwnedFd,
    name: &str,
    path: &str,
) -> Result<Option<(Vec<u8>, Stat)>, Refused> {
    let io = |e: std::io::Error| from_problem(path_guard::io_problem(&e, path), path);
    let (fd, stat) = match fsys::open_regular(dir, name) {
        Ok(Ok(opened)) => opened,
        Ok(Err(stat)) => {
            return Err(error(
                "not_regular",
                path,
                format!("{path} is a {}", stat.kind()),
            ));
        }
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(None),
        Err(e) => return Err(io(e)),
    };
    if stat.size > MAX_FILE_BYTES {
        return Err(error(
            "too_large",
            path,
            format!("{path} is over {MAX_FILE_BYTES} bytes"),
        ));
    }
    let mut data = Vec::with_capacity(stat.size as usize);
    File::from(fd)
        .take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut data)
        .map_err(io)?;
    Ok(Some((data, stat)))
}

/// Finds or adds the staged file an edit names. A second spelling that reaches a file already
/// staged, by its canonical path or its inode, is refused: one file, one spelling per batch.
fn stage(root: &Root, edit: &Edit, staged: &mut Vec<Staged>) -> Result<usize, Refused> {
    let path = edit.path.as_str();
    path_guard::file_path(path).map_err(|p| from_problem(p, path))?;
    let spelling = path_guard::split(path).map_err(|p| from_problem(p, path))?;
    if let Some(found) = staged.iter().position(|s| s.spelling == spelling) {
        return Ok(found);
    }
    let target = root
        .resolve(path, true, true)
        .map_err(|p| from_problem(p, path))?;
    let name = match (target.name, target.stat) {
        (Some(_), Some(stat)) if stat.is_dir() => None,
        (name, _) => name,
    };
    let Some(name) = name else {
        return Err(error(
            "is_directory",
            path,
            format!("{path} is a directory"),
        ));
    };
    let loaded = match target.missing.is_empty() {
        true => read_entry(&target.dir, &name, path)?,
        false => None,
    };
    let canonical = target.path;
    let id = loaded.as_ref().map(|(_, stat)| stat.id);
    let nested = |a: &str, b: &str| a.strip_prefix(b).is_some_and(|rest| rest.starts_with('/'));
    if let Some(other) = staged.iter().find(|s| {
        s.path == canonical
            || (id.is_some() && s.stat.map(|stat| stat.id) == id)
            || nested(&s.path, &canonical)
            || nested(&canonical, &s.path)
    }) {
        return Err(error(
            "conflicting_paths",
            path,
            format!(
                "{path} and {} reach the same file or one inside the other; edit it by one path",
                other.spelling.join("/")
            ),
        ));
    }
    let (original, stat) = match loaded {
        Some((data, stat)) => (Some(data), Some(stat)),
        None => (None, None),
    };
    staged.push(Staged {
        path: canonical,
        spelling,
        dir: target.dir,
        missing: target.missing,
        name,
        current: original.clone(),
        original,
        stat,
    });
    Ok(staged.len() - 1)
}

/// Stages and applies every edit in memory, holding at most `budget` bytes of contents.
fn validate(root: &Root, edits: &[Edit], budget: usize) -> Result<Vec<Staged>, Refused> {
    let mut staged: Vec<Staged> = Vec::new();
    for (index, edit) in edits.iter().enumerate() {
        let at_edit = |mut e: Refused| {
            e.edit_index = Some(index as u64);
            e.path.get_or_insert_with(|| edit.path.clone());
            e
        };
        let over = || {
            at_edit(error(
                "too_large",
                &edit.path,
                format!("the batch holds over {budget} bytes of file contents; split it"),
            ))
        };
        let slot = stage(root, edit, &mut staged).map_err(at_edit)?;
        if staged.iter().map(Staged::bytes).sum::<usize>() > budget {
            return Err(over());
        }
        let file = &mut staged[slot];
        if let Some(expected) = &edit.expected_sha256 {
            let actual = file.original.as_deref().map(sha256::tagged);
            if !actual
                .as_deref()
                .is_some_and(|actual| sha256::same(expected, actual))
            {
                let found = actual.unwrap_or_else(|| "a missing file".into());
                return Err(at_edit(error(
                    "stale_digest",
                    &edit.path,
                    format!("{} is {found}, not {expected}; read it again", edit.path),
                )));
            }
        }
        if let EditOp::WriteFile {
            create_parents: false,
            ..
        } = edit.op
            && !file.missing.is_empty()
        {
            return Err(at_edit(error(
                "parent_not_found",
                &edit.path,
                format!(
                    "{}: its directory does not exist; set create_parents",
                    edit.path
                ),
            )));
        }
        file.current =
            patch_ops::apply(&edit.op, file.current.as_deref(), &edit.path).map_err(at_edit)?;
        if staged.iter().map(Staged::bytes).sum::<usize>() > budget {
            return Err(over());
        }
    }
    Ok(staged)
}

/// The response a committed batch returns, built before anything is written.
fn applied(staged: &[Staged], limit: u64) -> PatchResponse {
    let mut left = limit;
    let mut response = PatchResponse {
        applied: true,
        ..PatchResponse::default()
    };
    for file in staged.iter().filter(|file| file.changed()) {
        let size = file.original.as_ref().map_or(0, |data| data.len() as u64);
        let fits = size <= left;
        if fits {
            left -= size;
        }
        response.touched.push(file.path.clone());
        response.before_snapshots.push(BeforeSnapshot {
            path: file.path.clone(),
            existed: file.original.is_some(),
            sha256: file.original.as_deref().map(sha256::tagged),
            mode: file.stat.map(|stat| stat.permissions()),
            content: file.original.clone().filter(|_| fits),
            omitted: !fits,
        });
        response.after_digests.push(AfterDigest {
            path: file.path.clone(),
            exists: file.current.is_some(),
            sha256: file.current.as_deref().map(sha256::tagged),
        });
    }
    response
}

pub(crate) fn handle(
    home: &str,
    request: &PatchRequest,
    cancel: &Cancel,
) -> Result<PatchResponse, Problem> {
    let root = path_guard::open_root(home, &request.root)?;
    let refused = |error: Refused| PatchResponse {
        error: Some(*error),
        ..PatchResponse::default()
    };
    let mut staged = match validate(&root, &request.edits, MAX_STAGED_BYTES) {
        Ok(staged) => staged,
        Err(error) => return Ok(refused(error)),
    };
    let limit = request
        .return_before_bytes_limit
        .unwrap_or(DEFAULT_BEFORE_BYTES_LIMIT);
    let response = applied(&staged, limit);
    // A reply that cannot be sent would leave the caller blind to a batch that was applied.
    let size = response.encode().len();
    if size > MAX_MESSAGE {
        return Ok(refused(Box::new(PatchError::new(
            "reply_too_large",
            format!(
                "the reply would be {size} bytes, over the {MAX_MESSAGE}-byte message limit; \
                 lower return_before_bytes_limit or split the batch"
            ),
        ))));
    }
    if cancel.cancelled() {
        return Ok(refused(Box::new(PatchError::new(
            "cancelled",
            "the call was cancelled before anything was written",
        ))));
    }
    if let Err(error) = patch_commit::commit(&mut staged, request.fsync) {
        return Ok(refused(error));
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::PathBuf;

    fn fixture(name: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!("forge-patch-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("src")).unwrap();
        #[expect(
            clippy::disallowed_methods,
            reason = "test fixture under the temporary directory"
        )]
        let write = |path: &str, text: &str| std::fs::write(base.join(path), text).unwrap();
        write("src/a.rs", "let x = 1;\nlet y = 2;\n");
        write("src/b.rs", "dup\ndup\n");
        std::fs::set_permissions(
            base.join("src/a.rs"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        base
    }

    fn edit(path: &str, op: EditOp) -> Edit {
        Edit {
            path: path.into(),
            expected_sha256: None,
            op,
        }
    }

    fn exact(target: &str, replacement: &str) -> EditOp {
        EditOp::ReplaceExact {
            target: target.into(),
            replacement: replacement.into(),
            expected_matches: None,
            replace_all: false,
        }
    }

    fn patch(base: &std::path::Path, edits: Vec<Edit>) -> PatchResponse {
        let request = PatchRequest {
            root: base.to_str().unwrap().into(),
            edits,
            ..PatchRequest::default()
        };
        handle("/", &request, &Cancel::default()).unwrap()
    }

    fn read(base: &std::path::Path, path: &str) -> String {
        std::fs::read_to_string(base.join(path)).unwrap()
    }

    #[test]
    fn a_batch_applies_atomically_with_snapshots_and_kept_modes() {
        let base = fixture("apply");
        let digest = sha256::tagged(b"let x = 1;\nlet y = 2;\n");
        let response = patch(
            &base,
            vec![
                Edit {
                    expected_sha256: Some(digest.clone()),
                    ..edit("src/a.rs", exact("x = 1", "x = 10"))
                },
                edit("src/a.rs", exact("y = 2", "y = 20")),
                edit(
                    "new/deep/c.rs",
                    EditOp::WriteFile {
                        content: b"fn c() {}\n".to_vec(),
                        create_parents: true,
                        overwrite: false,
                    },
                ),
                edit("src/b.rs", EditOp::DeleteFile),
            ],
        );
        assert!(response.applied, "{:?}", response.error);
        assert_eq!(response.touched, ["src/a.rs", "new/deep/c.rs", "src/b.rs"]);
        assert_eq!(read(&base, "src/a.rs"), "let x = 10;\nlet y = 20;\n");
        assert_eq!(
            std::fs::metadata(base.join("src/a.rs")).unwrap().mode() & 0o777,
            0o755
        );
        assert_eq!(read(&base, "new/deep/c.rs"), "fn c() {}\n");
        assert!(!base.join("src/b.rs").exists());
        let before = &response.before_snapshots;
        assert_eq!(
            before[0].content.as_deref(),
            Some(&b"let x = 1;\nlet y = 2;\n"[..])
        );
        assert_eq!(
            (before[0].sha256.as_deref(), before[0].mode),
            (Some(digest.as_str()), Some(0o755))
        );
        assert!(!before[1].existed && before[1].content.is_none());
        assert!(!response.after_digests[2].exists);
        let leftovers: Vec<_> = std::fs::read_dir(base.join("src")).unwrap().collect();
        assert_eq!(leftovers.len(), 1, "no temporary files remain");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn any_refused_edit_writes_nothing() {
        let base = fixture("refuse");
        let cases = [
            (edit("src/b.rs", exact("dup", "one")), "ambiguous_match"),
            (
                Edit {
                    expected_sha256: Some(sha256::tagged(b"stale")),
                    ..edit("src/b.rs", exact("dup\ndup", "x"))
                },
                "stale_digest",
            ),
            (edit("src/b.rs", exact("absent", "x")), "target_not_found"),
            (edit("../escape", EditOp::DeleteFile), "escape_refused"),
            (edit("src", EditOp::DeleteFile), "is_directory"),
            (
                edit(
                    "nodir/x",
                    EditOp::WriteFile {
                        content: Vec::new(),
                        create_parents: false,
                        overwrite: true,
                    },
                ),
                "parent_not_found",
            ),
        ];
        for (bad, code) in cases {
            let response = patch(
                &base,
                vec![
                    edit("src/a.rs", exact("x = 1", "x = 99")),
                    edit(
                        "src/new.rs",
                        EditOp::WriteFile {
                            content: b"new".to_vec(),
                            create_parents: false,
                            overwrite: false,
                        },
                    ),
                    bad,
                ],
            );
            let error = response.error.unwrap();
            assert!(!response.applied);
            assert_eq!((error.code.as_str(), error.edit_index), (code, Some(2)));
            assert_eq!(
                read(&base, "src/a.rs"),
                "let x = 1;\nlet y = 2;\n",
                "{code}"
            );
            assert!(!base.join("src/new.rs").exists(), "{code}");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    fn new_file(content: &str) -> EditOp {
        EditOp::WriteFile {
            content: content.as_bytes().to_vec(),
            create_parents: true,
            overwrite: true,
        }
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "test: another writer changes the file"
    )]
    fn write(base: &std::path::Path, path: &str, text: &str) {
        std::fs::write(base.join(path), text).unwrap();
    }

    #[test]
    fn a_change_between_validate_and_commit_rolls_back_with_made_directories() {
        let base = fixture("race");
        let root = path_guard::open_root("/", base.to_str().unwrap()).unwrap();
        let edits = vec![
            edit("src/a.rs", exact("x = 1", "x = 5")),
            edit("made/deep/c.rs", new_file("c\n")),
            edit("src/b.rs", exact("dup\ndup", "once")),
        ];
        let mut staged = validate(&root, &edits, MAX_STAGED_BYTES).unwrap();
        write(&base, "src/b.rs", "someone else\n");
        let error = patch_commit::commit(&mut staged, false).unwrap_err();
        assert_eq!(error.code, "concurrent_modification");
        assert!(
            error.rollback_errors.is_empty(),
            "{:?}",
            error.rollback_errors
        );
        assert_eq!(read(&base, "src/a.rs"), "let x = 1;\nlet y = 2;\n");
        assert_eq!(read(&base, "src/b.rs"), "someone else\n");
        assert!(!base.join("made").exists(), "made directories are removed");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_rollback_never_undoes_a_later_edit_and_says_so() {
        let base = fixture("later");
        let root = path_guard::open_root("/", base.to_str().unwrap()).unwrap();
        let edits = vec![
            edit("src/a.rs", exact("x = 1", "x = 5")),
            edit("src/new.rs", new_file("ours\n")),
        ];
        let staged = validate(&root, &edits, MAX_STAGED_BYTES).unwrap();
        let a = patch_commit::install(
            &staged[0].dir,
            "a.rs",
            staged[0].current.as_deref().unwrap(),
            staged[0].stat.as_ref(),
            true,
            false,
        )
        .unwrap();
        let new =
            patch_commit::install(&staged[1].dir, "new.rs", b"ours\n", None, false, false).unwrap();
        // Another writer edits both files after the batch wrote them.
        write(&base, "src/a.rs", "theirs\n");
        write(&base, "src/new.rs", "theirs too\n");
        let errors = patch_commit::roll_back(&staged, &[(0, Some(a)), (1, Some(new))], Vec::new());
        assert_eq!(errors.len(), 2, "{errors:?}");
        assert_eq!(read(&base, "src/a.rs"), "theirs\n");
        assert_eq!(read(&base, "src/new.rs"), "theirs too\n");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn two_paths_to_one_file_are_refused_before_anything_is_written() {
        let base = fixture("alias");
        std::os::unix::fs::symlink("a.rs", base.join("src/link.rs")).unwrap();
        std::fs::hard_link(base.join("src/b.rs"), base.join("src/hard.rs")).unwrap();
        std::os::unix::fs::symlink("src", base.join("dir-link")).unwrap();
        for (first, second) in [
            ("src/a.rs", "src/link.rs"),
            ("src/b.rs", "src/hard.rs"),
            ("made/x.rs", "dir-link/../made/x.rs"),
            ("new/file", "new/file/inner"),
        ] {
            let response = patch(
                &base,
                vec![
                    edit(first, new_file("one\n")),
                    edit(second, new_file("two\n")),
                ],
            );
            let error = response.error.expect(second);
            assert!(
                matches!(error.code.as_str(), "conflicting_paths" | "escape_refused"),
                "{second}: {error:?}"
            );
            assert_eq!(read(&base, "src/a.rs"), "let x = 1;\nlet y = 2;\n");
            assert!(!base.join("made").exists() && !base.join("new").exists());
        }
        // Through a directory link, a second spelling of a new file is the same file too.
        let response = patch(
            &base,
            vec![
                edit("src/n.rs", new_file("one\n")),
                edit("dir-link/n.rs", new_file("two\n")),
            ],
        );
        assert_eq!(response.error.unwrap().code, "conflicting_paths");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn an_unreturnable_reply_or_a_cancel_refuses_before_writing() {
        let base = fixture("reply");
        // Snapshots travel as base64: a 19 MiB snapshot is a reply over 25 MiB.
        write(&base, "src/control.txt", &"a".repeat(19 << 20));
        let request = PatchRequest {
            root: base.to_str().unwrap().into(),
            edits: vec![edit(
                "src/control.txt",
                EditOp::WriteFile {
                    content: b"small\n".to_vec(),
                    create_parents: false,
                    overwrite: true,
                },
            )],
            return_before_bytes_limit: Some(32 << 20),
            fsync: false,
        };
        let response = handle("/", &request, &Cancel::default()).unwrap();
        assert_eq!(response.error.unwrap().code, "reply_too_large");
        assert_eq!(read(&base, "src/control.txt").len(), 19 << 20);
        let cancel = Cancel::default();
        cancel.cancel();
        let small = PatchRequest {
            return_before_bytes_limit: None,
            ..request
        };
        let response = handle("/", &small, &cancel).unwrap();
        assert_eq!(response.error.unwrap().code, "cancelled");
        assert_eq!(read(&base, "src/control.txt").len(), 19 << 20);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn the_staged_bytes_are_bounded() {
        let base = fixture("budget");
        let root = path_guard::open_root("/", base.to_str().unwrap()).unwrap();
        let edits = vec![
            edit("src/a.rs", exact("x = 1", "x = 2")),
            edit("src/c.rs", new_file(&"z".repeat(100))),
        ];
        let refused = validate(&root, &edits, 120).err().unwrap();
        assert_eq!(
            (refused.code.as_str(), refused.edit_index),
            ("too_large", Some(1))
        );
        assert!(validate(&root, &edits, 1000).is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn special_files_and_trailing_slashes_are_refused_without_opening() {
        let base = fixture("special");
        let fifo = std::ffi::CString::new(base.join("src/pipe").to_str().unwrap()).unwrap();
        #[expect(
            unsafe_code,
            reason = "test: mkfifo makes the FIFO a plain open would block on"
        )]
        // SAFETY: the path is a live C string.
        let made = unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) };
        assert_eq!(made, 0);
        let refused = patch(&base, vec![edit("src/pipe", EditOp::DeleteFile)]);
        assert_eq!(refused.error.unwrap().code, "not_regular");
        let slash = patch(&base, vec![edit("src/a.rs/", EditOp::DeleteFile)]);
        assert_eq!(slash.error.unwrap().code, "invalid_path");
        assert!(base.join("src/a.rs").exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_rewritten_file_keeps_its_group_and_special_bits() {
        let base = fixture("owner");
        std::fs::set_permissions(
            base.join("src/b.rs"),
            std::fs::Permissions::from_mode(0o2750),
        )
        .unwrap();
        let before = std::fs::metadata(base.join("src/b.rs")).unwrap();
        let response = patch(&base, vec![edit("src/b.rs", exact("dup\ndup", "one"))]);
        assert!(response.applied, "{:?}", response.error);
        let after = std::fs::metadata(base.join("src/b.rs")).unwrap();
        assert_eq!(after.gid(), before.gid());
        assert_eq!(after.mode() & 0o7777, before.mode() & 0o7777);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn snapshots_past_the_limit_are_omitted() {
        let base = fixture("limit");
        let request = PatchRequest {
            root: base.to_str().unwrap().into(),
            edits: vec![
                edit("src/b.rs", exact("dup\ndup", "x")),
                edit("src/a.rs", exact("x = 1", "x = 2")),
            ],
            return_before_bytes_limit: Some(10),
            fsync: true,
        };
        let response = handle("/", &request, &Cancel::default()).unwrap();
        let omitted: Vec<bool> = response
            .before_snapshots
            .iter()
            .map(|s| s.omitted)
            .collect();
        assert_eq!(omitted, [false, true]);
        let _ = std::fs::remove_dir_all(&base);
    }
}
