//! Transactional undo journal and `.current` pointer snapshot/publish/restore helpers for
//! bundle upgrades and automatic rollbacks.

use std::path::{Path, PathBuf};

use sw_kernel::EffectError;

use crate::installed;
use crate::upgrade::ROLLED_BACK;
use crate::upgrade_stage::{failed, rename_dir, write_atomic};

type UndoStep = Box<dyn FnOnce() -> Result<(), String> + Send>;

/// LIFO transactional undo journal: unwinds pushed closures in reverse order on
/// [`Journal::rollback`] or on drop unless [`Journal::commit`] is called.
pub(crate) struct Journal(Vec<UndoStep>);

impl Journal {
    pub(crate) fn new() -> Self {
        Self(Vec::new())
    }

    pub(crate) fn push(&mut self, undo: impl FnOnce() + Send + 'static) {
        self.0.push(Box::new(move || {
            undo();
            Ok(())
        }));
    }

    pub(crate) fn push_fallible(
        &mut self,
        undo: impl FnOnce() -> Result<(), String> + Send + 'static,
    ) {
        self.0.push(Box::new(undo));
    }

    /// Unwinds all remaining undo steps in LIFO order and returns any error messages.
    pub(crate) fn rollback(mut self) -> Vec<String> {
        self.unwind()
    }

    pub(crate) fn commit(mut self) {
        self.0.clear();
    }

    fn unwind(&mut self) -> Vec<String> {
        let mut errors = Vec::new();
        while let Some(undo) = self.0.pop() {
            if let Err(err) = undo() {
                tracing::error!(error = %err, "transactional journal rollback step failed");
                errors.push(err);
            }
        }
        errors
    }
}

impl Drop for Journal {
    fn drop(&mut self) {
        let _ = self.unwind();
    }
}

#[derive(Debug, Clone)]
pub(crate) enum OldCurrentPointer {
    Symlink(PathBuf),
    File(Vec<u8>),
    Absent,
}

pub(crate) fn snapshot_current_pointer(
    current_ptr: &Path,
) -> Result<OldCurrentPointer, EffectError> {
    match std::fs::symlink_metadata(current_ptr) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(OldCurrentPointer::Absent),
        Err(err) => Err(failed(
            ROLLED_BACK,
            format!("stat {}: {err}", current_ptr.display()),
        )),
        Ok(meta) if meta.file_type().is_symlink() => std::fs::read_link(current_ptr)
            .map(OldCurrentPointer::Symlink)
            .map_err(|err| {
                failed(
                    ROLLED_BACK,
                    format!("readlink {}: {err}", current_ptr.display()),
                )
            }),
        Ok(meta) if meta.is_file() => std::fs::read(current_ptr)
            .map(OldCurrentPointer::File)
            .map_err(|err| {
                failed(
                    ROLLED_BACK,
                    format!("read {}: {err}", current_ptr.display()),
                )
            }),
        Ok(_) => Err(failed(
            ROLLED_BACK,
            format!("unexpected file type at {}", current_ptr.display()),
        )),
    }
}

pub(crate) fn restore_current_pointer(
    current_ptr: &Path,
    old: &OldCurrentPointer,
) -> Result<(), String> {
    match old {
        OldCurrentPointer::Symlink(target) => {
            let tmp =
                current_ptr.with_file_name(format!(".current.restore.{}", std::process::id()));
            let _ = std::fs::remove_file(&tmp);
            std::os::unix::fs::symlink(target, &tmp)
                .map_err(|e| format!("symlink {}: {e}", tmp.display()))?;
            rename_dir(&tmp, current_ptr, "restore .current symlink").map_err(|e| {
                let _ = std::fs::remove_file(&tmp);
                e.message
            })
        }
        OldCurrentPointer::File(bytes) => write_atomic(current_ptr, bytes).map_err(|e| e.message),
        OldCurrentPointer::Absent => match std::fs::remove_file(current_ptr) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(format!("remove {}: {err}", current_ptr.display())),
        },
    }
}

/// Atomically updates `<bundle_root>/.current` to point to `digest_hex`.
///
/// Permits replacing an existing `.current` symlink only when
/// [`installed::resolve_current_pointer_dir`] confirms it is contained inside `bundle_root`.
/// Escaping or invalid symlinks are refused without modifying them, and `rename(2)` replaces
/// the `.current` entry itself without following the symlink.
pub(crate) fn write_current_pointer(
    bundle_root: &Path,
    digest_hex: &str,
) -> Result<(), EffectError> {
    let target = bundle_root.join(installed::CURRENT);
    let tmp = bundle_root.join(".current.upgrade.tmp");
    if let Ok(meta) = std::fs::symlink_metadata(&tmp)
        && meta.file_type().is_file()
    {
        let _ = std::fs::remove_file(&tmp);
    }
    let allow_symlink = match std::fs::symlink_metadata(&target) {
        Ok(meta) if meta.file_type().is_symlink() => {
            if installed::resolve_current_pointer_dir(bundle_root).is_none() {
                return Err(failed(
                    ROLLED_BACK,
                    format!(
                        "write {}: refusing escaping or invalid symlink .current",
                        target.display()
                    ),
                ));
            }
            true
        }
        Ok(_) | Err(_) => false,
    };
    let result = if allow_symlink {
        crate::state_file::replace_pointer_with_tmp(&target, &tmp, digest_hex.as_bytes())
    } else {
        crate::state_file::replace_with_tmp(&target, &tmp, digest_hex.as_bytes())
    };
    result.map_err(|e| failed(ROLLED_BACK, format!("write {}: {e}", target.display())))
}

/// Returns `true` when `.current` on disk currently references `target_dir` (or cannot be
/// inspected safely to rule out a reference).
pub(crate) fn current_ptr_references_dir(current_ptr: &Path, target_dir: &Path) -> bool {
    let meta = match std::fs::symlink_metadata(current_ptr) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return false,
        Err(_) => return true,
    };
    let Some(target_name) = target_dir.file_name().and_then(|n| n.to_str()) else {
        return true;
    };
    if meta.file_type().is_symlink() {
        let Ok(link) = std::fs::read_link(current_ptr) else {
            return true;
        };
        if link == target_dir || link.file_name().and_then(|n| n.to_str()) == Some(target_name) {
            return true;
        }
        if let (Ok(resolved), Ok(target_canon)) = (
            std::fs::canonicalize(current_ptr),
            std::fs::canonicalize(target_dir),
        ) {
            return resolved == target_canon;
        }
        return false;
    }
    if meta.is_file() {
        let Ok(raw) = std::fs::read_to_string(current_ptr) else {
            return true;
        };
        let name = raw.trim();
        return name == target_name || name.strip_prefix("generations/") == Some(target_name);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upgrade_commit::{TargetDisposition, rollback_target_dir};

    fn hex_name(c: char) -> String {
        c.to_string().repeat(64)
    }

    fn seed_gen_dir(bundle_root: &Path, name: &str) -> PathBuf {
        let dir = bundle_root.join(name);
        std::fs::create_dir_all(&dir).expect("mkdir gen");
        std::fs::write(dir.join(installed::MANIFEST), b"{}").expect("write manifest");
        dir
    }

    #[cfg(unix)]
    #[test]
    fn write_current_pointer_replaces_contained_relative_and_absolute_symlinks() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().join("bundle");
        let hex1 = hex_name('1');
        let hex2 = hex_name('2');
        let gen1 = seed_gen_dir(&root, &hex1);
        let _gen2 = seed_gen_dir(&root, &hex2);
        let ptr = root.join(installed::CURRENT);

        // Relative contained symlink -> replaced cleanly without touching gen1.
        std::os::unix::fs::symlink(&hex1, &ptr).expect("rel symlink");
        write_current_pointer(&root, &hex2).expect("replace rel symlink");
        assert!(
            std::fs::symlink_metadata(&ptr)
                .expect("meta")
                .file_type()
                .is_file()
        );
        assert_eq!(std::fs::read_to_string(&ptr).expect("read"), hex2);
        assert!(gen1.join(installed::MANIFEST).is_file());

        // Absolute contained symlink -> replaced cleanly without touching gen1.
        std::fs::remove_file(&ptr).expect("rm ptr");
        std::os::unix::fs::symlink(&gen1, &ptr).expect("abs symlink");
        write_current_pointer(&root, &hex2).expect("replace abs symlink");
        assert_eq!(std::fs::read_to_string(&ptr).expect("read"), hex2);
        assert!(gen1.join(installed::MANIFEST).is_file());

        // Escaping symlink -> refused and left intact.
        let outside = tmp.path().join("outside");
        let outside_gen = seed_gen_dir(&outside, &hex1);
        std::fs::remove_file(&ptr).expect("rm ptr");
        std::os::unix::fs::symlink(&outside_gen, &ptr).expect("escaping symlink");
        let err = write_current_pointer(&root, &hex2).expect_err("escaping symlink refused");
        assert!(err.message.contains("refusing escaping"), "{err:?}");
        assert_eq!(std::fs::read_link(&ptr).expect("link"), outside_gen);

        // Dangling symlink -> refused and left intact.
        let missing = root.join(hex_name('9'));
        std::fs::remove_file(&ptr).expect("rm ptr");
        std::os::unix::fs::symlink(&missing, &ptr).expect("dangling symlink");
        let err = write_current_pointer(&root, &hex2).expect_err("dangling symlink refused");
        assert!(err.message.contains("refusing escaping"), "{err:?}");
        assert_eq!(std::fs::read_link(&ptr).expect("link"), missing);
    }

    #[cfg(unix)]
    #[test]
    fn rollback_preserves_target_dir_when_current_restore_fails_or_references_it() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().join("bundle");
        let hex1 = hex_name('a');
        let hex2 = hex_name('b');
        let gen1 = seed_gen_dir(&root, &hex1);
        let gen2 = seed_gen_dir(&root, &hex2);
        let ptr = root.join(installed::CURRENT);

        // Direct check: regular file .current naming hex1 prevents CreatedNew removal.
        std::fs::write(&ptr, &hex1).expect("write current");
        let err = rollback_target_dir(
            &gen1,
            &TargetDisposition::CreatedNew,
            None,
            Some(&ptr),
            false,
        )
        .expect_err("must preserve referenced target dir");
        assert!(err.contains("preserved"), "{err}");
        assert!(gen1.join(installed::MANIFEST).is_file());

        // Direct check: ReplacedStashed preserves both target_dir and target_old when restore failed.
        let gen1_old = root.join(format!(".{hex1}.old"));
        std::fs::create_dir_all(&gen1_old).expect("mkdir old");
        let err = rollback_target_dir(
            &gen1,
            &TargetDisposition::ReplacedStashed(gen1_old.clone()),
            None,
            Some(&ptr),
            true,
        )
        .expect_err("must preserve stashed target dir");
        assert!(err.contains("preserved"), "{err}");
        assert!(gen1.join(installed::MANIFEST).is_file());
        assert!(gen1_old.is_dir());

        // Journal unwind check: old_current was File(hex2), .current was swapped to a symlink
        // pointing at gen1 (so restore_current_pointer fails via write_atomic refusing symlink)
        // while bundle_root remains writable. Neither step may leave .current dangling!
        std::fs::remove_file(&ptr).expect("rm ptr");
        std::os::unix::fs::symlink(&gen1, &ptr).expect("symlink to gen1");
        let restore_failed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut journal = Journal::new();
        {
            let undo_target = gen1.clone();
            let undo_ptr = ptr.clone();
            let flag = std::sync::Arc::clone(&restore_failed);
            journal.push_fallible(move || {
                rollback_target_dir(
                    &undo_target,
                    &TargetDisposition::CreatedNew,
                    Some(&gen2),
                    Some(&undo_ptr),
                    flag.load(std::sync::atomic::Ordering::SeqCst),
                )
            });
        }
        {
            let undo_ptr = ptr.clone();
            let old = OldCurrentPointer::File(hex2.into_bytes());
            let flag = std::sync::Arc::clone(&restore_failed);
            journal.push_fallible(move || {
                let res = restore_current_pointer(&undo_ptr, &old);
                if res.is_err() {
                    flag.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                res
            });
        }
        let errors = journal.rollback();
        assert_eq!(errors.len(), 2, "expected both rollback errors: {errors:?}");
        assert!(errors[0].contains("refusing symlink"), "{errors:?}");
        assert!(errors[1].contains("preserved"), "{errors:?}");
        assert!(
            gen1.join(installed::MANIFEST).is_file(),
            ".current must never be left dangling"
        );
        assert!(ptr.exists(), "symlink target must remain resolvable");
    }
}
