//! The commit phase of `fs.patch`: each changed file is written to a sibling temporary file,
//! given the old file's group and mode where the worker may, and renamed into place. A file
//! the batch creates is renamed without replacing anything, so a concurrent creator is never
//! overwritten. A failure part-way rolls back what the batch did, but only where the file is
//! still what the batch left: a later writer's edit is never undone. Directories the batch made
//! are removed again, deepest first, if they are empty. Whatever could not be put back is named
//! in the refusal.

use crate::fs_patch::{Staged, read_entry};
use crate::fsys::{self, Stat};
use crate::patch_ops::{Refused, error};
use crate::path_guard;
use std::fs::File;
use std::io::Write;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicU64, Ordering};

const NEW_FILE_MODE: u32 = 0o644;

static TEMPORARY: AtomicU64 = AtomicU64::new(0);

/// The mode a rewritten file gets. The set-ID and sticky bits stay only while the owner and
/// group do; a file that could not keep its group grants that group no more than others had.
pub(crate) fn safe_mode(mode: u32, owner_kept: bool, group_kept: bool) -> u32 {
    let mut mode = mode & 0o7777;
    if !(owner_kept && group_kept) {
        mode &= 0o777;
    }
    if !group_kept {
        mode = (mode & !0o070) | (mode & 0o070 & ((mode & 0o007) << 3));
    }
    mode
}

/// Gives a new file the old one's group and a safe mode; a new path gets 0644.
fn settle(file: &File, fd: &OwnedFd, old: Option<&Stat>) -> std::io::Result<()> {
    let Some(old) = old else {
        return file.set_permissions(std::fs::Permissions::from_mode(NEW_FILE_MODE));
    };
    let me = fsys::fstat(fd)?;
    // A worker that is not root can change the group only to one of its own groups.
    let group_kept = me.gid == old.gid || fsys::fchown(fd, u32::MAX, old.gid).is_ok();
    let mode = safe_mode(old.permissions(), me.uid == old.uid, group_kept);
    file.set_permissions(std::fs::Permissions::from_mode(mode))
}

/// Writes `data` to a new temporary file beside `name`; returns its name and identity.
fn write_temporary(
    dir: &OwnedFd,
    name: &str,
    data: &[u8],
    old: Option<&Stat>,
    sync: bool,
) -> std::io::Result<(String, (u64, u64))> {
    let mut stem = name.to_owned();
    while stem.len() > 200 {
        stem.pop();
    }
    let serial = TEMPORARY.fetch_add(1, Ordering::Relaxed);
    let temporary = format!(".{stem}.forge-{}-{serial}.tmp", std::process::id());
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW;
    let fd = fsys::openat(dir, &temporary, flags, 0o600)?;
    let mut file = File::from(fd.try_clone()?);
    let written = file
        .write_all(data)
        .and_then(|()| settle(&file, &fd, old))
        .and_then(|()| if sync { file.sync_all() } else { Ok(()) })
        .and_then(|()| fsys::fstat(&fd));
    match written {
        Ok(stat) => Ok((temporary, stat.id)),
        Err(e) => {
            let _ = fsys::unlinkat(dir, &temporary);
            Err(e)
        }
    }
}

/// Installs `data` as `name`. With `replace` it renames over the entry; without, the rename
/// fails with `EEXIST` if anything has appeared there. Returns the installed file's identity.
pub(crate) fn install(
    dir: &OwnedFd,
    name: &str,
    data: &[u8],
    old: Option<&Stat>,
    replace: bool,
    sync: bool,
) -> std::io::Result<(u64, u64)> {
    let (temporary, id) = write_temporary(dir, name, data, old, sync)?;
    let renamed = if replace {
        fsys::renameat(dir, &temporary, name)
    } else {
        fsys::rename_noreplace(dir, &temporary, name)
    };
    if let Err(e) = renamed {
        let _ = fsys::unlinkat(dir, &temporary);
        return Err(e);
    }
    Ok(id)
}

/// What the batch did to one staged file: its index and the identity of the file it installed
/// (`None` for a deletion).
pub(crate) type Done = (usize, Option<(u64, u64)>);

fn commit_one(
    file: &mut Staged,
    sync: bool,
    made: &mut Vec<(OwnedFd, String)>,
) -> Result<Option<(u64, u64)>, Refused> {
    let path = file.path.clone();
    let io = |e: std::io::Error| {
        let problem = path_guard::io_problem(&e, &path);
        error(&problem.code, &path, problem.message)
    };
    let raced = || {
        error(
            "concurrent_modification",
            &path,
            format!("{path} changed during the patch"),
        )
    };
    if !file.missing.is_empty() {
        file.dir = path_guard::make_dirs(&file.dir, &file.missing, made).map_err(io)?;
        file.missing.clear();
    }
    let now = read_entry(&file.dir, &file.name, &path)?.map(|(data, _)| data);
    if now != file.original {
        return Err(raced());
    }
    match (&file.current, &file.original) {
        (None, _) => fsys::unlinkat(&file.dir, &file.name)
            .map(|()| None)
            .map_err(io),
        (Some(data), original) => {
            let replace = original.is_some();
            match install(
                &file.dir,
                &file.name,
                data,
                file.stat.as_ref(),
                replace,
                sync,
            ) {
                Ok(id) => Ok(Some(id)),
                Err(e) if e.raw_os_error() == Some(libc::EEXIST) => Err(raced()),
                Err(e) => Err(io(e)),
            }
        }
    }
}

/// Commits every changed file in order. On a failure the batch is rolled back where that is
/// safe, and the refusal names whatever was left as the batch made it.
pub(crate) fn commit(staged: &mut [Staged], sync: bool) -> Result<(), Refused> {
    let mut made = Vec::new();
    let mut done: Vec<Done> = Vec::new();
    for index in 0..staged.len() {
        if !staged[index].changed() {
            continue;
        }
        match commit_one(&mut staged[index], sync, &mut made) {
            Ok(id) => done.push((index, id)),
            Err(mut refused) => {
                refused.rollback_errors = roll_back(staged, &done, made);
                if !refused.rollback_errors.is_empty() {
                    refused.message.push_str("; the rollback is incomplete");
                }
                return Err(refused);
            }
        }
    }
    Ok(())
}

/// Puts one committed file back, if it is still what the batch left there.
fn restore(file: &Staged, installed: Option<(u64, u64)>) -> Result<(), String> {
    let (dir, name, path) = (&file.dir, file.name.as_str(), file.path.as_str());
    let now = match fsys::lstat_at(dir, name) {
        Ok(stat) => Some(stat),
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => None,
        Err(e) => return Err(format!("{path}: {e}")),
    };
    let left = || format!("{path}: changed after the batch wrote it; left as it is");
    match installed {
        Some(id) => {
            if now.map(|stat| stat.id) != Some(id) {
                return Err(left());
            }
            let content =
                read_entry(dir, name, path).map_err(|e| format!("{path}: {}", e.message))?;
            if content.map(|(data, _)| data) != file.current {
                return Err(left());
            }
        }
        None if now.is_some() => {
            return Err(format!(
                "{path}: recreated after the batch deleted it; left as it is"
            ));
        }
        None => {}
    }
    let restored = match &file.original {
        Some(data) => install(
            dir,
            name,
            data,
            file.stat.as_ref(),
            installed.is_some(),
            false,
        )
        .map(|_| ()),
        None => fsys::unlinkat(dir, name),
    };
    restored.map_err(|e| format!("{path}: {e}"))
}

/// Rolls back `done` in reverse, then removes the directories the batch made, deepest first.
/// Returns what could not be put back.
pub(crate) fn roll_back(
    staged: &[Staged],
    done: &[Done],
    made: Vec<(OwnedFd, String)>,
) -> Vec<String> {
    let mut errors = Vec::new();
    for &(index, installed) in done.iter().rev() {
        if let Err(message) = restore(&staged[index], installed) {
            errors.push(message);
        }
    }
    for (parent, name) in made.into_iter().rev() {
        match fsys::rmdirat(&parent, &name) {
            Ok(()) => {}
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
            Err(e) => errors.push(format!("directory {name}: {e}; left in place")),
        }
    }
    errors
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modes_keep_special_bits_only_with_owner_and_group() {
        assert_eq!(safe_mode(0o102_755, true, true), 0o2755);
        assert_eq!(safe_mode(0o4755, false, true), 0o755);
        // A group the file could not keep gets no more than others had.
        assert_eq!(safe_mode(0o2775, true, false), 0o755);
        assert_eq!(safe_mode(0o660, true, false), 0o600);
        assert_eq!(safe_mode(0o664, true, false), 0o644);
    }

    #[test]
    fn a_new_file_never_replaces_one_that_appeared() {
        let base = std::env::temp_dir().join(format!("forge-commit-new-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let dir = fsys::open_dir_path(base.to_str().unwrap()).unwrap();
        #[expect(
            clippy::disallowed_methods,
            reason = "test: a concurrent creator's file"
        )]
        std::fs::write(base.join("new.rs"), "theirs\n").unwrap();
        let refused = install(&dir, "new.rs", b"ours\n", None, false, false).unwrap_err();
        assert_eq!(refused.raw_os_error(), Some(libc::EEXIST));
        assert_eq!(
            std::fs::read_to_string(base.join("new.rs")).unwrap(),
            "theirs\n"
        );
        let left: Vec<_> = std::fs::read_dir(&base).unwrap().collect();
        assert_eq!(left.len(), 1, "no temporary file remains");
        let _ = std::fs::remove_dir_all(&base);
    }
}
