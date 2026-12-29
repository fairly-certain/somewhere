//! Safe worktree removal (`sw-worktree remove`).

use std::fs;
use std::io::{ErrorKind, Write};

use crate::WorktreeError;
use crate::sccache::SCCACHE_CONFIG;
use crate::worktree::{
    ADOPTED_FILE, Env, WORKTREES_DIR, exists, git, hook_key, is_valid_dir_name, open, say,
};

/// Removes `<primary>/.claude/worktrees/<name>`, its branch (unless adopted without `force`),
/// and its pre-commit hook cache entries. Checks every precondition before deleting anything.
pub fn remove(
    env: &Env,
    name: &str,
    force: bool,
    out: &mut dyn Write,
) -> Result<(), WorktreeError> {
    if !is_valid_dir_name(name) {
        return Err(WorktreeError::Message(format!(
            "name {name:?} is not a worktree folder under {WORKTREES_DIR}"
        )));
    }
    let repo = open(env)?;
    let root = repo.root();
    let path = root.join(name);
    for p in [repo.primary.join(".claude"), root.clone(), path.clone()] {
        match fs::symlink_metadata(&p) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(WorktreeError::Message(format!(
                    "{} is a symbolic link; remove only removes a worktree inside {}",
                    p.display(),
                    root.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                return Err(WorktreeError::Message(format!(
                    "lstat {}: {e}",
                    p.display()
                )));
            }
        }
    }
    let missing = !exists(&path);
    let entries = repo.entries()?;
    let found = entries
        .get(1..)
        .unwrap_or(&[])
        .iter()
        .find(|e| e.path == path);
    let Some(found) = found.filter(|_| path != repo.primary) else {
        return Err(WorktreeError::Message(format!(
            "{} is not an agent worktree of {}",
            path.display(),
            repo.primary.display()
        )));
    };
    if found.locked {
        return Err(WorktreeError::Message(format!(
            "{} is locked; git worktree unlock it first if it is no longer in use",
            path.display()
        )));
    }
    let Some(admin) = repo.admin_dir(&path) else {
        return Err(WorktreeError::Message(format!(
            "git keeps no git dir for {}",
            path.display()
        )));
    };
    for other in &entries {
        if other.path != path && !found.branch.is_empty() && other.branch == found.branch {
            return Err(WorktreeError::Message(format!(
                "{} is also checked out at {}",
                found.branch,
                other.path.display()
            )));
        }
    }
    let adopted = exists(&admin.join(ADOPTED_FILE));
    let keep_branch = found.branch.is_empty() || found.branch == "main" || (adopted && !force);
    if !force {
        if !missing {
            let status = git(&path, &["status", "--porcelain"])?;
            if !status.is_empty() {
                return Err(WorktreeError::Message(format!(
                    "{} has uncommitted changes; commit them or pass --force",
                    path.display()
                )));
            }
        }
        if !keep_branch || found.branch.is_empty() {
            git(
                &repo.primary,
                &["merge-base", "--is-ancestor", &found.head, "main"],
            )
            .map_err(|e| {
                let short_head = found.head.get(..12).unwrap_or(&found.head);
                WorktreeError::Message(format!(
                    "the tip {short_head} of {} is not in the local main; land it or pass --force: {e}",
                    path.display()
                ))
            })?;
        }
    }

    let key = hook_key(&admin.to_string_lossy());
    say(
        out,
        &format!("deleting worktree {} at tip {}", path.display(), found.head),
    );
    let path_str = path.to_string_lossy().into_owned();
    let rm_res = if missing {
        git(&repo.primary, &["worktree", "prune"]).and_then(|_| {
            if repo.admin_dir(&path).is_some() {
                Err(WorktreeError::Message(format!(
                    "git worktree prune kept the record of {}",
                    path.display()
                )))
            } else {
                Ok(String::new())
            }
        })
    } else if force {
        git(&repo.primary, &["worktree", "remove", "--force", &path_str])
    } else {
        git(&repo.primary, &["worktree", "remove", &path_str])
    };
    if let Err(e) = rm_res {
        return Err(WorktreeError::Message(format!(
            "removing the worktree, nothing deleted yet: {e}"
        )));
    }
    say(out, &format!("deleted worktree {}", path.display()));
    if found.branch.is_empty() {
        say(out, "no branch: the worktree was detached");
    } else if keep_branch {
        say(
            out,
            &format!(
                "kept branch {} at {}: the worktree adopted it; --force deletes it",
                found.branch, found.head
            ),
        );
    } else {
        say(
            out,
            &format!("deleting branch {} at tip {}", found.branch, found.head),
        );
        if let Err(e) = git(&repo.primary, &["branch", "-D", &found.branch]) {
            return Err(WorktreeError::Message(format!(
                "the worktree is deleted; deleting its branch failed: {e}"
            )));
        }
        say(out, &format!("deleted branch {}", found.branch));
    }
    for child in [
        key.clone(),
        format!("{key}-cargo-target"),
        format!("{key}.owner"),
    ] {
        let target = env.cache_root.join(child);
        if !exists(&target) {
            continue;
        }
        if let Err(e) = fs::remove_dir_all(&target).or_else(|_| fs::remove_file(&target)) {
            return Err(WorktreeError::Message(format!(
                "the worktree and its branch are deleted; deleting the hook cache failed: {e}"
            )));
        }
        say(out, &format!("deleted hook cache {}", target.display()));
    }
    if let Err(e) = git(&repo.primary, &["worktree", "prune"]) {
        return Err(WorktreeError::Message(format!(
            "everything is deleted; the final git worktree prune failed: {e}"
        )));
    }
    let remaining = repo.entries()?;
    if remaining
        .iter()
        .any(|e| e.path.parent() == Some(root.as_path()))
    {
        return Ok(());
    }
    let legacy = repo.primary.join(SCCACHE_CONFIG);
    if exists(&legacy) {
        if let Err(e) = repo.remove_sccache_config() {
            return Err(WorktreeError::Message(format!(
                "everything is deleted; removing {SCCACHE_CONFIG} failed: {e}"
            )));
        }
        say(
            out,
            &format!("deleted {}: no agent worktree is left", legacy.display()),
        );
    }
    Ok(())
}
