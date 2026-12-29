//! Atomic finding-number allocation and implementation-log skeleton creation.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use jiff::Timestamp;
use sw_tools_core::atomic::{ensure_dir, write_atomic};
use sw_tools_core::fs::{flock_exclusive, flock_unlock};

use crate::RegisterError;
use crate::git::{Repo, lines};
use crate::markdown::{MAX_SLUG, bare_pipe, slug};
use crate::types::{Entry, FINDINGS, LOG, finding_number, finding_row_re, markers};

/// Shared lock filename under `<common>/somewhere/`.
pub const LOCK_FILE: &str = "findings.lock";

/// Shared counter filename under `<common>/somewhere/`.
pub const COUNTER_FILE: &str = "findings.next";

const DEFAULT_HISTORY_TIMEOUT: Duration = Duration::from_secs(30);

/// Allocates the next finding number under a clone-wide exclusive flock and writes its skeleton.
pub fn new_finding(root: &Path, section: &str) -> Result<(String, PathBuf), RegisterError> {
    new_finding_with_timeout(root, section, DEFAULT_HISTORY_TIMEOUT)
}

/// Same as [`new_finding`], with an explicit timeout bounding history reads under the lock.
pub fn new_finding_with_timeout(
    root: &Path,
    section: &str,
    timeout: Duration,
) -> Result<(String, PathBuf), RegisterError> {
    let kind = FINDINGS;
    let (template, _) = kind.read_folder(root)?;
    let template_str = std::str::from_utf8(&template)
        .map_err(|e| RegisterError::Message(format!("template UTF-8: {e}")))?;
    let valid_sections = markers(template_str);
    if !valid_sections.iter().any(|s| s == section) {
        return Err(RegisterError::Message(format!(
            "no section {section:?}; the sections are {}",
            valid_sections.join(", ")
        )));
    }
    let mut repo = Repo::open(root)?;
    let shared = repo.shared()?;
    ensure_dir(&shared, 0o750)?;
    let lock_path = shared.join(LOCK_FILE);
    let lock = open_lock_file(&lock_path)?;
    flock_exclusive(&lock, false)?;

    let result = (|| -> Result<(String, PathBuf), RegisterError> {
        repo.timeout = Some(timeout);
        let highest = highest_finding(&repo).map_err(|e| {
            let msg = e.to_string();
            if msg.contains("cancelled") || msg.contains("timed out") {
                RegisterError::Message(format!(
                    "reading the clone's history for the highest finding took over {timeout:?} while holding {}; nothing was allocated. Look for a stuck git process, then run it again: {msg}",
                    lock_path.display()
                ))
            } else {
                e
            }
        })?;
        let id = format!("F{}", highest + 1);
        let path = root.join(kind.folder).join(format!("{id}.md"));
        let mut text = BTreeMap::new();
        text.insert("Section".into(), section.to_owned());
        text.insert("State".into(), "open".into());
        let skeleton = kind.format_entry(&Entry {
            id: id.clone(),
            text,
        });
        write_new(&path, &skeleton)?;
        let counter_path = shared.join(COUNTER_FILE);
        write_atomic(
            &counter_path,
            format!("{}\n", highest + 2).as_bytes(),
            0o600,
            0o750,
        )?;
        Ok((id, path))
    })();

    let _ = flock_unlock(&lock);
    result
}

fn open_lock_file(path: &Path) -> Result<File, RegisterError> {
    match File::create_new(path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(RegisterError::Message(format!("{}: {e}", path.display()))),
    }
    File::open(path).map_err(|e| RegisterError::Message(format!("{}: {e}", path.display())))
}

fn highest_finding(repo: &Repo) -> Result<u64, RegisterError> {
    let kind = FINDINGS;
    let mut highest = 0u64;
    let folder_rel = repo.rel_path(kind.folder);
    let added = repo.git(&[
        "log",
        "--all",
        "--diff-filter=A",
        "--name-only",
        "--format=",
        "--",
        &folder_rel,
    ])?;
    for path in lines(&added) {
        let base = Path::new(&path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        let id = base.strip_suffix(".md").unwrap_or(base);
        highest = highest.max(finding_number(id));
    }
    let index_rel = repo.rel_path(kind.index);
    if repo
        .git(&["rev-parse", "--verify", "--quiet", "main"])
        .is_ok()
        && repo.exists("main", &index_rel)
    {
        let index = repo.git(&["show", &format!("main:{index_rel}")])?;
        for cap in finding_row_re().captures_iter(&index) {
            if let Some(m) = cap.get(1) {
                highest = highest.max(finding_number(m.as_str()));
            }
        }
    }
    let trees = repo.git(&["worktree", "list", "--porcelain"])?;
    for line in lines(&trees) {
        let Some(tree) = line.strip_prefix("worktree ") else {
            continue;
        };
        let local_dir = Path::new(tree).join(&folder_rel);
        let rd = match fs::read_dir(&local_dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(RegisterError::Message(format!(
                    "{}: {e}",
                    local_dir.display()
                )));
            }
        };
        for item in rd {
            let item =
                item.map_err(|e| RegisterError::Message(format!("{}: {e}", local_dir.display())))?;
            let name = item.file_name().to_string_lossy().into_owned();
            let id = name.strip_suffix(".md").unwrap_or(&name);
            highest = highest.max(finding_number(id));
        }
    }
    if let Some(next) = crate::lint::read_counter(repo)? {
        highest = highest.max(next.saturating_sub(1));
    }
    Ok(highest)
}

/// Writes a new implementation-log entry skeleton dated `now` in UTC.
pub fn new_log(
    root: &Path,
    slice: &str,
    now: Timestamp,
) -> Result<(String, PathBuf), RegisterError> {
    let kind = LOG;
    let _ = kind.read_folder(root)?;
    if slice.trim().is_empty() {
        return Err(RegisterError::Message("a log entry needs its slice".into()));
    }
    if bare_pipe(slice) {
        return Err(RegisterError::Message(
            "a slice cannot hold a bare |".into(),
        ));
    }
    let dt = now.to_zoned(jiff::tz::TimeZone::UTC);
    let date = format!("{:04}-{:02}-{:02}", dt.year(), dt.month(), dt.day());
    let folder = root.join(kind.folder);
    let mut existing = Vec::new();
    for item in fs::read_dir(&folder)
        .map_err(|e| RegisterError::Message(format!("{}: {e}", folder.display())))?
    {
        let item =
            item.map_err(|e| RegisterError::Message(format!("{}: {e}", folder.display())))?;
        existing.push(item.file_name().to_string_lossy().into_owned());
    }
    let start = u32::from(dt.hour().unsigned_abs()) * 100 + u32::from(dt.minute().unsigned_abs());
    for n in start..=9999 {
        let prefix = format!("{date}-{n:04}-");
        if existing.iter().any(|name| name.starts_with(&prefix)) {
            continue;
        }
        let id = format!("{prefix}{}", slug(slice, MAX_SLUG));
        let path = folder.join(format!("{id}.md"));
        let mut text = BTreeMap::new();
        text.insert("Date".into(), date);
        text.insert("Slice".into(), slice.to_owned());
        let skeleton = kind.format_entry(&Entry {
            id: id.clone(),
            text,
        });
        write_new(&path, &skeleton)?;
        return Ok((id, path));
    }
    Err(RegisterError::Message(format!(
        "no free number left on {date}"
    )))
}

fn write_new(path: &Path, data: &[u8]) -> Result<(), RegisterError> {
    let mut file = File::create_new(path)
        .map_err(|e| RegisterError::Message(format!("{}: {e}", path.display())))?;
    file.write_all(data)
        .map_err(|e| RegisterError::Message(format!("{}: {e}", path.display())))?;
    file.sync_all()
        .map_err(|e| RegisterError::Message(format!("{}: {e}", path.display())))
}
