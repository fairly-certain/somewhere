//! Entry and generated-index lint checks for `sw-register`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::RegisterError;
use crate::allocate::COUNTER_FILE;
use crate::exceptions::{EXCEPTIONS_FILE, Exception, stale_exceptions};
use crate::git::{Repo, lines};
use crate::markdown::{bare_pipe, unsafe_link};
use crate::types::{
    Entry, FINDINGS, KINDS, Kind, LOG, TEMPLATE, finding_number, finding_row_re, markers,
};

/// Commit trailer allowing a commit to update the generated index files.
pub const TRAILER: &str = "Sw-Generated: registers";

const REGENERATE: &str = "run make registers-generate and commit the two index files alone, with the trailer \"Sw-Generated: registers\"";

/// Lints entries and indexes changed since `base` without any exception list.
pub fn lint(root: &Path, base: &str) -> Result<Vec<String>, RegisterError> {
    let (problems, _) = lint_excepting(root, base, &[])?;
    Ok(problems)
}

/// Lints entries and indexes changed since `base`, waiving form rules for reviewed `exceptions`.
pub fn lint_excepting(
    root: &Path,
    base: &str,
    exceptions: &[Exception],
) -> Result<(Vec<String>, Vec<String>), RegisterError> {
    let mut migrated = false;
    for &kind in KINDS {
        let folder = root.join(kind.folder);
        if folder.exists() {
            migrated = true;
        } else {
            let err = kind.unmigrated(root);
            if !matches!(err, RegisterError::NotMigrated) {
                return Err(err);
            }
        }
    }
    if !migrated {
        return Err(RegisterError::NotMigrated);
    }

    let repo = Repo::open(root)?;
    let mb = repo.merge_base(base)?;
    let mut scope = repo.rel_path("");
    if scope.is_empty() {
        scope = ".".into();
    }
    let changed = repo.git(&["diff", "--name-only", "--no-renames", &mb, "--", &scope])?;
    let added = repo.git(&[
        "diff",
        "--name-only",
        "--no-renames",
        "--diff-filter=A",
        &mb,
        "--",
        &scope,
    ])?;
    let untracked = repo.git(&["ls-files", "--others", "--exclude-standard", "--", &scope])?;

    let mut is_new = BTreeSet::new();
    for p in lines(&added).into_iter().chain(lines(&untracked)) {
        is_new.insert(p);
    }
    let mut touched = lines(&changed);
    touched.extend(lines(&untracked));

    let listed: BTreeMap<&str, &Exception> =
        exceptions.iter().map(|e| (e.commit.as_str(), e)).collect();
    let mut used = BTreeSet::new();
    let mut problems = Vec::new();
    for &kind in KINDS {
        problems.extend(lint_kind(
            &repo, &mb, kind, &touched, &is_new, &listed, &mut used,
        )?);
    }
    problems.extend(stale_exceptions(&repo, exceptions));

    let mut excepted = Vec::new();
    for e in exceptions {
        if used.contains(e.commit.as_str()) {
            excepted.push(format!(
                "forge-register: excepted {}, listed in {EXCEPTIONS_FILE}: {} Its index is what its entries generate.",
                e.commit, e.reason
            ));
        }
    }
    Ok((problems, excepted))
}

fn lint_kind(
    repo: &Repo,
    mb: &str,
    kind: Kind,
    touched: &[String],
    is_new: &BTreeSet<String>,
    listed: &BTreeMap<&str, &Exception>,
    used: &mut BTreeSet<String>,
) -> Result<Vec<String>, RegisterError> {
    let dir = repo.top.join(repo.rel_path(kind.folder));
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let template = fs::read_to_string(dir.join(TEMPLATE))
        .map_err(|e| RegisterError::Message(format!("{}: {e}", dir.join(TEMPLATE).display())))?;
    let sections = markers(&template);
    let on_base = base_findings(repo, mb, kind)?;
    let next = read_counter(repo)?;
    let prefix = format!("{}/", repo.rel_path(kind.folder));
    let short_mb: String = mb.chars().take(8).collect();
    let mut problems = Vec::new();

    for path in touched {
        let Some(name) = path.strip_prefix(&prefix) else {
            continue;
        };
        if name.contains('/') || name == TEMPLATE {
            continue;
        }
        let full = repo.top.join(path);
        let data = match fs::read(&full) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(RegisterError::Message(format!("{}: {e}", full.display()))),
        };
        let (entry_opt, found) = kind.entry_problems(name, &data, &sections);
        for msg in found {
            problems.push(format!("{prefix}{msg}"));
        }
        if !kind.grouped || !is_new.contains(path) {
            continue;
        }
        if let Some(entry) = entry_opt {
            if on_base.contains(&entry.id) {
                problems.push(format!(
                    "{path}: {} already exists on the base {short_mb}; take a new number with make finding-new",
                    entry.id
                ));
            } else if let Some(next_num) = next
                && finding_number(&entry.id) >= next_num
            {
                problems.push(format!(
                    "{path}: {} was never allocated: the clone's counter is at F{next_num}; take a number with make finding-new",
                    entry.id
                ));
            }
        }
    }
    problems.extend(hand_edits(repo, mb, kind, listed, used)?);
    Ok(problems)
}

impl Kind {
    /// Checks one entry file on its own, returning the parsed entry (when valid) and problem lines.
    pub fn entry_problems(
        &self,
        name: &str,
        data: &[u8],
        sections: &[String],
    ) -> (Option<Entry>, Vec<String>) {
        if !name.ends_with(".md") {
            return (
                None,
                vec![format!("{name}: not an entry: an entry is a .md file")],
            );
        }
        let entry = match self.parse_entry(name, data) {
            Ok(e) => e,
            Err(e) => return (None, vec![e.to_string()]),
        };
        let mut problems = Vec::new();
        for &sec in self.sections {
            let text = entry.text.get(sec).map_or("", String::as_str);
            if bare_pipe(text) {
                problems.push(format!(
                    "{name}: section {sec:?} holds a bare | outside a code span, which splits the index's table cell; write \\|"
                ));
            }
            if let Some(link) = unsafe_link(text) {
                problems.push(format!(
                    "{name}: section {sec:?} holds {link}, a link the entry and the index cannot both resolve; write a plain relative link"
                ));
            }
        }
        if self.grouped {
            let sec_val = entry.text.get("Section").map_or("", String::as_str);
            if !sections.iter().any(|s| s == sec_val) {
                problems.push(format!(
                    "{name}: section {sec_val:?} is not one of the index's: {}",
                    sections.join(", ")
                ));
            }
            for req in ["Finding", "State"] {
                if entry.text.get(req).is_none_or(|v| v.trim().is_empty()) {
                    problems.push(format!("{name}: section {req:?} is empty"));
                }
            }
            return (Some(entry), problems);
        }
        let id_date = &entry.id[..10.min(entry.id.len())];
        let entry_date = entry.text.get("Date").map_or("", String::as_str);
        if entry_date != id_date {
            problems.push(format!(
                "{name}: the name's date {id_date} is not the entry's date {entry_date:?}"
            ));
        }
        if entry.text.get("Brief").is_none_or(|v| v.trim().is_empty()) {
            problems.push(format!("{name}: section \"Brief\" is empty"));
        }
        (Some(entry), problems)
    }
}

fn base_findings(repo: &Repo, mb: &str, kind: Kind) -> Result<BTreeSet<String>, RegisterError> {
    let mut ids = BTreeSet::new();
    if !kind.grouped {
        return Ok(ids);
    }
    let index_rel = repo.rel_path(kind.index);
    if repo.exists(mb, &index_rel) {
        let index = repo.git(&["show", &format!("{mb}:{index_rel}")])?;
        if kind.is_generated(&index) {
            for cap in finding_row_re().captures_iter(&index) {
                if let Some(m) = cap.get(1) {
                    ids.insert(m.as_str().to_owned());
                }
            }
        }
    }
    let folder_rel = repo.rel_path(kind.folder);
    if repo.exists(mb, &folder_rel) {
        let names = repo.git(&["ls-tree", "--name-only", &format!("{mb}:{folder_rel}")])?;
        for name in lines(&names) {
            let id = name.strip_suffix(".md").unwrap_or(&name);
            if finding_number(id) > 0 {
                ids.insert(id.to_owned());
            }
        }
    }
    Ok(ids)
}

pub(crate) fn read_counter(repo: &Repo) -> Result<Option<u64>, RegisterError> {
    let shared = repo.shared()?;
    let path = shared.join(COUNTER_FILE);
    let text = match fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(RegisterError::Message(format!("{}: {e}", path.display()))),
    };
    let next = text
        .trim()
        .parse::<u64>()
        .map_err(|e| RegisterError::Message(format!("{}: {e}", path.display())))?;
    Ok(Some(next))
}

fn hand_edits(
    repo: &Repo,
    mb: &str,
    kind: Kind,
    listed: &BTreeMap<&str, &Exception>,
    used: &mut BTreeSet<String>,
) -> Result<Vec<String>, RegisterError> {
    let index = repo.rel_path(kind.index);
    let folder = repo.rel_path(kind.folder);
    let range = format!("{mb}..HEAD");
    let commits = repo.git(&["log", "--format=%H", &range, "--", &index])?;
    let mut out = Vec::new();
    for commit in lines(&commits) {
        let parent = format!("{commit}^");
        if !generated_at(repo, kind, &parent)? {
            continue;
        }
        if listed.contains_key(commit.as_str()) {
            used.insert(commit.clone());
            out.extend(index_generates(
                repo,
                kind,
                &commit,
                &format!("is listed in {EXCEPTIONS_FILE}"),
            )?);
            continue;
        }
        let trailers = repo.git(&[
            "log",
            "-1",
            "--format=%(trailers:key=Sw-Generated,valueonly)%n%(trailers:key=Forge-Generated,valueonly)",
            &commit,
        ])?;
        if !lines(&trailers).iter().any(|l| l == "registers") {
            let short: String = commit.chars().take(8).collect();
            out.push(format!(
                "{index}: changed by hand in {short}. The index is generated: change the entries in {folder}/; to regenerate it without the merge queue, {REGENERATE}"
            ));
            continue;
        }
        out.extend(generated_commit(repo, kind, &commit)?);
    }
    if generated_at(repo, kind, "HEAD")? {
        let dirty = repo.git(&["diff", "--name-only", "HEAD", "--", &index])?;
        if !dirty.is_empty() {
            out.push(format!(
                "{index}: changed in the working tree; the index is generated. Undo it with git checkout HEAD -- {index}; to regenerate it without the merge queue, {REGENERATE}"
            ));
        }
    }
    Ok(out)
}

fn generated_at(repo: &Repo, kind: Kind, rev: &str) -> Result<bool, RegisterError> {
    let index_rel = repo.rel_path(kind.index);
    if !repo.exists(rev, &index_rel) {
        return Ok(false);
    }
    let text = repo.git(&["show", &format!("{rev}:{index_rel}")])?;
    Ok(kind.is_generated(&text))
}

fn generated_commit(repo: &Repo, kind: Kind, commit: &str) -> Result<Vec<String>, RegisterError> {
    let mut out = Vec::new();
    let changed = repo.git(&["diff-tree", "--no-commit-id", "--name-only", "-r", commit])?;
    let findings_idx = repo.rel_path(FINDINGS.index);
    let log_idx = repo.rel_path(LOG.index);
    let others: Vec<String> = lines(&changed)
        .into_iter()
        .filter(|p| p != &findings_idx && p != &log_idx)
        .collect();
    if !others.is_empty() {
        let short: String = commit.chars().take(8).collect();
        out.push(format!(
            "{}: {short} carries {TRAILER:?} but changes more than the two indexes: {}; commit the entries apart from the generation",
            repo.rel_path(kind.index),
            others.join(", ")
        ));
    }
    out.extend(index_generates(
        repo,
        kind,
        commit,
        &format!("carries {TRAILER:?}"),
    )?);
    Ok(out)
}

fn index_generates(
    repo: &Repo,
    kind: Kind,
    commit: &str,
    why: &str,
) -> Result<Vec<String>, RegisterError> {
    let index_rel = repo.rel_path(kind.index);
    let folder_rel = repo.rel_path(kind.folder);
    let short: String = commit.chars().take(8).collect();
    if !repo.exists(commit, &folder_rel) {
        return Ok(vec![format!(
            "{index_rel}: {short} {why}, but {folder_rel}/ is missing there"
        )]);
    }
    let mut files = repo.folder_at(commit, &folder_rel)?;
    let template = files.remove(TEMPLATE).unwrap_or_default();
    let want = match kind.render(&template, &files) {
        Ok(bytes) => bytes,
        Err(e) => {
            return Ok(vec![format!(
                "{index_rel}: {short} {why}, but its entries do not generate: {e}"
            )]);
        }
    };
    let have = repo.blobs(&[format!("{commit}:{index_rel}")])?;
    if have.first().map(Vec::as_slice) != Some(want.as_slice()) {
        return Ok(vec![format!(
            "{index_rel}: {short} {why}, but its index is not what its entries generate, so it was edited by hand; {REGENERATE}"
        )]);
    }
    Ok(Vec::new())
}
