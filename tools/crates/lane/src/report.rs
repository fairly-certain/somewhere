//! Reporting, scorecard ratchet checks, and flock-serialized JSONL log helpers for `sw-lane`.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::LaneError;
use crate::check::{CheckRequest, CheckResult, EXCEPTION_LOG, Record, THRESHOLDS};
use crate::gitsafe::{git_run, git_run_raw};
use crate::map::{MAP_FILE, ORCHESTRATOR};
use crate::newpath::{display, rule_dirs_of};

impl CheckResult {
    /// True when nothing was refused.
    pub fn passed(&self) -> bool {
        self.refused.is_empty()
            && self.ratchet.is_empty()
            && self.map_refused.is_empty()
            && self.needs.is_empty()
    }

    /// Writes the human-readable judgement report to `w`.
    pub fn report(&self, w: &mut dyn Write) {
        if self.claimed {
            let _ = writeln!(
                w,
                "lane: SOMEWHERE_AGENT_LANE={} overrides the worktree's lane file, {}; the claim is recorded in {}",
                self.lane, self.file_lane, self.logged
            );
        }
        if !self.branch_owned.is_empty() {
            let shown: Vec<String> = self.branch_owned.iter().map(|p| display(p)).collect();
            let _ = writeln!(
                w,
                "lane: the primary map gives no owner to {}, so the branch's {MAP_FILE} judges them; its change needs the orchestrator's exception",
                shown.join(", ")
            );
        }
        if self.lane.is_empty() {
            let _ = writeln!(
                w,
                "lane: no lane recorded, as in the primary checkout; not checked"
            );
            return;
        }
        if self.lane == ORCHESTRATOR {
            let _ = writeln!(w, "lane: orchestrator; not checked");
            return;
        }
        if self.passed() && self.excepted.is_empty() && self.logged.is_empty() {
            let _ = writeln!(
                w,
                "lane: {} (from {}): {} paths, all in the lane or shared",
                self.lane,
                self.source,
                self.paths.len()
            );
            return;
        }
        if self.passed() {
            let _ = write!(
                w,
                "lane: {} (from {}): {} paths, {} of them outside the lane by the declared exception",
                self.lane,
                self.source,
                self.paths.len(),
                self.excepted.len()
            );
            if !self.logged.is_empty() {
                let _ = write!(
                    w,
                    "; recorded as a request in {}; the orchestrator grants it at landing",
                    self.logged
                );
            }
            let _ = writeln!(w);
            return;
        }
        if !self.refused.is_empty() {
            let _ = writeln!(
                w,
                "lane: the {} lane (from {}) may not change these paths:",
                self.lane, self.source
            );
            for refusal in &self.refused {
                let _ = writeln!(
                    w,
                    "  {}  (owned by {})",
                    display(&refusal.path),
                    describe_owner(&refusal.owner)
                );
            }
        }
        if !self.map_refused.is_empty() {
            let _ = writeln!(
                w,
                "lane: the branch's {MAP_FILE} may only add literal new paths that the checks do not read; no exception lets these through:"
            );
            for line in &self.map_refused {
                let _ = writeln!(w, "  {line}");
            }
        }
        if !self.needs.is_empty() {
            let _ = writeln!(
                w,
                "lane: these need the orchestrator's grant by name (a pattern the map adds, PATTERN=OWNER for another owner, or a new file the checks read); declare each in SOMEWHERE_LANE_EXCEPTION:"
            );
            for need in &self.needs {
                if !need.why.is_empty() {
                    let _ = writeln!(w, "  {}  ({})", display(&need.token()), need.why);
                } else {
                    let _ = writeln!(w, "  {}", display(&need.token()));
                }
            }
        }
        if !self.ratchet.is_empty() {
            let _ = writeln!(
                w,
                "lane: {THRESHOLDS} is a ratchet: a lane adds lines and tightens limits, and only the orchestrator loosens or removes one:"
            );
            for line in &self.ratchet {
                let _ = writeln!(w, "  {line}");
            }
        }
        if self.source == "--lane" {
            let _ = writeln!(
                w,
                "lane: ask the orchestrator for a grant; the queue lands only what a grant covers, and the builder's requests are in forge/lane-exceptions.jsonl (docs/contributing/README.md, \"Requests and grants\")"
            );
        } else {
            let _ = writeln!(
                w,
                "lane: ask the orchestrator, who makes the change in the owning lane or allows it in your brief;"
            );
            let _ = writeln!(
                w,
                "lane: then commit with SOMEWHERE_LANE_EXCEPTION=\"<glob> ...\" naming its paths, which records a request the orchestrator grants at landing (docs/contributing/README.md, \"Requests and grants\")"
            );
        }
    }
}

fn describe_owner(owner: &str) -> String {
    if owner.is_empty() {
        "no pattern of lanes.toml that may judge it, as written".into()
    } else if owner == ORCHESTRATOR {
        "the orchestrator".into()
    } else {
        format!("the {owner} lane")
    }
}

#[derive(Debug, Deserialize)]
struct Threshold {
    limit: Option<f64>,
    #[serde(default)]
    better: String,
    #[serde(default)]
    noise: f64,
}

pub(crate) fn ratchet(dir: &Path, old_rev: &str, new_rev: &str) -> Result<Vec<String>, LaneError> {
    let read = |rev: &str| -> Result<Option<BTreeMap<String, Threshold>>, LaneError> {
        let Ok(text) = git_run(dir, &["show", &format!("{rev}:{THRESHOLDS}")]) else {
            return Ok(None);
        };
        let parsed: BTreeMap<String, Threshold> = serde_json::from_str(&text)
            .map_err(|e| LaneError::Message(format!("{THRESHOLDS} at {rev}: {e}")))?;
        Ok(Some(parsed))
    };
    let Some(old) = read(old_rev)? else {
        return Ok(Vec::new());
    };
    let updated = read(new_rev)?.unwrap_or_default();
    let mut out = Vec::new();
    for (key, before) in &old {
        let Some(after) = updated.get(key) else {
            out.push(format!("{key}: removed"));
            continue;
        };
        if before.better != after.better {
            out.push(format!(
                "{key}: better changed from {:?} to {:?}",
                before.better, after.better
            ));
        } else if before.limit.is_some() && after.limit.is_none() {
            out.push(format!("{key}: limit removed"));
        } else if let (Some(bl), Some(al)) = (before.limit, after.limit)
            && ((before.better == "lower" && al > bl) || (before.better == "higher" && al < bl))
        {
            out.push(format!(
                "{key}: limit loosened from {} to {} (better is {})",
                fmt_num(bl),
                fmt_num(al),
                before.better
            ));
        } else if after.noise > before.noise {
            out.push(format!(
                "{key}: noise widened from {} to {}",
                fmt_num(before.noise),
                fmt_num(after.noise)
            ));
        }
    }
    Ok(out)
}

fn fmt_num(v: f64) -> String {
    if v.fract() == 0.0 && v.abs() < 1e15 {
        format!("{}", v as i64)
    } else {
        format!("{v}")
    }
}

pub(crate) fn record_log(req: &CheckRequest, mut rec: Record) -> Result<String, LaneError> {
    let common = git_run(
        &req.dir,
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
    )?;
    let branch =
        git_run(&req.dir, &["symbolic-ref", "--quiet", "--short", "HEAD"]).unwrap_or_default();
    let top = git_run(&req.dir, &["rev-parse", "--show-toplevel"]).unwrap_or_default();
    rec.time = req.now;
    rec.branch = branch.trim().to_owned();
    rec.worktree = top.trim().to_owned();
    let line = serde_json::to_vec(&rec)
        .map_err(|e| LaneError::Message(format!("marshal exception record: {e}")))?;
    let file = PathBuf::from(common.trim())
        .join("somewhere")
        .join(EXCEPTION_LOG);
    append_line(&file, &line)?;
    Ok(file.to_string_lossy().into_owned())
}

/// Returns `true` when `f` is non-empty and does not end with `\n`.
/// Caller must hold `flock_exclusive` on `f`.
fn file_needs_leading_newline(f: &mut File, path: &Path) -> Result<bool, LaneError> {
    let len = f
        .metadata()
        .map_err(|e| LaneError::Message(format!("{}: {e}", path.display())))?
        .len();
    if len == 0 {
        return Ok(false);
    }
    f.seek(SeekFrom::End(-1))
        .map_err(|e| LaneError::Message(format!("{}: {e}", path.display())))?;
    let mut last = [0u8; 1];
    f.read_exact(&mut last)
        .map_err(|e| LaneError::Message(format!("{}: {e}", path.display())))?;
    Ok(last[0] != b'\n')
}

/// Appends one complete JSON line under an exclusive `flock` directly on `file` (`O_APPEND`),
/// checking the trailing newline under the same lock so concurrent writers and readers never
/// race on partial records.
pub(crate) fn append_line(file: &Path, line: &[u8]) -> Result<(), LaneError> {
    let mut f = sw_tools_core::fs::open_append_file(file, 0o644, 0o755)?;
    sw_tools_core::fs::flock_exclusive(&f, false)?;
    let res = (|| -> Result<(), LaneError> {
        let mut buf = Vec::with_capacity(line.len() + 2);
        if file_needs_leading_newline(&mut f, file)? {
            buf.push(b'\n');
        }
        buf.extend_from_slice(line);
        buf.push(b'\n');
        f.write_all(&buf)
            .and_then(|()| f.sync_data())
            .map_err(|e| LaneError::Message(format!("{}: {e}", file.display())))
    })();
    let _ = sw_tools_core::fs::flock_unlock(&f);
    res
}

/// Reads a JSON-lines file strictly under a shared `flock` so concurrent writers never expose
/// a partial line; every non-empty line must decode as `T`.
pub(crate) fn read_lines<T: DeserializeOwned>(file: &Path) -> Result<Vec<T>, LaneError> {
    let mut f = match File::open(file) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(LaneError::Message(format!("{}: {e}", file.display()))),
    };
    sw_tools_core::fs::flock_shared(&f, false)?;
    let mut data = String::new();
    let read_res = f
        .read_to_string(&mut data)
        .map_err(|e| LaneError::Message(format!("{}: {e}", file.display())));
    let _ = sw_tools_core::fs::flock_unlock(&f);
    read_res?;
    let mut out = Vec::new();
    for (idx, line) in data.split('\n').enumerate() {
        if line.is_empty() {
            continue;
        }
        let val: T = serde_json::from_str(line).map_err(|e| {
            LaneError::Message(format!(
                "{}:{}: is not a whole record ({e}); a person removes or repairs the line before the next grant or land",
                file.display(),
                idx + 1
            ))
        })?;
        out.push(val);
    }
    Ok(out)
}

pub(crate) fn split_z(text: &str) -> Vec<String> {
    text.split('\0')
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

pub(crate) struct RawChange {
    pub(crate) status: String,
    pub(crate) old_mode: String,
    pub(crate) new_mode: String,
    pub(crate) old_blob: String,
    pub(crate) new_blob: String,
    pub(crate) path: String,
}

pub(crate) fn parse_raw(text: &str) -> Vec<RawChange> {
    let mut out = Vec::new();
    let fields: Vec<&str> = text.split('\0').collect();
    let mut i = 0;
    while i + 1 < fields.len() {
        let header: Vec<&str> = fields[i]
            .strip_prefix(':')
            .unwrap_or(fields[i])
            .split_whitespace()
            .collect();
        if header.len() < 5 {
            break;
        }
        out.push(RawChange {
            status: header[4]
                .chars()
                .next()
                .map_or_else(String::new, String::from),
            old_mode: header[0].to_owned(),
            new_mode: header[1].to_owned(),
            old_blob: header[2].to_owned(),
            new_blob: header[3].to_owned(),
            path: fields[i + 1].to_owned(),
        });
        i += 2;
    }
    out
}

pub(crate) fn is_ignored(dir: &Path, path: &str) -> bool {
    let Ok((_, stdout, _)) =
        git_run_raw(dir, &["check-ignore", "--no-index", "-v", "-n", "--", path])
    else {
        return false;
    };
    let text = String::from_utf8_lossy(&stdout);
    for line in text.split('\n') {
        if let Some((source, _)) = line.split_once('\t')
            && source != "::"
        {
            return true;
        }
    }
    false
}

pub(crate) fn sgconfig_rule_dirs(dir: &Path, range: &str, old_rev: &str) -> Vec<String> {
    let rev = if range.is_empty() { "main" } else { old_rev };
    let Ok(text) = git_run(dir, &["show", &format!("{rev}:sgconfig.yml")]) else {
        return Vec::new();
    };
    rule_dirs_of(&text)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn append_line_locks_file_directly_without_sidecar_or_inode_change() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log = dir.path().join("exceptions.jsonl");
        append_line(&log, br#"{"n":0}"#).expect("seed");
        assert!(
            !dir.path().join("exceptions.jsonl.lock").exists(),
            "sidecar lock file must not be created"
        );
        #[cfg(unix)]
        let orig_ino = {
            use std::os::unix::fs::MetadataExt as _;
            fs::metadata(&log).expect("meta").ino()
        };

        std::thread::scope(|s| {
            for w in 0..4 {
                let p = log.clone();
                s.spawn(move || {
                    for i in 0..10 {
                        let line = format!("{{\"w\":{w},\"i\":{i}}}");
                        append_line(&p, line.as_bytes()).expect("append");
                    }
                });
            }
        });

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            assert_eq!(fs::metadata(&log).expect("meta").ino(), orig_ino);
        }
        let text = fs::read_to_string(&log).expect("read");
        assert_eq!(text.lines().count(), 41);

        // Truncated trailing line without newline gets separated cleanly.
        let cut = dir.path().join("cut.jsonl");
        fs::write(&cut, br#"{"partial":true"#).expect("write cut");
        append_line(&cut, br#"{"whole":true}"#).expect("append after cut");
        let cut_text = fs::read_to_string(&cut).expect("read cut");
        assert_eq!(cut_text, "{\"partial\":true\n{\"whole\":true}\n");
    }
}
