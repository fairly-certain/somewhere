//! Flag parsing, Go duration decoding, and lock-safe scratch cleanup for `sw-eval`.

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use sw_tools_core::fs::{flock_exclusive, flock_unlock};
use sw_tools_core::time::now_utc;

use crate::EvalError;
use crate::daemon::{HARNESS_ENV, OWNER_FILE, SCRATCH_PREFIX};
use crate::record::MODE_SCRIPTED;

pub(crate) const DEFAULT_TRIAL_DEADLINE: Duration = Duration::from_secs(600);
pub(crate) const CLEAN_GRACE: Duration = Duration::from_secs(60);

/// Parsed flags for `sw-eval run`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RunArgs {
    pub all: bool,
    pub only: Vec<String>,
    pub surface: String,
    pub trials: usize,
    pub deadline: Duration,
    pub mode: String,
    pub hook: String,
    pub state: PathBuf,
    pub binary: String,
    pub print_dir: bool,
}

/// Parses flags for `sw-eval run`, accepting both `--flag value` / `-flag value` and
/// `--flag=value` / `-flag=value` forms for every value flag.
pub(crate) fn parse_run_args(
    args: &[String],
    default_state: PathBuf,
) -> Result<RunArgs, EvalError> {
    let mut out = RunArgs {
        all: false,
        only: Vec::new(),
        surface: String::new(),
        trials: 3,
        deadline: DEFAULT_TRIAL_DEADLINE,
        mode: MODE_SCRIPTED.to_owned(),
        hook: String::new(),
        state: default_state,
        binary: std::env::var(HARNESS_ENV).unwrap_or_default(),
        print_dir: false,
    };

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--all" || arg == "-all" {
            out.all = true;
            i += 1;
            continue;
        }
        if arg == "--print-dir" || arg == "-print-dir" {
            out.print_dir = true;
            i += 1;
            continue;
        }
        if let Some((name, value)) = split_flag(args, &mut i)? {
            match name {
                "task" => out.only.push(value),
                "surface" => out.surface = value,
                "trials" => {
                    out.trials = value.parse().map_err(|e| {
                        EvalError::Message(format!("invalid --trials {value:?}: {e}"))
                    })?;
                }
                "trial-deadline" => {
                    out.deadline = parse_go_duration(&value)?;
                }
                "mode" => out.mode = value,
                "hook" => out.hook = value,
                "state" => out.state = PathBuf::from(value),
                "harness" => out.binary = value,
                _ => return Err(EvalError::Message(format!("unknown flag {arg}"))),
            }
            continue;
        }
        return Err(EvalError::Message(format!("unknown flag {arg}")));
    }
    Ok(out)
}

fn split_flag<'a>(
    args: &'a [String],
    idx: &mut usize,
) -> Result<Option<(&'a str, String)>, EvalError> {
    let raw = args[*idx].as_str();
    let stripped = if let Some(s) = raw.strip_prefix("--") {
        s
    } else if let Some(s) = raw.strip_prefix('-') {
        s
    } else {
        return Ok(None);
    };
    if let Some((name, val)) = stripped.split_once('=') {
        if matches!(
            name,
            "task"
                | "surface"
                | "trials"
                | "trial-deadline"
                | "mode"
                | "hook"
                | "state"
                | "harness"
        ) {
            *idx += 1;
            return Ok(Some((name, val.to_owned())));
        }
        return Ok(None);
    }
    if matches!(
        stripped,
        "task" | "surface" | "trials" | "trial-deadline" | "mode" | "hook" | "state" | "harness"
    ) {
        *idx += 1;
        let val = args
            .get(*idx)
            .cloned()
            .ok_or_else(|| EvalError::Message(format!("{raw} requires a value")))?;
        *idx += 1;
        return Ok(Some((stripped, val)));
    }
    Ok(None)
}

/// Parses a Go-style duration string (e.g. `10m`, `1m30s`, `500ms`, `2.5s`, `1h`).
pub(crate) fn parse_go_duration(input: &str) -> Result<Duration, EvalError> {
    let s = input.trim();
    if s.is_empty() {
        return Err(EvalError::Message("invalid duration \"\"".to_owned()));
    }
    if s == "0" {
        return Ok(Duration::ZERO);
    }
    if s.starts_with('-') {
        return Err(EvalError::Message(format!(
            "duration must be non-negative: {input:?}"
        )));
    }
    let rest_start = s.strip_prefix('+').unwrap_or(s);
    let mut rest = rest_start;
    let mut total_nanos = 0u128;
    let mut parsed_any = false;

    while !rest.is_empty() {
        let num_end = rest
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .ok_or_else(|| EvalError::Message(format!("missing unit in duration {input:?}")))?;
        if num_end == 0 {
            return Err(EvalError::Message(format!("invalid duration {input:?}")));
        }
        let num_str = &rest[..num_end];
        let after_num = &rest[num_end..];
        let unit_end = after_num
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(after_num.len());
        let unit = &after_num[..unit_end];
        let mult_nanos: u128 = match unit {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60 * 1_000_000_000,
            "h" => 3_600 * 1_000_000_000,
            _ => {
                return Err(EvalError::Message(format!(
                    "unknown unit {unit:?} in duration {input:?}"
                )));
            }
        };
        let nanos = parse_scaled_decimal(num_str, mult_nanos)
            .ok_or_else(|| EvalError::Message(format!("invalid duration {input:?}")))?;
        total_nanos = total_nanos
            .checked_add(nanos)
            .ok_or_else(|| EvalError::Message(format!("duration overflow {input:?}")))?;
        parsed_any = true;
        rest = &after_num[unit_end..];
    }

    if !parsed_any {
        return Err(EvalError::Message(format!("invalid duration {input:?}")));
    }
    let secs = u64::try_from(total_nanos / 1_000_000_000)
        .map_err(|_| EvalError::Message(format!("duration overflow {input:?}")))?;
    let subsec_nanos = (total_nanos % 1_000_000_000) as u32;
    Ok(Duration::new(secs, subsec_nanos))
}

fn parse_scaled_decimal(raw: &str, mult_nanos: u128) -> Option<u128> {
    if raw == "." {
        return None;
    }
    let (int_part, frac_part) = match raw.split_once('.') {
        Some((a, b)) => {
            if b.contains('.') {
                return None;
            }
            (a, b)
        }
        None => (raw, ""),
    };
    let int_val: u128 = if int_part.is_empty() {
        0
    } else {
        int_part.parse().ok()?
    };
    let mut total = int_val.checked_mul(mult_nanos)?;
    if !frac_part.is_empty() {
        let mut frac_num: u128 = 0;
        let mut scale: u128 = 1;
        for b in frac_part.bytes() {
            if !b.is_ascii_digit() {
                return None;
            }
            if let Some(next_scale) = scale.checked_mul(10) {
                frac_num = frac_num * 10 + u128::from(b - b'0');
                scale = next_scale;
            }
        }
        total = total.checked_add(frac_num.checked_mul(mult_nanos)? / scale)?;
    }
    Some(total)
}

/// Removes stale `forge-eval-*` scratch parents inside `tmp_root`.
///
/// Mirrors Go `cleanCommand` + `probe`: never creates lock files during probing, applies a
/// startup `grace` period measured from `owner.lock` mtime (or the parent directory's mtime
/// when no lock file exists yet), and holds the exclusive flock while removing the directory.
pub(crate) fn clean_in_dir(
    tmp_root: &Path,
    dry_run: bool,
    now: Timestamp,
    grace: Duration,
    out: &mut dyn Write,
) -> Result<(), EvalError> {
    let Ok(entries) = std::fs::read_dir(tmp_root) else {
        return Ok(());
    };
    let mut errs = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with(SCRATCH_PREFIX) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_dir() {
            continue;
        }
        let owner_path = path.join(OWNER_FILE);
        match probe_scratch(&owner_path, &meta, now) {
            Probe::InUse => {
                let _ = writeln!(out, "in use: {}", path.display());
            }
            Probe::Error(e) => {
                errs.push(e);
            }
            Probe::Idle { file, age } => {
                if age < grace {
                    // Within startup grace period; leave untouched without modifying mtime.
                } else if dry_run {
                    let _ = writeln!(out, "would remove: {}", path.display());
                } else {
                    let _ = writeln!(out, "removed: {}", path.display());
                    if let Err(e) = std::fs::remove_dir_all(&path) {
                        errs.push(format!("{}: {e}", path.display()));
                    }
                }
                if let Some(f) = file {
                    let _ = flock_unlock(&f);
                }
            }
        }
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(EvalError::Message(errs.join("\n")))
    }
}

enum Probe {
    InUse,
    Error(String),
    Idle {
        file: Option<std::fs::File>,
        age: Duration,
    },
}

fn probe_scratch(owner_path: &Path, parent_meta: &std::fs::Metadata, now: Timestamp) -> Probe {
    let file = match File::open(owner_path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let age = mod_age(parent_meta, now);
            return Probe::Idle { file: None, age };
        }
        Err(e) => {
            return Probe::Error(format!("{}: {e}", owner_path.display()));
        }
    };
    match flock_exclusive(&file, true) {
        Ok(false) => Probe::InUse,
        Ok(true) => {
            let age = file
                .metadata()
                .map(|m| mod_age(&m, now))
                .unwrap_or(Duration::ZERO);
            Probe::Idle {
                file: Some(file),
                age,
            }
        }
        Err(e) => Probe::Error(e.to_string()),
    }
}

fn mod_age(meta: &std::fs::Metadata, now: Timestamp) -> Duration {
    let Ok(modified) = meta.modified() else {
        return Duration::ZERO;
    };
    let Ok(ts) = Timestamp::try_from(modified) else {
        return Duration::ZERO;
    };
    let diff: SignedDuration = now.duration_since(ts);
    if diff.is_negative() {
        Duration::ZERO
    } else {
        Duration::try_from(diff).unwrap_or(Duration::ZERO)
    }
}

pub(crate) fn clean_command(args: &[String], out: &mut dyn Write) -> Result<(), EvalError> {
    let mut dry_run = false;
    for arg in args {
        if arg == "--dry-run" || arg == "-dry-run" {
            dry_run = true;
        } else {
            return Err(EvalError::Message(format!("unknown flag {arg}")));
        }
    }
    clean_in_dir(&std::env::temp_dir(), dry_run, now_utc(), CLEAN_GRACE, out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::acquire_lock;

    #[test]
    fn parse_run_args_supports_equals_and_trial_deadline() {
        let args: Vec<String> = [
            "--all",
            "--trials=1",
            "--mode=model",
            "--hook=echo ok",
            "--state=/tmp/s",
            "--harness=/bin/swd",
            "--surface=mcp",
            "-trial-deadline=2m30s",
            "--print-dir",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let parsed = parse_run_args(&args, PathBuf::from("/default")).expect("parse");
        assert!(parsed.all);
        assert!(parsed.print_dir);
        assert_eq!(parsed.trials, 1);
        assert_eq!(parsed.mode, "model");
        assert_eq!(parsed.hook, "echo ok");
        assert_eq!(parsed.state, PathBuf::from("/tmp/s"));
        assert_eq!(parsed.binary, "/bin/swd");
        assert_eq!(parsed.surface, "mcp");
        assert_eq!(parsed.deadline, Duration::from_secs(150));
    }

    #[test]
    fn parse_go_duration_cases() {
        assert_eq!(parse_go_duration("0").expect("0"), Duration::ZERO);
        assert_eq!(
            parse_go_duration("10m").expect("10m"),
            Duration::from_secs(600)
        );
        assert_eq!(
            parse_go_duration("1m30s").expect("1m30s"),
            Duration::from_secs(90)
        );
        assert_eq!(
            parse_go_duration("250ms").expect("250ms"),
            Duration::from_millis(250)
        );
        assert_eq!(
            parse_go_duration("1.5s").expect("1.5s"),
            Duration::from_millis(1500)
        );
        assert!(parse_go_duration("-1s").is_err());
        assert!(parse_go_duration("5x").is_err());
        assert!(parse_go_duration("").is_err());
    }

    #[test]
    fn clean_respects_startup_grace_and_live_lock() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let now = now_utc();

        // 1. Unlocked dir without owner.lock inside grace period stays untouched (no lock created).
        let fresh = tmp.path().join("forge-eval-1-fresh");
        std::fs::create_dir(&fresh).expect("mkdir fresh");
        let mut out = Vec::new();
        clean_in_dir(tmp.path(), false, now, Duration::from_secs(60), &mut out).expect("clean 1");
        assert!(fresh.exists());
        assert!(!fresh.join(OWNER_FILE).exists());

        // 2. Same dir once past grace period (simulated via future `now`) is removed.
        let future = now + SignedDuration::from_secs(120);
        out.clear();
        clean_in_dir(tmp.path(), true, future, Duration::from_secs(60), &mut out)
            .expect("clean dry");
        let dry_text = String::from_utf8(out.clone()).expect("utf8");
        assert!(dry_text.contains("would remove:"));
        assert!(fresh.exists());
        assert!(!fresh.join(OWNER_FILE).exists());

        // 3. Locked dir stays untouched even when past grace period.
        let locked = tmp.path().join("forge-eval-2-locked");
        std::fs::create_dir(&locked).expect("mkdir locked");
        let guard = acquire_lock(&locked.join(OWNER_FILE)).expect("lock");
        out.clear();
        clean_in_dir(tmp.path(), false, future, Duration::from_secs(60), &mut out)
            .expect("clean 2");
        let text = String::from_utf8(out).expect("utf8");
        assert!(text.contains("in use:"));
        assert!(locked.exists());
        assert!(!fresh.exists(), "expired unlocked dir should be removed");
        drop(guard);

        // 4. Previously locked dir is removed once unlocked and past grace.
        let mut out3 = Vec::new();
        clean_in_dir(
            tmp.path(),
            false,
            future,
            Duration::from_secs(60),
            &mut out3,
        )
        .expect("clean 3");
        assert!(!locked.exists());
    }
}
