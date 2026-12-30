//! Durable snapshot persistence and invalidation helpers for [`crate::freshness::MachineActivityStore`].

use std::collections::BTreeMap;
use std::path::Path;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Serialize, Deserialize)]
pub(super) struct PersistedMachineActivity {
    #[serde(default)]
    pub(super) last_activity_at: BTreeMap<String, Timestamp>,
    #[serde(default)]
    pub(super) clean_shutdown: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) defer_from: Option<Timestamp>,
}

pub(super) struct LoadedActivity {
    pub(super) entries: BTreeMap<(String, String), Timestamp>,
    pub(super) clean_shutdown: bool,
    pub(super) defer_from: Option<Timestamp>,
}

pub(super) fn load_persisted_activity(path: &Path) -> Result<Option<LoadedActivity>, String> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("read {}: {err}", path.display())),
    };
    let parsed: PersistedMachineActivity = serde_json::from_slice(&bytes)
        .map_err(|err| format!("decode {}: {err}", path.display()))?;
    let mut entries = BTreeMap::new();
    for (k, ts) in parsed.last_activity_at {
        if let Some((inst, bare)) = k.split_once('/')
            && !inst.is_empty()
            && !bare.is_empty()
        {
            entries.insert((inst.to_owned(), bare.to_owned()), ts);
        }
    }
    Ok(Some(LoadedActivity {
        entries,
        clean_shutdown: parsed.clean_shutdown,
        defer_from: parsed.defer_from,
    }))
}

pub(super) fn write_snapshot(
    path: &Path,
    snapshot: &PersistedMachineActivity,
) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("mkdir: {e}"))?;
    }
    let bytes = serde_json::to_vec(snapshot).map_err(|e| format!("encode: {e}"))?;
    sw_store::durable::replace(path, &bytes).map_err(|e| format!("replace: {e}"))
}

#[allow(
    clippy::disallowed_methods,
    reason = "POSIX fallback truncates stale snapshot inside a read-only dir after sw_store::durable::replace and remove_file fail"
)]
pub(super) fn invalidate_snapshot(path: &Path) {
    let Err(rm_err) = std::fs::remove_file(path) else {
        return;
    };
    if rm_err.kind() == std::io::ErrorKind::NotFound {
        return;
    }
    match std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)
    {
        Ok(file) => {
            // ast-grep-ignore: no-silent-persistence-drop -- debt(durable): best-effort sync during fallback truncation of stale snapshot
            let _ = file.sync_all();
        }
        Err(trunc_err) => {
            #[cfg(unix)]
            if trunc_err.kind() == std::io::ErrorKind::PermissionDenied {
                use std::os::unix::fs::PermissionsExt as _;
                let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
                match std::fs::OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(path)
                {
                    Ok(file) => {
                        // ast-grep-ignore: no-silent-persistence-drop -- debt(durable): best-effort sync during chmod-retry truncation of stale snapshot
                        let _ = file.sync_all();
                        return;
                    }
                    Err(retry_err) => {
                        tracing::warn!(
                            path = %path.display(),
                            remove_error = %rm_err,
                            truncate_error = %trunc_err,
                            retry_error = %retry_err,
                            "failed to invalidate stale machine-activity.json after chmod 0600"
                        );
                        return;
                    }
                }
            }
            tracing::warn!(path = %path.display(), remove_error = %rm_err, truncate_error = %trunc_err, "failed to invalidate stale machine-activity.json");
        }
    }
}
