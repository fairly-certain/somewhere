//! Optional file-backed state persistence for `sw-reference-provider`.
//!
//! When `configuration.state_dir` or `SW_REFERENCE_STATE_DIR` is set, every mutation is written
//! atomically to `<state_dir>/<instance>.json` so machines, tombstones, and attempt receipts
//! survive real OS process kill and restart inside `sw-conform`.

#![allow(
    clippy::disallowed_methods,
    reason = "reference test binary persists synthetic state to an explicit state directory"
)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use sw_bundle::role::{Role, Sealed};
use sw_compute::{AllocationReceipt, InstanceId, Resource};
use sw_kernel_types::Observation;

pub(crate) fn sha256_hex(text: &str) -> String {
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub(crate) fn obs(id: &InstanceId, native: Value) -> Observation {
    Observation {
        provider: id.to_string(),
        native,
    }
}

pub(crate) fn role() -> Role {
    Role {
        bundle: "sw-kind-reference".into(),
        version: "0.1.0".into(),
        publisher: "somewhere".into(),
        platforms: vec!["any".into()],
        narrowing: Default::default(),
        sockets: Vec::new(),
        ready: Vec::new(),
        economics: true,
        file_transfer: false,
        tty_attach: false,
        sealed: Sealed {
            pointers: Vec::new(),
            pattern: ".".into(),
        },
        in_flight: 16,
        resources: Default::default(),
        destinations: Vec::new(),
    }
}

#[derive(Default, Serialize, Deserialize)]
pub(crate) struct State {
    pub(crate) seq: u64,
    pub(crate) generation: u64,
    pub(crate) machines: BTreeMap<String, Resource>,
    pub(crate) attempts: BTreeMap<String, (String, AllocationReceipt)>,
    pub(crate) tombstones: BTreeMap<String, Resource>,
}

fn sanitize_instance_id(instance_id: &str) -> String {
    instance_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

pub(crate) fn state_file_path(state_dir: &Path, instance_id: &str) -> PathBuf {
    state_dir.join(format!("{}.json", sanitize_instance_id(instance_id)))
}

pub(crate) fn load_state(path: &Path) -> Result<State, String> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|e| format!("parse state file {}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(State::default()),
        Err(e) => Err(format!("read state file {}: {e}", path.display())),
    }
}

pub(crate) fn save_state(path: &Path, state: &State) -> Result<(), String> {
    let dir = path
        .parent()
        .ok_or_else(|| format!("state file {} has no parent directory", path.display()))?;
    std::fs::create_dir_all(dir).map_err(|e| format!("create state dir {}: {e}", dir.display()))?;
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|e| format!("serialize state file {}: {e}", path.display()))?;
    let tmp = dir.join(format!(
        ".{}.{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("state"),
        std::process::id()
    ));
    std::fs::write(&tmp, &bytes).map_err(|e| format!("write temp state {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("rename {} -> {}: {e}", tmp.display(), path.display())
    })
}

pub(crate) fn resolve_state_dir(config_dir: Option<&str>) -> Option<PathBuf> {
    config_dir
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var("SW_REFERENCE_STATE_DIR")
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        })
}

pub(crate) fn open_state(
    instance_id: &str,
    state_dir: Option<&Path>,
) -> Result<(Arc<Mutex<State>>, Option<PathBuf>), String> {
    if let Some(dir) = state_dir {
        let path = state_file_path(dir, instance_id);
        let initial = load_state(&path)?;
        return Ok((Arc::new(Mutex::new(initial)), Some(path)));
    }
    static STATES: OnceLock<Mutex<BTreeMap<String, Arc<Mutex<State>>>>> = OnceLock::new();
    let map = STATES.get_or_init(Default::default);
    let mut guard = map.lock().unwrap_or_else(PoisonError::into_inner);
    Ok((
        guard.entry(instance_id.to_owned()).or_default().clone(),
        None,
    ))
}
