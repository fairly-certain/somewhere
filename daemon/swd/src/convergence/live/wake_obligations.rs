//! Durable wake obligations for sleeping VM sweeps (`<state_dir>/wake-obligations.json`).
//!
//! Before dispatching `machine.start.v1`, a tentative record (`confirmed_woke: false`,
//! `start_op_key`) is persisted atomically with mode `0600`. Once `machine.start.v1` settles:
//! - `Succeeded` with `changed: true` upgrades the record to `confirmed_woke: true`.
//! - `Succeeded` with `changed: false` or definitive `Failed` removes the record.
//! - Ambiguous interruption/timeout leaves `confirmed_woke: false` + `start_op_key` on disk
//!   so `halt_run`, timeout cleanup, or startup `recover()` checks the start Operation
//!   outcome and stops the VM iff it actually transitioned.
//!
//! Reads use `O_NOFOLLOW` + regular-file check + a 4 MiB ceiling on Unix.

use std::collections::BTreeMap;
use std::io::Read as _;
#[cfg(unix)]
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_kernel::EffectFuture;

use super::{LiveConvergenceExecutor, Route};
use crate::convergence::StepContext;
use crate::convergence::sleeping_sweep::{
    SandboxPowerState, classify_sandbox_power, parse_wake_changed, parse_wake_identity,
    row_launch_identity,
};

/// File name inside `state_dir`.
pub const FILE_NAME: &str = "wake-obligations.json";

/// Maximum accepted size when reading `wake-obligations.json` (4 MiB).
const MAX_OBLIGATIONS_BYTES: u64 = 4 * 1024 * 1024;

/// One persisted obligation to re-sleep a VM that this sweep woke (or attempted to wake).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WakeObligation {
    pub run: String,
    pub sandbox: String,
    pub machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// `None` for local route, `Some(daemon_id)` for a peer route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_peer: Option<String>,
    /// Parent Operation ID under which `machine.start.v1` was submitted (for child-scope lookup).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_operation: Option<String>,
    pub start_op_key: String,
    pub confirmed_woke: bool,
    /// Resource generation recorded when `machine.start.v1` woke this VM.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub woken_generation: Option<u64>,
    /// Optional guest boot ID recorded when `machine.start.v1` woke this VM.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub woken_boot_id: Option<String>,
    /// Persisted caller context so reconciliation dispatches as the original caller.
    #[serde(default)]
    pub caller: Value,
    pub recorded_at: Timestamp,
}

impl WakeObligation {
    pub(crate) fn storage_key(&self) -> String {
        obligation_key(&self.run, self.instance.as_deref(), &self.machine)
    }

    pub(crate) fn route(&self) -> Route {
        match &self.route_peer {
            Some(daemon) => Route::Peer {
                daemon: daemon.clone(),
            },
            None => Route::Local,
        }
    }
}

pub(crate) fn obligation_key(run: &str, instance: Option<&str>, machine: &str) -> String {
    format!(
        "{run}/{}/{}",
        instance.unwrap_or("").to_ascii_lowercase(),
        machine.to_ascii_lowercase()
    )
}

/// Outcome of consulting a persisted `start_op_key` for an ambiguous wake obligation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartOpOutcome {
    /// The start Operation settled with `changed: true` -> re-sleep iff launch identity matches.
    Changed {
        woken_generation: Option<u64>,
        woken_boot_id: Option<String>,
    },
    /// The start Operation never changed state (not admitted, failed, cancelled, or `changed: false`).
    DidNotChange,
    /// Still running, or the underlying store/peer could not verify `changed`.
    Unknown(String),
}

/// Optional lookup seam for exact `machine.start.v1` Operation outcome inspection.
pub trait WakeOperationLookup: Send + Sync + std::fmt::Debug {
    fn lookup_start<'a>(
        &'a self,
        ctx: &'a StepContext,
        route: &'a Route,
        start_op_key: &'a str,
    ) -> EffectFuture<'a, StartOpOutcome>;
}

/// Store for [`WakeObligation`] entries (in-memory when `path` is `None`).
#[derive(Debug, Default)]
pub struct WakeObligations {
    path: Option<PathBuf>,
    entries: Mutex<BTreeMap<String, WakeObligation>>,
}

impl WakeObligations {
    /// Opens or initializes `<dir>/wake-obligations.json` using bounded `O_NOFOLLOW` read.
    pub fn durable(dir: &Path) -> Result<Self, String> {
        let path = dir.join(FILE_NAME);
        let entries = read_obligations_file(&path)?;
        Ok(Self {
            path: Some(path),
            entries: Mutex::new(entries),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, WakeObligation>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn persist(&self, entries: &BTreeMap<String, WakeObligation>) -> Result<(), String> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let bytes = serde_json::to_vec_pretty(entries).map_err(|e| e.to_string())?;
        write_private_atomic(path, &bytes)
    }

    /// Persists a wake obligation durably (or updates an existing one for the same target).
    pub fn record(&self, ob: WakeObligation) -> Result<(), String> {
        let mut entries = self.lock();
        entries.insert(ob.storage_key(), ob);
        self.persist(&entries)
    }

    /// Marks an existing obligation as `confirmed_woke = true` with its launch identity.
    pub fn mark_confirmed(
        &self,
        ob: &WakeObligation,
        woken_generation: Option<u64>,
        woken_boot_id: Option<String>,
    ) -> Result<(), String> {
        let mut confirmed = ob.clone();
        confirmed.confirmed_woke = true;
        if woken_generation.is_some() {
            confirmed.woken_generation = woken_generation;
        }
        if woken_boot_id.is_some() {
            confirmed.woken_boot_id = woken_boot_id;
        }
        self.record(confirmed)
    }

    /// Removes an obligation once settled (already running, failed before wake, or re-slept).
    pub fn remove(&self, run: &str, instance: Option<&str>, machine: &str) -> Result<(), String> {
        let mut entries = self.lock();
        if entries
            .remove(&obligation_key(run, instance, machine))
            .is_some()
        {
            self.persist(&entries)?;
        }
        Ok(())
    }

    /// Lists all persisted obligations, optionally filtered to a single run ID.
    pub fn list(&self, run_filter: Option<&str>) -> Vec<WakeObligation> {
        self.lock()
            .values()
            .filter(|ob| run_filter.is_none_or(|run| ob.run == run))
            .cloned()
            .collect()
    }
}

fn read_obligations_file(path: &Path) -> Result<BTreeMap<String, WakeObligation>, String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[allow(
        clippy::disallowed_methods,
        reason = "bounded O_NOFOLLOW read of convergence wake-obligations.json"
    )]
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let meta = file
        .metadata()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "{}: wake obligations path must be a regular file",
            path.display()
        ));
    }
    if meta.len() > MAX_OBLIGATIONS_BYTES {
        return Err(format!(
            "{}: wake obligations file exceeds {MAX_OBLIGATIONS_BYTES} bytes",
            path.display()
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_OBLIGATIONS_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if (bytes.len() as u64) > MAX_OBLIGATIONS_BYTES {
        return Err(format!(
            "{}: wake obligations file exceeds {MAX_OBLIGATIONS_BYTES} bytes",
            path.display()
        ));
    }
    serde_json::from_slice(&bytes).map_err(|e| format!("{} does not read: {e}", path.display()))
}

#[cfg(unix)]
fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    let tmp = path.with_file_name(format!(
        ".{}.tmp.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(FILE_NAME),
        std::process::id()
    ));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW);
    #[allow(
        clippy::disallowed_methods,
        reason = "atomic 0600 O_NOFOLLOW temp write for convergence wake-obligations.json"
    )]
    let mut file = opts
        .open(&tmp)
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    file.write_all(bytes)
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    file.sync_all()
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    drop(file);
    sw_store::durable::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(not(unix))]
fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    sw_store::durable::replace(path, bytes).map_err(|e| format!("{}: {e}", path.display()))
}

/// Returns `true` when a `machine.stop.v1` error indicates the VM is already stopped or gone.
pub(super) fn stop_is_already_settled(reason: &str, message: &str) -> bool {
    let msg = message.to_ascii_lowercase();
    reason.contains("NOT_FOUND")
        || msg.contains("already stopped")
        || msg.contains("not found")
        || msg.contains("no machine named")
}

impl LiveConvergenceExecutor {
    async fn lookup_start_outcome(
        &self,
        ctx: &StepContext,
        ob: &WakeObligation,
        route: &Route,
    ) -> StartOpOutcome {
        let injected = self
            .wake_lookup
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(lookup) = injected {
            return lookup.lookup_start(ctx, route, &ob.start_op_key).await;
        }
        let ops = match self.dispatch.view_rows("operations", &ctx.context).await {
            Ok(rows) => rows,
            Err(e) => return StartOpOutcome::Unknown(e),
        };
        let matched = ops.iter().find(|r| {
            r.get("key").and_then(Value::as_str) == Some(ob.start_op_key.as_str())
                && r.get("capability").and_then(Value::as_str) == Some(sw_names::MACHINE_START_V1)
        });
        let Some(row) = matched else {
            return StartOpOutcome::Unknown(format!(
                "start_op_key {} not visible in operations View",
                ob.start_op_key
            ));
        };
        let state = row
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        match state.as_str() {
            "failed" | "cancelled" => StartOpOutcome::DidNotChange,
            "succeeded" => {
                if row.pointer("/output/machine/changed").is_some()
                    || row.pointer("/output/changed").is_some()
                    || row.pointer("/result/output/machine/changed").is_some()
                    || row.pointer("/result/output/changed").is_some()
                {
                    let val = row.get("output").or_else(|| row.pointer("/result/output"));
                    if val.is_some_and(parse_wake_changed) {
                        let (woken_generation, woken_boot_id) =
                            val.map_or((None, None), parse_wake_identity);
                        StartOpOutcome::Changed {
                            woken_generation,
                            woken_boot_id,
                        }
                    } else {
                        StartOpOutcome::DidNotChange
                    }
                } else {
                    // Check if VM is already stopped; otherwise refuse a blind stop.
                    if let Ok(Some(m)) = self
                        .find_sandbox_row_exact(ctx, ob.instance.as_deref(), &ob.machine)
                        .await
                        && classify_sandbox_power(&m) == SandboxPowerState::Sleeping
                    {
                        return StartOpOutcome::DidNotChange;
                    }
                    StartOpOutcome::Unknown(
                        "start succeeded but operations View omits output.machine.changed".into(),
                    )
                }
            }
            other => StartOpOutcome::Unknown(format!("start operation still in state '{other}'")),
        }
    }

    async fn dispatch_resleep_for_obligation(
        &self,
        ctx: &StepContext,
        ob: &WakeObligation,
        route: &Route,
    ) -> Result<(), String> {
        let mut args = json!({"machine": ob.machine});
        if let Some(instance) = &ob.instance {
            args["instance"] = json!(instance);
        }
        let key = format!("resleep-{}", ob.start_op_key);
        let key = if key.len() > 128 {
            key[..128].to_owned()
        } else {
            key
        };
        match self
            .dispatch
            .dispatch(ctx, route, sw_names::MACHINE_STOP_V1, args, key)
            .await
        {
            super::Dispatched::Succeeded { .. } => Ok(()),
            super::Dispatched::Failed { reason, message }
                if stop_is_already_settled(&reason, &message) =>
            {
                Ok(())
            }
            other => Err(format!("{other:?}")),
        }
    }

    /// Reconciles persisted wake obligations outside any cancelled parent future.
    /// When `run_filter` is `Some(run)`, only obligations for that run are processed.
    pub(super) async fn reconcile_wake_obligations_step(&self, run_filter: Option<&str>) -> Value {
        let mut actions = Vec::new();
        for ob in self.wake_obligations.list(run_filter) {
            let Some(dispatch_ctx) = StepContext::replayed(&ob.caller, "reconcile_wake") else {
                actions.push(
                    json!({"run": ob.run, "machine": ob.machine, "action": "kept_missing_caller"}),
                );
                continue;
            };
            // Restore original child-operation scope for `lookup_start`, while keeping
            // `dispatch_ctx.parent = None` so `machine.stop.v1` succeeds even after the
            // parent run Operation settled or crashed.
            let mut lookup_ctx = dispatch_ctx.clone();
            lookup_ctx.parent = ob
                .parent_operation
                .as_deref()
                .and_then(|s| s.parse::<sw_kernel::OperationId>().ok());
            let route = ob.route();
            let (woken_gen, woken_boot) = if ob.confirmed_woke {
                (ob.woken_generation, ob.woken_boot_id.clone())
            } else {
                match self.lookup_start_outcome(&lookup_ctx, &ob, &route).await {
                    StartOpOutcome::Changed {
                        woken_generation,
                        woken_boot_id,
                    } => {
                        let g = woken_generation.or(ob.woken_generation);
                        let b = woken_boot_id.or_else(|| ob.woken_boot_id.clone());
                        if let Err(e) = self.wake_obligations.mark_confirmed(&ob, g, b.clone()) {
                            tracing::warn!(%e, machine = %ob.machine, "wake obligation confirm failed");
                        }
                        (g, b)
                    }
                    StartOpOutcome::DidNotChange => {
                        let _ = self.wake_obligations.remove(
                            &ob.run,
                            ob.instance.as_deref(),
                            &ob.machine,
                        );
                        actions.push(json!({"run": ob.run, "machine": ob.machine, "action": "cleared_did_not_change"}));
                        continue;
                    }
                    StartOpOutcome::Unknown(why) => {
                        tracing::warn!(run = %ob.run, machine = %ob.machine, %why, "wake obligation unresolved; keeping");
                        actions.push(json!({"run": ob.run, "machine": ob.machine, "action": "kept_unknown", "detail": why}));
                        continue;
                    }
                }
            };
            // P0 #3: verify live launch identity before dispatching `machine.stop.v1`.
            let row = match self
                .find_sandbox_row_exact(&dispatch_ctx, ob.instance.as_deref(), &ob.machine)
                .await
            {
                Ok(Some(r)) => r,
                Ok(None) => {
                    let _ =
                        self.wake_obligations
                            .remove(&ob.run, ob.instance.as_deref(), &ob.machine);
                    actions.push(
                        json!({"run": ob.run, "machine": ob.machine, "action": "cleared_absent"}),
                    );
                    continue;
                }
                Err(why) => {
                    tracing::warn!(run = %ob.run, machine = %ob.machine, %why, "machines View unreadable; refusing blind stop");
                    actions.push(json!({"run": ob.run, "machine": ob.machine, "action": "kept_view_unreadable", "detail": why}));
                    continue;
                }
            };
            if classify_sandbox_power(&row) == SandboxPowerState::Sleeping {
                let _ = self
                    .wake_obligations
                    .remove(&ob.run, ob.instance.as_deref(), &ob.machine);
                actions.push(json!({"run": ob.run, "machine": ob.machine, "action": "cleared_already_stopped"}));
                continue;
            }
            let (live_gen, live_boot) = row_launch_identity(&row);
            let Some(expected_gen) = woken_gen else {
                tracing::warn!(run = %ob.run, machine = %ob.machine, "woken_generation missing; refusing blind stop");
                actions.push(json!({"run": ob.run, "machine": ob.machine, "action": "kept_missing_woken_generation"}));
                continue;
            };
            let Some(current_gen) = live_gen else {
                tracing::warn!(run = %ob.run, machine = %ob.machine, "live generation missing; refusing blind stop");
                actions.push(json!({"run": ob.run, "machine": ob.machine, "action": "kept_missing_live_generation"}));
                continue;
            };
            if current_gen != expected_gen {
                tracing::info!(run = %ob.run, machine = %ob.machine, expected_gen, current_gen, "launch generation advanced after sweep wake; clearing stale obligation without stopping");
                let _ = self
                    .wake_obligations
                    .remove(&ob.run, ob.instance.as_deref(), &ob.machine);
                actions.push(json!({"run": ob.run, "machine": ob.machine, "action": "cleared_generation_changed", "woken_generation": expected_gen, "live_generation": current_gen}));
                continue;
            }
            if let (Some(wb), Some(lb)) = (woken_boot.as_deref(), live_boot.as_deref())
                && wb != lb
            {
                tracing::info!(run = %ob.run, machine = %ob.machine, woken_boot_id = wb, live_boot_id = lb, "boot_id changed after sweep wake; clearing stale obligation without stopping");
                let _ = self
                    .wake_obligations
                    .remove(&ob.run, ob.instance.as_deref(), &ob.machine);
                actions.push(json!({"run": ob.run, "machine": ob.machine, "action": "cleared_boot_id_changed", "woken_boot_id": wb, "live_boot_id": lb}));
                continue;
            }
            match self
                .dispatch_resleep_for_obligation(&dispatch_ctx, &ob, &route)
                .await
            {
                Ok(()) => {
                    if let Err(e) =
                        self.wake_obligations
                            .remove(&ob.run, ob.instance.as_deref(), &ob.machine)
                    {
                        tracing::warn!(%e, machine = %ob.machine, "wake obligation remove failed");
                    }
                    actions.push(json!({"run": ob.run, "machine": ob.machine, "route": route.as_json(), "action": "stopped"}));
                }
                Err(why) => {
                    tracing::warn!(run = %ob.run, machine = %ob.machine, %why, "re-sleep failed during reconciliation; keeping obligation");
                    actions.push(json!({"run": ob.run, "machine": ob.machine, "route": route.as_json(), "action": "stop_failed", "detail": why}));
                }
            }
        }
        Value::Array(actions)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(run: &str, machine: &str) -> WakeObligation {
        WakeObligation {
            run: run.into(),
            sandbox: machine.into(),
            machine: machine.into(),
            instance: Some("fc".into()),
            owner: None,
            route_peer: None,
            parent_operation: None,
            start_op_key: format!("wake-{run}-{machine}"),
            confirmed_woke: false,
            woken_generation: None,
            woken_boot_id: None,
            caller: crate::convergence::context::test_context().persisted(),
            recorded_at: super::super::fakes::t0(),
        }
    }

    #[test]
    fn durable_store_writes_0600_and_persists_across_reload() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = WakeObligations::durable(dir.path()).expect("store");
        let ob = sample("op_1", "fc/sb-1");
        store.record(ob.clone()).expect("record");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(dir.path().join(FILE_NAME))
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "wake-obligations.json must be mode 0600");
        }
        store
            .mark_confirmed(&ob, Some(5), Some("boot-1".into()))
            .expect("confirm");
        let reloaded = WakeObligations::durable(dir.path()).expect("reload");
        let list = reloaded.list(Some("op_1"));
        assert_eq!(list.len(), 1);
        assert!(list[0].confirmed_woke);
        assert_eq!(list[0].woken_generation, Some(5));
        assert_eq!(list[0].woken_boot_id.as_deref(), Some("boot-1"));
        reloaded.remove("op_1", Some("fc"), "fc/sb-1").expect("rm");
        assert!(
            WakeObligations::durable(dir.path())
                .expect("reload")
                .list(None)
                .is_empty()
        );
    }

    #[cfg(unix)]
    #[test]
    fn durable_store_refuses_symlinks_and_oversized_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("other.json");
        std::fs::write(&target, b"{}").expect("write");
        std::os::unix::fs::symlink(&target, dir.path().join(FILE_NAME)).expect("symlink");
        assert!(WakeObligations::durable(dir.path()).is_err());
        let big_dir = tempfile::tempdir().expect("tempdir");
        let f = std::fs::File::create(big_dir.path().join(FILE_NAME)).expect("create");
        f.set_len(MAX_OBLIGATIONS_BYTES + 1).expect("len");
        assert!(WakeObligations::durable(big_dir.path()).is_err());
    }
}
