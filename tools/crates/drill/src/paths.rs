//! Filesystem path layout and atomic snapshot/evidence persistence for `boundary-drill`.

use std::fs;
use std::path::{Path, PathBuf};

use sw_tools_core::atomic::{ensure_dir, write_atomic};

use crate::DrillError;
use crate::launchd::read_launchd;
use crate::report::evidence;
use crate::types::{Case, Launchd, Observation, Row, Snapshot, compact_stamp};

/// Callback reading `launchd` state for a home directory; tests inject fakes.
pub type LaunchdReader = fn(&Path) -> Result<Option<Launchd>, DrillError>;

/// Where the drill finds the daemon socket and stores snapshots and evidence.
#[derive(Clone)]
pub struct Paths {
    /// Home directory containing `.local/state/somewhere`.
    pub home: PathBuf,
    /// Daemon state directory (`<home>/.local/state/somewhere`).
    pub state: PathBuf,
    /// Daemon Unix socket path (`<state>/sw-api.sock`).
    pub socket: PathBuf,
    /// Drill artifact directory (`<state>/drill`).
    pub drill: PathBuf,
    /// Optional launchd reader (`None` skips launchd inspection).
    pub launchd: Option<LaunchdReader>,
}

impl std::fmt::Debug for Paths {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Paths")
            .field("home", &self.home)
            .field("state", &self.state)
            .field("socket", &self.socket)
            .field("drill", &self.drill)
            .field("has_launchd", &self.launchd.is_some())
            .finish()
    }
}

impl Paths {
    /// Computes standard paths under `home`.
    pub fn of(home: impl Into<PathBuf>) -> Self {
        let home = home.into();
        let state = home.join(".local").join("state").join("somewhere");
        let socket = state.join("sw-api.sock");
        let drill = state.join("drill");
        Self {
            home,
            state,
            socket,
            drill,
            launchd: Some(read_launchd),
        }
    }

    /// Reads launchd state via the configured reader, or returns `Ok(None)`.
    pub fn launchd(&self) -> Result<Option<Launchd>, DrillError> {
        match self.launchd {
            Some(reader) => reader(&self.home),
            None => Ok(None),
        }
    }

    /// Path where the `before` half stores its snapshot for `case`.
    pub fn snapshot_file(&self, case: Case) -> PathBuf {
        self.drill
            .join(format!("service-boundary-{}.json", case.as_str()))
    }

    /// Saves `snapshot` atomically for the `after` half.
    pub fn save(&self, snapshot: &Snapshot) -> Result<(), DrillError> {
        ensure_dir(&self.drill, 0o700)?;
        let data = serde_json::to_vec_pretty(snapshot)
            .map_err(|e| DrillError::Message(format!("marshal snapshot: {e}")))?;
        write_atomic(&self.snapshot_file(snapshot.case), &data, 0o600, 0o700)?;
        Ok(())
    }

    /// Loads the saved `before` snapshot for `case`.
    pub fn load(&self, case: Case) -> Result<Snapshot, DrillError> {
        let path = self.snapshot_file(case);
        let data = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(DrillError::Message(format!(
                    "no before snapshot for {case} at {}: run the before half first",
                    path.display()
                )));
            }
            Err(e) => {
                return Err(DrillError::Message(format!("{}: {e}", path.display())));
            }
        };
        serde_json::from_slice::<Snapshot>(&data)
            .map_err(|e| DrillError::Message(format!("{}: {e}", path.display())))
    }

    /// Writes both JSON observation and Markdown evidence files and returns the `.md` path.
    pub fn write_evidence(&self, obs: &Observation, rows: &[Row]) -> Result<PathBuf, DrillError> {
        ensure_dir(&self.drill, 0o700)?;
        let stem = format!(
            "service-boundary-{}-{}",
            obs.before.case.as_str(),
            compact_stamp(obs.after.taken)
        );
        let md_path = self.drill.join(format!("{stem}.md"));
        let json_path = self.drill.join(format!("{stem}.json"));
        if let Ok(raw) = serde_json::to_vec_pretty(obs) {
            write_atomic(&json_path, &raw, 0o600, 0o700)?;
        }
        let body = evidence(obs, rows);
        write_atomic(&md_path, body.as_bytes(), 0o600, 0o700)?;
        Ok(md_path)
    }
}
