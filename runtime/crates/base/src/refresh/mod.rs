//! Base refresh options, resumable phase state machine, and atomic state persistence
//! (`runtime/internal/baserefresh`).

mod manifest;

use std::collections::BTreeMap;
use std::path::Path;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sw_machined_core::fs::{read_regular_bounded, sha256_hex, write_atomic};
use sw_machined_core::{CoreError, CoreResult};

pub use manifest::{DatabaseProvenance, RefreshManifest, RefreshSummary, RemoteObservation};

use crate::inputs::{Delivery, InputDeliveryMode};
use crate::{is_id32, is_sha256_hex};

pub const CAMPAIGN_LOCAL: &str = "local";
pub const CAMPAIGN_FULL: &str = "full";
pub const MAX_REFRESH_STATE_BYTES: usize = 4 << 20;

/// Verification gate controlling clone count and cold-persistence phases.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VerificationGate {
    #[default]
    Local,
    CompleteCampaign,
}

impl VerificationGate {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => CAMPAIGN_LOCAL,
            Self::CompleteCampaign => CAMPAIGN_FULL,
        }
    }

    pub fn clones(self) -> usize {
        match self {
            Self::Local => 1,
            Self::CompleteCampaign => 2,
        }
    }

    pub fn phases(self) -> &'static [&'static str] {
        match self {
            Self::Local => &["write"],
            Self::CompleteCampaign => &["write", "persist"],
        }
    }
}

/// Maps `--campaign` to a [`VerificationGate`]; empty means caller default.
pub fn parse_campaign(value: &str) -> CoreResult<Option<VerificationGate>> {
    match value {
        "" => Ok(None),
        CAMPAIGN_LOCAL => Ok(Some(VerificationGate::Local)),
        CAMPAIGN_FULL => Ok(Some(VerificationGate::CompleteCampaign)),
        other => Err(CoreError::invalid(
            "SW_REFRESH_CAMPAIGN",
            format!("--campaign takes {CAMPAIGN_LOCAL} or {CAMPAIGN_FULL}, not {other:?}"),
        )),
    }
}

/// Operator flags for an application base refresh operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshOptions {
    pub campaign: VerificationGate,
    pub dry_run: bool,
    pub input_delivery: Delivery,
    #[serde(default)]
    pub delivery_mode: InputDeliveryMode,
    pub new_operation: bool,
    pub refresh_db: bool,
    pub resume: bool,
}

impl Default for RefreshOptions {
    fn default() -> Self {
        Self {
            campaign: VerificationGate::Local,
            dry_run: false,
            input_delivery: Delivery::Mirror,
            delivery_mode: InputDeliveryMode::Local,
            new_operation: false,
            refresh_db: false,
            resume: false,
        }
    }
}

impl RefreshOptions {
    pub fn validate(&self) -> CoreResult<()> {
        if self.resume && self.new_operation {
            return Err(CoreError::invalid(
                "SW_REFRESH_OPTIONS",
                "cannot combine --resume and --new-operation",
            ));
        }
        Ok(())
    }
}

/// Strict forward phases of a base refresh workflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RefreshPhase {
    Source,
    Storage,
    Build,
    Data,
    Seal,
    Verify,
    Publish,
    Completed,
}

impl RefreshPhase {
    pub const WORK_PHASES: &[Self] = &[
        Self::Source,
        Self::Storage,
        Self::Build,
        Self::Data,
        Self::Seal,
        Self::Verify,
        Self::Publish,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Storage => "storage",
            Self::Build => "build",
            Self::Data => "data",
            Self::Seal => "seal",
            Self::Verify => "verify",
            Self::Publish => "publish",
            Self::Completed => "completed",
        }
    }

    pub fn next(self) -> Option<Self> {
        match self {
            Self::Source => Some(Self::Storage),
            Self::Storage => Some(Self::Build),
            Self::Build => Some(Self::Data),
            Self::Data => Some(Self::Seal),
            Self::Seal => Some(Self::Verify),
            Self::Verify => Some(Self::Publish),
            Self::Publish => Some(Self::Completed),
            Self::Completed => None,
        }
    }

    pub fn can_transition_to(self, next: Self) -> bool {
        self.next() == Some(next)
    }
}

/// Crash-safe resumable refresh operation state persisted atomically on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshState {
    pub schema: u32,
    pub operation_id: String,
    pub intent_sha256: String,
    pub gate: VerificationGate,
    pub phase: RefreshPhase,
    pub options: RefreshOptions,
    #[serde(default)]
    pub done: BTreeMap<String, bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inputs_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub campaign_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publication_id: Option<String>,
    #[serde(default)]
    pub builder_boot_epoch: u32,
    #[serde(default)]
    pub clones: [String; 2],
    #[serde(default)]
    pub boots: [[String; 2]; 2],
    pub updated_at: Timestamp,
}

impl RefreshState {
    pub fn new(
        operation_id: impl Into<String>,
        intent_sha256: impl Into<String>,
        options: RefreshOptions,
        updated_at: Timestamp,
    ) -> CoreResult<Self> {
        options.validate()?;
        let state = Self {
            schema: 1,
            operation_id: operation_id.into(),
            intent_sha256: intent_sha256.into(),
            gate: options.campaign,
            phase: RefreshPhase::Source,
            options,
            done: BTreeMap::new(),
            inputs_sha256: None,
            build_sha256: None,
            build_id: None,
            data_sha256: None,
            data_id: None,
            seal_sha256: None,
            seal_id: None,
            capture_id: None,
            candidate_id: None,
            plan_id: None,
            campaign_id: None,
            publication_id: None,
            builder_boot_epoch: 0,
            clones: [String::new(), String::new()],
            boots: [
                [String::new(), String::new()],
                [String::new(), String::new()],
            ],
            updated_at,
        };
        state.validate()?;
        Ok(state)
    }

    pub fn validate(&self) -> CoreResult<()> {
        if self.schema != 1 || !is_id32(&self.operation_id) || !is_sha256_hex(&self.intent_sha256) {
            return Err(CoreError::invalid(
                "SW_REFRESH_STATE_INVALID",
                "invalid refresh state schema, operation_id, or intent_sha256",
            ));
        }
        self.options.validate()?;
        if self.gate != self.options.campaign {
            return Err(CoreError::invalid(
                "SW_REFRESH_GATE_MISMATCH",
                "refresh state gate differs from options campaign",
            ));
        }
        for digest in [
            &self.inputs_sha256,
            &self.build_sha256,
            &self.data_sha256,
            &self.seal_sha256,
        ]
        .into_iter()
        .flatten()
        {
            if !is_sha256_hex(digest) {
                return Err(CoreError::invalid(
                    "SW_REFRESH_DIGEST_INVALID",
                    "refresh state contains a malformed SHA-256 digest",
                ));
            }
        }
        Ok(())
    }

    /// Marks `phase` complete, enforcing strict sequential progression (idempotent for completed phases).
    pub fn mark_phase_done(
        &mut self,
        phase: RefreshPhase,
        updated_at: Timestamp,
    ) -> CoreResult<()> {
        if self.options.dry_run {
            return Err(CoreError::invalid(
                "SW_REFRESH_DRY_RUN",
                "cannot advance refresh state during dry-run",
            ));
        }
        if phase == RefreshPhase::Completed {
            return Err(CoreError::invalid(
                "SW_REFRESH_PHASE_INVALID",
                "cannot mark terminal phase completed directly",
            ));
        }
        if self.done.get(phase.as_str()).copied().unwrap_or(false) {
            return Ok(());
        }
        if self.phase != phase {
            return Err(CoreError::invalid(
                "SW_REFRESH_PHASE_ORDER",
                format!(
                    "expected phase {:?} before marking {:?} complete",
                    self.phase, phase
                ),
            ));
        }
        self.done.insert(phase.as_str().to_owned(), true);
        if let Some(next) = phase.next() {
            self.phase = next;
        }
        self.updated_at = updated_at;
        Ok(())
    }

    /// Returns the next incomplete work phase, or `None` when published.
    pub fn next_pending_phase(&self) -> Option<RefreshPhase> {
        RefreshPhase::WORK_PHASES
            .iter()
            .copied()
            .find(|phase| !self.done.get(phase.as_str()).copied().unwrap_or(false))
    }

    /// Validates resuming this retained state against incoming options and intent hash.
    pub fn check_resume(&self, requested: &RefreshOptions, intent_sha256: &str) -> CoreResult<()> {
        requested.validate()?;
        if !requested.resume {
            return Err(CoreError::invalid(
                "SW_REFRESH_EXISTS",
                "retained refresh operation exists; pass --resume or --new-operation",
            ));
        }
        if requested.campaign != self.gate {
            return Err(CoreError::invalid(
                "SW_REFRESH_GATE_CHANGED",
                format!(
                    "cannot switch retained operation from {:?} gate to {:?}",
                    self.gate, requested.campaign
                ),
            ));
        }
        if intent_sha256 != self.intent_sha256 {
            return Err(CoreError::invalid(
                "SW_REFRESH_INTENT_CHANGED",
                "retained operation intent differs from current configuration",
            ));
        }
        Ok(())
    }

    /// Derives a deterministic 32-hex request ID scoped to this operation and stage.
    pub fn request_id(&self, stage: &str) -> String {
        let digest = sha256_hex(format!("{}\0{stage}", self.operation_id).as_bytes());
        digest[..32].to_owned()
    }

    /// Persists state atomically with mode `0600` inside a `0700` directory.
    pub fn save_atomic(&self, path: &Path) -> CoreResult<()> {
        self.validate()?;
        let mut bytes = serde_json::to_vec_pretty(self)?;
        bytes.push(b'\n');
        if bytes.len() > MAX_REFRESH_STATE_BYTES {
            return Err(CoreError::invalid(
                "SW_REFRESH_STATE_TOO_LARGE",
                "refresh state exceeds 4 MiB limit",
            ));
        }
        write_atomic(path, &bytes, 0o600, 0o700)
    }

    /// Loads and validates a persisted refresh state from `path`.
    pub fn load(path: &Path) -> CoreResult<Self> {
        let bytes = read_regular_bounded(path, MAX_REFRESH_STATE_BYTES)?;
        let state: Self = crate::decode_single_json(&bytes, "SW_REFRESH_STATE_JSON")?;
        state.validate()?;
        Ok(state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(s: &str) -> Timestamp {
        s.parse().unwrap()
    }

    fn id(ch: char) -> String {
        ch.to_string().repeat(32)
    }

    fn digest(ch: char) -> String {
        ch.to_string().repeat(64)
    }

    #[test]
    fn phase_state_machine_enforces_order_and_persists_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut state = RefreshState::new(
            id('a'),
            digest('1'),
            RefreshOptions::default(),
            ts("2026-12-29T10:00:00Z"),
        )
        .unwrap();
        assert_eq!(state.next_pending_phase(), Some(RefreshPhase::Source));
        assert!(
            state
                .mark_phase_done(RefreshPhase::Build, ts("2026-12-29T10:01:00Z"))
                .is_err()
        );
        for phase in RefreshPhase::WORK_PHASES {
            state
                .mark_phase_done(*phase, ts("2026-12-29T10:02:00Z"))
                .unwrap();
        }
        assert_eq!(state.phase, RefreshPhase::Completed);
        assert_eq!(state.next_pending_phase(), None);

        state.save_atomic(&path).unwrap();
        let loaded = RefreshState::load(&path).unwrap();
        assert_eq!(loaded, state);
        let expected_id = &sha256_hex(format!("{}\0seal", loaded.operation_id).as_bytes())[..32];
        assert_eq!(loaded.request_id("seal"), expected_id);
        assert_ne!(
            loaded.request_id("seal"),
            &sha256_hex(format!("{}:seal", loaded.operation_id).as_bytes())[..32]
        );
    }

    #[test]
    fn dry_run_and_mismatched_resume_are_refused() {
        let dry = RefreshOptions {
            dry_run: true,
            ..RefreshOptions::default()
        };
        let mut state =
            RefreshState::new(id('b'), digest('2'), dry, ts("2026-12-29T10:00:00Z")).unwrap();
        assert!(
            state
                .mark_phase_done(RefreshPhase::Source, ts("2026-12-29T10:01:00Z"))
                .is_err()
        );
        let normal = RefreshState::new(
            id('c'),
            digest('3'),
            RefreshOptions::default(),
            ts("2026-12-29T10:00:00Z"),
        )
        .unwrap();
        let mut resume_full = RefreshOptions {
            resume: true,
            campaign: VerificationGate::CompleteCampaign,
            ..RefreshOptions::default()
        };
        assert!(normal.check_resume(&resume_full, &digest('3')).is_err());
        resume_full.campaign = VerificationGate::Local;
        assert!(normal.check_resume(&resume_full, &digest('4')).is_err());
        assert!(normal.check_resume(&resume_full, &digest('3')).is_ok());
    }
}
