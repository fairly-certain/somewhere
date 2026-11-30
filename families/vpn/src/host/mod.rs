//! Native Rust host operations for the work VPN family (provisioning-on-verbs.md, P3c):
//! first-time setup checks, fixes and root-work planning, the cloud gateway's GCP machine
//! record, and the cloud gateway's daemon upgrade. Replaces `families/vpn/src/cli.rs`
//! (`sw host runtime vpn`).

pub(crate) mod gcp;
pub(crate) mod guards;
pub(crate) mod native_agent;
pub(crate) mod native_profile;
pub(crate) mod native_rename;
pub(crate) mod tailscale_api;
pub(crate) mod upgrade;

use std::fmt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::Value;
use sw_compute::{Clock, ProcessRequest, ProcessRunner};
use sw_kernel_types::EffectFuture;

use crate::gateway::Gateway;
use crate::placement::Placement;
use crate::protocol::Rules;
use crate::setup::{Step, StepReading};

/// Why a host step call gave no answer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StepError {
    /// No host steps adapter was configured.
    #[error("the work VPN host steps are unavailable for {0}")]
    Absent(String),
    /// The operation ran and said why it could not answer.
    #[error("{0}")]
    Failed(String),
}

/// What a setup step does as root: whose administrator password is asked for, and what is
/// installed and why.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct RootWork {
    pub account: String,
    pub purpose: String,
}

/// The host-side work VPN operations that read or update local files, LaunchAgents, the
/// root helper, the tailnet's split DNS, resolver guards, the GCP deployment record, and
/// the cloud gateway binary upgrade.
pub trait HostSteps: Send + Sync + fmt::Debug {
    /// Check `step` without changing anything.
    fn check<'a>(
        &'a self,
        step: Step,
        gateway: Option<&'a Gateway>,
    ) -> EffectFuture<'a, Result<StepReading, StepError>>;

    /// Fix `step` as the current user.
    fn fix<'a>(
        &'a self,
        step: Step,
        gateway: Option<&'a Gateway>,
    ) -> EffectFuture<'a, Result<(), StepError>>;

    /// Plan root work for `step` (running any non-root precursor work first).
    fn root<'a>(
        &'a self,
        step: Step,
        gateway: Option<&'a Gateway>,
    ) -> EffectFuture<'a, Result<RootWork, StepError>>;

    /// Read the cloud gateway's GCP infrastructure record as `GatewayStatus.infrastructure`.
    fn machine(&self) -> EffectFuture<'_, Result<Value, StepError>>;

    /// Replace the cloud gateway's daemon with the build at `binary` when newer.
    fn upgrade<'a>(&'a self, binary: &'a str) -> EffectFuture<'a, Result<Value, StepError>>;

    /// Default path for upgrade rollback evidence when `ModeOptions::evidence_path` is unset.
    fn evidence_path(&self) -> Option<PathBuf> {
        None
    }
}

/// Native Rust implementation of [`HostSteps`] using `ProcessRunner`, `Clock`, `reqwest`,
/// and `sw_store::durable`.
#[derive(Debug, Clone)]
pub struct NativeHostSteps {
    pub home: PathBuf,
    pub config: PathBuf,
    pub runner: Arc<dyn ProcessRunner>,
    pub clock: Arc<dyn Clock>,
    pub placement: Placement,
    pub target: String,
    pub contract_version: u32,
    pub build_commit: Option<String>,
    pub companion_dirs: Vec<PathBuf>,
    pub tailscale_api_base: String,
    pub resolver_dir: PathBuf,
    pub helper_install_dir: PathBuf,
    pub helper_legacy_dir: PathBuf,
    pub helper_socket: PathBuf,
    pub launch_daemons_dir: PathBuf,
    pub account: Option<String>,
}

impl NativeHostSteps {
    pub fn new(
        home: PathBuf,
        config: PathBuf,
        runner: Arc<dyn ProcessRunner>,
        clock: Arc<dyn Clock>,
        placement: Placement,
        target: String,
        contract_version: u32,
    ) -> Self {
        Self {
            home,
            config,
            runner,
            clock,
            placement,
            target,
            contract_version,
            build_commit: None,
            companion_dirs: Vec::new(),
            tailscale_api_base: tailscale_api::DEFAULT_BASE.to_owned(),
            resolver_dir: PathBuf::from("/etc/resolver"),
            helper_install_dir: PathBuf::from(native_profile::HELPER_INSTALL_DIR),
            helper_legacy_dir: PathBuf::from(native_profile::HELPER_LEGACY_DIR),
            helper_socket: PathBuf::from(native_profile::HELPER_DEFAULT_SOCKET),
            launch_daemons_dir: PathBuf::from(native_profile::LAUNCH_DAEMONS_DIR),
            account: None,
        }
    }

    pub(crate) fn state_dir(&self) -> PathBuf {
        self.home.join(".local").join("state").join("somewhere")
    }

    pub(crate) fn native_state_dir(&self) -> PathBuf {
        self.state_dir().join("vpn-native")
    }

    pub(crate) fn native_profile_dir(&self) -> PathBuf {
        self.native_state_dir().join("profile")
    }

    pub(crate) fn native_settings_path(&self) -> PathBuf {
        self.native_profile_dir().join("settings.json")
    }

    pub(crate) fn gcp_record_path(&self) -> PathBuf {
        self.state_dir().join("work-vpn-gcp.json")
    }

    /// Finds a companion executable beside the daemon or on `PATH`.
    pub(crate) fn companion(&self, name: &str) -> Option<PathBuf> {
        for dir in &self.companion_dirs {
            let candidate = dir.join(name);
            if is_executable(&candidate) {
                return Some(candidate);
            }
        }
        if let Ok(path_var) = std::env::var("PATH") {
            for dir in std::env::split_paths(&path_var) {
                let candidate = dir.join(name);
                if is_executable(&candidate) {
                    return Some(candidate);
                }
            }
        }
        None
    }

    pub(crate) async fn local_account(&self) -> Result<String, StepError> {
        if let Some(account) = self.account.as_deref().filter(|s| !s.is_empty()) {
            return Ok(account.to_owned());
        }
        if let Ok(user) = std::env::var("USER")
            && !user.trim().is_empty()
        {
            return Ok(user.trim().to_owned());
        }
        let out = self
            .runner
            .run(ProcessRequest {
                program: "id".into(),
                args: vec!["-un".into()],
                stdin: None,
                timeout: SignedDuration::from_secs(5),
                output_cap: 4096,
            })
            .await
            .map_err(|_| {
                StepError::Failed(
                    "cannot name the local user whose administrator password the step needs".into(),
                )
            })?;
        let user = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if out.status != 0 || user.is_empty() {
            return Err(StepError::Failed(
                "cannot name the local user whose administrator password the step needs".into(),
            ));
        }
        Ok(user)
    }

    pub(crate) async fn local_uid(&self) -> Result<u32, StepError> {
        let out = self
            .runner
            .run(ProcessRequest {
                program: "id".into(),
                args: vec!["-u".into()],
                stdin: None,
                timeout: SignedDuration::from_secs(5),
                output_cap: 4096,
            })
            .await
            .map_err(|e| StepError::Failed(format!("cannot determine local uid: {e}")))?;
        let text = String::from_utf8_lossy(&out.stdout);
        text.trim()
            .parse::<u32>()
            .map_err(|_| StepError::Failed("cannot parse local uid".into()))
    }

    pub(crate) async fn gateway_rules(
        &self,
        gateway: Option<&Gateway>,
    ) -> Result<Rules, StepError> {
        let gateway = gateway.ok_or_else(|| {
            StepError::Failed(format!(
                "the {} placement has no gateway Forge can reach",
                self.placement
            ))
        })?;
        let rules = gateway
            .rules(None)
            .await
            .map_err(|e| StepError::Failed(e.to_string()))?;
        if rules.dns_address.is_empty() {
            return Err(StepError::Failed(
                "the gateway has not joined the tailnet yet".into(),
            ));
        }
        Ok(rules)
    }

    fn fix_placement(&self) -> Result<(), StepError> {
        let placement = self.placement.as_str();
        write_vpn_placement(&self.config, placement)?;
        if let Ok(overridden) = std::env::var("SOMEWHERE_VPN_PLACEMENT")
            && !overridden.is_empty()
            && overridden != placement
        {
            return Err(StepError::Failed(format!(
                "SOMEWHERE_VPN_PLACEMENT={overridden} overrides forge.yaml; unset it"
            )));
        }
        Ok(())
    }
}

impl HostSteps for NativeHostSteps {
    fn check<'a>(
        &'a self,
        step: Step,
        gateway: Option<&'a Gateway>,
    ) -> EffectFuture<'a, Result<StepReading, StepError>> {
        Box::pin(async move {
            match step {
                Step::Profile => Ok(native_profile::check_profile(self)),
                Step::Rename => Ok(native_rename::check_rename(self, gateway).await),
                Step::RootHelper => Ok(native_profile::check_root_helper(self)),
                Step::GatewayAgent => Ok(native_agent::check_gateway_agent(self).await),
                Step::CloudMachine => Ok(gcp::check_cloud_machine(self).await),
                Step::SplitDns => Ok(tailscale_api::check_split_dns(self, gateway).await),
                Step::ResolverGuards => Ok(guards::check_resolver_guards(self, gateway).await),
                Step::Gateway | Step::Placement => Err(StepError::Failed(format!(
                    "the {} step is checked by the family directly",
                    step.name()
                ))),
            }
        })
    }

    fn fix<'a>(
        &'a self,
        step: Step,
        gateway: Option<&'a Gateway>,
    ) -> EffectFuture<'a, Result<(), StepError>> {
        Box::pin(async move {
            match step {
                Step::Profile => native_profile::fix_profile(self).await,
                Step::GatewayAgent => native_agent::fix_gateway_agent(self).await,
                Step::Gateway if self.placement == Placement::Native => {
                    native_agent::fix_native_gateway(self, gateway).await
                }
                Step::Placement => self.fix_placement(),
                Step::SplitDns => tailscale_api::fix_split_dns(self, gateway).await,
                Step::Rename | Step::RootHelper | Step::ResolverGuards => {
                    Err(StepError::Failed(format!(
                        "the {} step needs root: sw vpn setup --privileged runs it in a terminal",
                        step.name()
                    )))
                }
                Step::CloudMachine | Step::Gateway => Err(StepError::Failed(format!(
                    "only the person fixes the {} step",
                    step.name()
                ))),
            }
        })
    }

    fn root<'a>(
        &'a self,
        step: Step,
        gateway: Option<&'a Gateway>,
    ) -> EffectFuture<'a, Result<RootWork, StepError>> {
        Box::pin(async move {
            match step {
                Step::Rename => native_rename::root_rename(self, gateway).await,
                Step::RootHelper => native_profile::root_root_helper(self).await,
                Step::ResolverGuards => guards::root_resolver_guards(self, gateway).await,
                _ => Err(StepError::Failed(format!(
                    "the {} step does not need root",
                    step.name()
                ))),
            }
        })
    }

    fn machine(&self) -> EffectFuture<'_, Result<Value, StepError>> {
        Box::pin(async move {
            if self.placement != Placement::Remote {
                return Err(StepError::Failed(format!(
                    "this needs vpn.placement remote, not {}",
                    self.placement
                )));
            }
            gcp::machine_infrastructure(self).await
        })
    }

    fn upgrade<'a>(&'a self, binary: &'a str) -> EffectFuture<'a, Result<Value, StepError>> {
        Box::pin(async move {
            if self.placement != Placement::Remote {
                return Err(StepError::Failed(format!(
                    "this needs vpn.placement remote, not {}",
                    self.placement
                )));
            }
            upgrade::upgrade_gateway(self, binary).await
        })
    }

    fn evidence_path(&self) -> Option<PathBuf> {
        Some(self.state_dir().join("upgrade-evidence.jsonl"))
    }
}

pub(crate) fn is_executable(path: &Path) -> bool {
    std::fs::metadata(path)
        .is_ok_and(|meta| meta.is_file() && (meta.permissions().mode() & 0o111 != 0))
}

pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> Result<(), StepError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| StepError::Failed(format!("{}: {e}", parent.display())))?;
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
    }
    sw_store::durable::replace(path, bytes)
        .map_err(|e| StepError::Failed(format!("{}: {e}", path.display())))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| StepError::Failed(format!("{}: {e}", path.display())))?;
    Ok(())
}

pub(crate) fn write_public(path: &Path, bytes: &[u8]) -> Result<(), StepError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| StepError::Failed(format!("{}: {e}", parent.display())))?;
    }
    sw_store::durable::replace(path, bytes)
        .map_err(|e| StepError::Failed(format!("{}: {e}", path.display())))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644))
        .map_err(|e| StepError::Failed(format!("{}: {e}", path.display())))?;
    Ok(())
}

/// Updates or inserts `vpn:\n  placement: <placement>` in a `forge.yaml` file without
/// disturbing unrelated keys.
pub(crate) fn write_vpn_placement(path: &Path, placement: &str) -> Result<(), StepError> {
    if !matches!(placement, "remote" | "local" | "native") {
        return Err(StepError::Failed(format!(
            "VPN placement {placement:?} must be remote, local or native"
        )));
    }
    let existing = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(StepError::Failed(format!("{}: {e}", path.display()))),
    };
    let updated = set_vpn_placement_yaml(&existing, placement);
    write_private(path, updated.as_bytes())
}

fn set_vpn_placement_yaml(text: &str, placement: &str) -> String {
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    let mut in_vpn = false;
    let mut vpn_line: Option<usize> = None;
    let mut replaced = false;
    for (i, line) in lines.iter_mut().enumerate() {
        let trimmed = line.trim();
        let is_top_level = !line.starts_with(' ')
            && !line.starts_with('\t')
            && !trimmed.is_empty()
            && !trimmed.starts_with('#');
        if is_top_level {
            if trimmed == "vpn:" || trimmed.starts_with("vpn: #") {
                in_vpn = true;
                vpn_line = Some(i);
            } else {
                in_vpn = false;
            }
            continue;
        }
        if in_vpn && trimmed.starts_with("placement:") {
            let indent_len = line.len() - line.trim_start().len();
            let indent = &line[..indent_len];
            *line = format!("{indent}placement: {placement}");
            replaced = true;
            break;
        }
    }
    if !replaced {
        if let Some(idx) = vpn_line {
            lines.insert(idx + 1, format!("  placement: {placement}"));
        } else {
            if !lines.is_empty() && !lines.last().is_some_and(String::is_empty) {
                lines.push(String::new());
            }
            lines.push("vpn:".to_owned());
            lines.push(format!("  placement: {placement}"));
        }
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yaml_placement_updates_in_place_or_appends() {
        assert_eq!(
            set_vpn_placement_yaml("", "native"),
            "vpn:\n  placement: native\n"
        );
        assert_eq!(
            set_vpn_placement_yaml(
                "fleet:\n  local_name: mac\nvpn:\n  placement: remote\n",
                "native"
            ),
            "fleet:\n  local_name: mac\nvpn:\n  placement: native\n"
        );
        assert_eq!(
            set_vpn_placement_yaml("fleet:\n  local_name: mac\n", "remote"),
            "fleet:\n  local_name: mac\n\nvpn:\n  placement: remote\n"
        );
    }
}
