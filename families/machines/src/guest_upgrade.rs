//! `guest.upgrade.v1`: non-disruptive live hot-swap of `sw-guestd` inside a running
//! machine over its [`Executor`](sw_compute::Executor) with signed manifest / ELF64 +
//! `.sw.guestd` verification, commit-deadline guest rollback watchdog, post-swap
//! health/version/boot_id verification, and `guest.upgrade.rolled_back` NDJSON evidence.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_compose::FamilyRegistrar as Composer;
use sw_compute::{Clock, Executor, InventoryQuery, MachineState, OperationContext};
use sw_kernel_types::EffectCall;
use sw_verb::schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use sw_verb::{Described, IdempotentWrite, Plain, Ran, Verb};

use crate::RegisterError;
use crate::guest_release::{
    EVIDENCE_KIND_GUEST_ROLLED_BACK, EVIDENCE_SCHEMA_VERSION, UpgradeEvidence, append_evidence,
    host_arch_name, prepare_artifact,
};
use crate::handlers::{Instances, machine_lease, refused};
use crate::reason;
use crate::stages::guest_io;
use crate::verb::{Failure, ran};

/// The capability name.
pub const UPGRADE: &str = GuestUpgrade::NAME;

const UPGRADE_TIMEOUT: SignedDuration = SignedDuration::from_mins(10);
const DEFAULT_HEALTH_TIMEOUT_MS: u64 = 5_000;
mod scripts;

#[cfg(test)]
pub(crate) use scripts::DISARM_SCRIPT;
pub(crate) use scripts::{ROLLBACK_SCRIPT, SWAP_SCRIPT, disarm_guestd_watchdog, make_tx_id};

const GUEST_AGENT_PATH: &str = "/usr/local/libexec/sw-guestd";
const GUEST_PREVIOUS_PATH: &str = "/usr/local/libexec/sw-guestd.previous";

fn trust_roots_schema(_: &mut SchemaGenerator) -> Schema {
    json_schema!({"type": ["string", "object"]})
}

/// Input arguments for `guest.upgrade.v1`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
pub struct GuestUpgradeArguments {
    /// Machine name (`provider/name` or bare name on the host's instance).
    #[schemars(with = "String")]
    pub machine: crate::row::MachineRef,
    /// Optional explicit provider instance ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub instance: Option<crate::row::WireInstanceId>,
    /// Raw JSON text of `release-manifest.json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub manifest_json: Option<String>,
    /// OpenSSH SSHSIG PEM signature (`release-manifest.sig`) in namespace `sw-release`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub manifest_sig: Option<String>,
    /// Optional trust roots JSON object, JSON string, or `allowed_signers` override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "trust_roots_schema")]
    pub trust_roots: Option<Value>,
    /// Explicit host path to a `sw-guestd` ELF64 binary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub binary: Option<String>,
    /// Optional explicit host path to a guest `sw` CLI binary (or resolved beside `binary`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub sw_binary: Option<String>,
    /// Expected version string after swap (overrides or supplements manifest version).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub target_version: Option<String>,
    /// Validate manifest/binary and probe the guest without swapping.
    #[serde(default)]
    pub dry_run: bool,
    /// Post-swap `ping`/`--version` verification timeout in milliseconds (default 5000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub health_timeout_ms: Option<u64>,
}

/// Settled output of `guest.upgrade.v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
pub struct GuestUpgradeOutput {
    pub machine: String,
    pub instance: String,
    pub dry_run: bool,
    pub upgraded: bool,
    pub from_version: String,
    pub to_version: String,
    pub manifest_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_id: Option<String>,
    pub update_available: bool,
}

async fn verify_post_swap(
    executor: &dyn Executor,
    op: &OperationContext,
    clock: &Arc<dyn Clock>,
    machine: &str,
    pre_boot_id: Option<&str>,
    expected_version: &str,
    timeout_ms: u64,
) -> Result<crate::guest_wake::WakeProbe, String> {
    let timeout_ms = timeout_ms.max(1);
    let step_ms = (timeout_ms / 4).clamp(1, 200);
    let deadline = clock
        .now()
        .checked_add(SignedDuration::from_millis(
            i64::try_from(timeout_ms).unwrap_or(5_000),
        ))
        .unwrap_or_else(|_| clock.now());
    loop {
        let probe = crate::guest_wake::probe_wake_guest(executor, op, machine).await;
        match probe {
            Ok(post) => {
                let Some(post_version) = post
                    .guestd_version
                    .as_deref()
                    .filter(|v| !v.is_empty() && *v != "unknown")
                else {
                    let now = clock.now();
                    if now >= deadline {
                        return Err("sw-guestd --version returned no version".into());
                    }
                    let remaining_ms = now.duration_until(deadline).as_millis().max(1);
                    let sleep_ms = i64::try_from(step_ms)
                        .unwrap_or(200)
                        .min(remaining_ms as i64);
                    clock.sleep(SignedDuration::from_millis(sleep_ms)).await;
                    continue;
                };
                if let (Some(pre), Some(post_boot)) = (pre_boot_id, post.boot_id.as_deref())
                    && pre != post_boot
                {
                    return Err(format!(
                        "guest boot_id changed across hot-swap ({pre} -> {post_boot})"
                    ));
                }
                if expected_version != "custom" && post_version != expected_version {
                    let now = clock.now();
                    if now >= deadline {
                        return Err(format!(
                            "post-swap sw-guestd version {post_version:?} != expected {expected_version:?}"
                        ));
                    }
                } else {
                    return Ok(post);
                }
            }
            Err(why) => {
                let now = clock.now();
                if now >= deadline {
                    return Err(format!(
                        "post-swap sw-guestd ping/--version failed within {timeout_ms}ms: {why}"
                    ));
                }
            }
        }
        let now = clock.now();
        if now >= deadline {
            return Err(format!(
                "post-swap sw-guestd verification timed out after {timeout_ms}ms"
            ));
        }
        let remaining_ms = now.duration_until(deadline).as_millis().max(1);
        let sleep_ms = i64::try_from(step_ms)
            .unwrap_or(200)
            .min(remaining_ms as i64);
        clock.sleep(SignedDuration::from_millis(sleep_ms)).await;
    }
}

pub(crate) struct GuestUpgrade {
    instances: Arc<Instances>,
    evidence_path: Option<PathBuf>,
}

impl GuestUpgrade {
    fn resolve_evidence_path(&self) -> Option<PathBuf> {
        if let Some(path) = &self.evidence_path {
            return Some(path.clone());
        }
        std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .map(|h| Path::new(&h).join(".local/state/somewhere/upgrade-evidence.jsonl"))
    }
}

impl Verb for GuestUpgrade {
    const NAME: &'static str = "guest.upgrade.v1";
    type Input = GuestUpgradeArguments;
    type Output = GuestUpgradeOutput;
    type Class = IdempotentWrite;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Verify and hot-swap sw-guestd inside a running machine without rebooting.",
            "Never directly: invoked by sw machine upgrade or daemon convergence when guest_upgrade is enabled.",
        )
        .avoid_when("The machine is stopped; guest.upgrade.v1 never starts a stopped machine.")
        .prerequisite(
            "the machine is running on an instance with an Executor",
            Some("Start the machine first with machine.start.v1; the target instance must provide an Executor."),
        )
        .example(json!({
            "machine": "firecracker/int-123",
            "binary": GUEST_AGENT_PATH,
            "dry_run": true
        }))
        .arguments(&[
            ("machine", "Its provider/name, as the machines View names it."),
            ("instance", "The provider instance ID; the host's own when absent."),
            ("manifest_json", "Raw release-manifest.json text to verify with RFC 8785 canonicalization."),
            ("manifest_sig", "OpenSSH SSHSIG PEM signature over the canonical manifest in namespace sw-release."),
            ("trust_roots", "Optional trust roots JSON object, JSON string, or allowed_signers override."),
            ("binary", "Explicit host path to a sw-guestd Linux ELF64 binary carrying .sw.guestd."),
            ("sw_binary", "Optional explicit host path to a guest sw binary (else resolved beside binary)."),
            ("target_version", "Expected target version string after swap."),
            ("dry_run", "Validate manifest/binary and probe current guestd version without swapping."),
            ("health_timeout_ms", "Post-swap ping/--version verification timeout in milliseconds (default 5000)."),
        ])
    }

    async fn run(
        &self,
        input: GuestUpgradeArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<GuestUpgradeOutput>, Failure> {
        let clock = self.instances.clock();
        let now = if call.accepted == Timestamp::UNIX_EPOCH {
            clock.now()
        } else {
            call.accepted
        };
        let artifact = prepare_artifact(
            input.manifest_json.as_deref(),
            input.manifest_sig.as_deref(),
            input.trust_roots.as_ref(),
            input.binary.as_deref(),
            input.target_version.as_deref(),
            input.dry_run,
            now,
        )
        .map_err(|e| refused(reason::SW_MACHINE_NAME_INVALID, e))?;
        let sw_bytes = crate::guest_wake::resolve_sw_binary_bytes(
            input.sw_binary.as_deref(),
            input.binary.as_deref(),
            artifact.manifest.as_ref(),
            artifact.platform,
        )
        .map_err(|e| refused(reason::SW_MACHINE_NAME_INVALID, e))?;
        let (id, served, name) = self
            .instances
            .target(&input.machine, input.instance.as_deref())?;
        let executor = served.executor.clone().ok_or_else(|| {
            refused(
                reason::SW_MACHINE_GUEST_UNREACHABLE,
                format!("the {id} instance has no executor for {UPGRADE}"),
            )
        })?;
        let op = OperationContext::of(&call, None);
        let qualified = format!("{}/{}", served.kind, name.name);

        if let Some(inventory) = &served.inventory {
            let page = served
                .observe(
                    &op,
                    inventory,
                    InventoryQuery {
                        names: vec![name.name.clone()],
                        ..InventoryQuery::default()
                    },
                )
                .await?;
            let Some(resource) = page.find(&name.name) else {
                return Err(refused(
                    reason::SW_MACHINE_NOT_FOUND,
                    format!("{id} lists no machine {}", name.name),
                )
                .into());
            };
            if resource.state != MachineState::Running {
                return Err(refused(
                    reason::SW_MACHINE_NOT_RUNNING,
                    format!(
                        "{qualified} is {}, not running; start it with machine.start.v1 first",
                        resource.state
                    ),
                )
                .into());
            }
        }

        let pre_probe = crate::guest_wake::probe_wake_guest(&*executor, &op, &name.name)
            .await
            .map_err(|e| refused(reason::SW_MACHINE_GUEST_UNREACHABLE, e))?;
        let pre_boot_id = pre_probe.boot_id.clone();
        let from_version = pre_probe
            .guestd_version
            .clone()
            .unwrap_or_else(|| "unknown".to_owned());
        self.instances
            .record_guest_version_record(&id, &qualified, pre_probe.to_record(now));

        if input.dry_run {
            let update_available = from_version != artifact.to_version;
            let output = GuestUpgradeOutput {
                machine: qualified.clone(),
                instance: id.to_string(),
                dry_run: true,
                upgraded: false,
                from_version: from_version.clone(),
                to_version: artifact.to_version.clone(),
                manifest_digest: artifact.manifest_digest.clone(),
                boot_id: pre_boot_id.clone(),
                update_available,
            };
            let summary = format!(
                "Verified guest upgrade target {} for {qualified} (dry_run, current={from_version}).",
                artifact.to_version
            );
            let native = json!({
                "machine": qualified,
                "dry_run": true,
                "from_version": from_version,
                "to_version": artifact.to_version,
                "boot_id": pre_boot_id,
            });
            return ran(output, native, summary, None, id.as_str());
        }

        let binary_bytes = artifact.bytes.ok_or_else(|| {
            refused(
                reason::SW_MACHINE_NAME_INVALID,
                "binary path is required for non-dry-run guest.upgrade.v1".into(),
            )
        })?;
        let timeout_ms = input
            .health_timeout_ms
            .unwrap_or(DEFAULT_HEALTH_TIMEOUT_MS)
            .max(1);
        let deadline_s = (timeout_ms / 1000).max(1) + 5;
        let guestd_tx_id = make_tx_id(&op, "gd");
        let sw_tx_id = make_tx_id(&op, "sw");
        let mut sw_attempted = false;
        let mut guestd_attempted = false;
        let sw_err = if let Some(bytes) = sw_bytes {
            sw_attempted = true;
            crate::guest_wake::swap_sw_guest(&*executor, &op, &name.name, bytes, &sw_tx_id)
                .await
                .err()
        } else {
            None
        };
        let failure = if let Some(why) = sw_err {
            why
        } else {
            guestd_attempted = true;
            let swap_res = guest_io::run_checked(
                &*executor,
                &op,
                &name.name,
                vec![
                    "sh".into(),
                    "-c".into(),
                    SWAP_SCRIPT.into(),
                    "_".into(),
                    deadline_s.to_string(),
                    guestd_tx_id.clone(),
                ],
                Default::default(),
                Some(binary_bytes),
                false,
                SignedDuration::from_secs(60),
                "swap sw-guestd",
            )
            .await;

            // Restarting sw-guestd.service can close the guest-control stream before the swap
            // script's exit frame flushes (SW_PROVIDER_READ_FAILED); verify_post_swap proves
            // whether the new daemon actually came up healthy.
            let swap_proceed = match &swap_res {
                Ok(_) => Ok(()),
                Err(sw_compute::ProviderError::Failed { reason, .. })
                    if *reason == sw_compute::reason::SW_PROVIDER_READ_FAILED =>
                {
                    Ok(())
                }
                Err(err) => Err(err.to_string()),
            };

            match swap_proceed {
                Ok(()) => match verify_post_swap(
                    &*executor,
                    &op,
                    &clock,
                    &name.name,
                    pre_boot_id.as_deref(),
                    &artifact.to_version,
                    timeout_ms,
                )
                .await
                {
                    Ok(post_probe) => {
                        match disarm_guestd_watchdog(&*executor, &op, &name.name, &guestd_tx_id)
                            .await
                        {
                            Ok(()) => {
                                if sw_attempted {
                                    crate::guest_wake::cleanup_sw_guest(
                                        &*executor, &op, &name.name, &sw_tx_id,
                                    )
                                    .await;
                                }
                                let post_boot_id = post_probe.boot_id.clone();
                                let post_version = post_probe
                                    .guestd_version
                                    .clone()
                                    .unwrap_or_else(|| "unknown".to_owned());
                                self.instances.record_guest_version_record(
                                    &id,
                                    &qualified,
                                    post_probe.to_record(clock.now()),
                                );
                                let output = GuestUpgradeOutput {
                                    machine: qualified.clone(),
                                    instance: id.to_string(),
                                    dry_run: false,
                                    upgraded: true,
                                    from_version: from_version.clone(),
                                    to_version: post_version.clone(),
                                    manifest_digest: artifact.manifest_digest.clone(),
                                    boot_id: post_boot_id.clone(),
                                    update_available: false,
                                };
                                let summary = format!(
                                    "Hot-swapped sw-guestd on {qualified} ({from_version} -> {post_version}, boot_id preserved)."
                                );
                                let native = json!({
                                    "machine": qualified,
                                    "upgraded": true,
                                    "from_version": from_version,
                                    "to_version": post_version,
                                    "boot_id": post_boot_id,
                                    "manifest_digest": artifact.manifest_digest,
                                });
                                return ran(output, native, summary, None, id.as_str());
                            }
                            Err(why) => why,
                        }
                    }
                    Err(why) => why,
                },
                Err(err) => err,
            }
        };

        let mut sw_rb_ok = true;
        let mut guestd_rb_ok = true;
        let mut rb_notes = Vec::new();
        if sw_attempted {
            match crate::guest_wake::rollback_sw_guest(&*executor, &op, &name.name, &sw_tx_id).await
            {
                Ok(()) => rb_notes.push("restored sw".to_owned()),
                Err(rb_err) => {
                    sw_rb_ok = false;
                    rb_notes.push(format!("sw rollback failed: {rb_err}"));
                }
            }
        }
        if guestd_attempted {
            match guest_io::run_checked(
                &*executor,
                &op,
                &name.name,
                vec![
                    "sh".into(),
                    "-c".into(),
                    ROLLBACK_SCRIPT.into(),
                    "_".into(),
                    guestd_tx_id.clone(),
                ],
                Default::default(),
                None,
                false,
                SignedDuration::from_secs(30),
                "rollback sw-guestd",
            )
            .await
            {
                Ok(_) => rb_notes.push(format!("auto-restored {GUEST_PREVIOUS_PATH}")),
                Err(rb_err) => {
                    guestd_rb_ok = false;
                    rb_notes.push(format!("rollback failed: {rb_err}"));
                }
            }
        }
        let mut restored_matches_pre_swap = true;
        match crate::guest_wake::probe_wake_guest(&*executor, &op, &name.name).await {
            Ok(restored) => {
                if guestd_attempted {
                    let ver_ok = restored.guestd_version == pre_probe.guestd_version;
                    let commit_ok = restored.guestd_commit == pre_probe.guestd_commit;
                    if !ver_ok || !commit_ok {
                        restored_matches_pre_swap = false;
                        rb_notes.push(format!(
                            "post-rollback sw-guestd mismatch (got {:?}/{:?}, expected {:?}/{:?})",
                            restored.guestd_version,
                            restored.guestd_commit,
                            pre_probe.guestd_version,
                            pre_probe.guestd_commit
                        ));
                    }
                }
                if sw_attempted && restored.guest_sw_commit != pre_probe.guest_sw_commit {
                    restored_matches_pre_swap = false;
                    rb_notes.push(format!(
                        "post-rollback sw mismatch (got {:?}, expected {:?})",
                        restored.guest_sw_commit, pre_probe.guest_sw_commit
                    ));
                }
                self.instances.record_guest_version_record(
                    &id,
                    &qualified,
                    restored.to_record(clock.now()),
                );
            }
            Err(probe_err) => {
                restored_matches_pre_swap = false;
                rb_notes.push(format!("post-rollback probe failed: {probe_err}"));
            }
        }
        let rollback_ok = sw_rb_ok && guestd_rb_ok && restored_matches_pre_swap;
        let detail = format!("{failure}; {}", rb_notes.join("; "));
        let rollback_target = if guestd_attempted {
            format!("/usr/local/libexec/sw-guestd.prev.{guestd_tx_id}")
        } else {
            format!("/usr/local/bin/sw.prev.{sw_tx_id}")
        };
        if let Some(path) = self.resolve_evidence_path() {
            let packet = UpgradeEvidence {
                schema_version: EVIDENCE_SCHEMA_VERSION,
                kind: EVIDENCE_KIND_GUEST_ROLLED_BACK.to_owned(),
                timestamp: now.to_string(),
                host_os: std::env::consts::OS.to_owned(),
                host_arch: host_arch_name().to_owned(),
                from_version,
                to_version: artifact.to_version,
                manifest_digest: artifact.manifest_digest,
                reason_code: reason::SW_MACHINE_GUEST_UNREACHABLE.as_str().to_owned(),
                summary: format!(
                    "guest.upgrade.v1 rolled back on {qualified} after failure: {failure}"
                ),
                detail: detail.clone(),
                rollback_target,
                rollback_ok,
                target: Some(qualified),
                boot_id: pre_boot_id,
            };
            if let Err(err) = append_evidence(&path, &packet) {
                tracing::warn!(path = %path.display(), error = %err, "failed to append upgrade rollback evidence");
            }
        }
        Err(refused(reason::SW_MACHINE_GUEST_UNREACHABLE, detail).into())
    }
}

pub(crate) fn register(
    composer: &mut Composer,
    instances: &Arc<Instances>,
    evidence_path: Option<&Path>,
) -> Result<(), RegisterError> {
    let verb = GuestUpgrade {
        instances: instances.clone(),
        evidence_path: evidence_path.map(Path::to_path_buf),
    };
    let host = instances.host.as_str();
    composer.capability(sw_verb::complete(sw_verb::declare(verb, host).options(
        |o| {
            o.bulkhead = Some(crate::bulkheads(instances));
            o.leases = vec![machine_lease(instances, UPGRADE_TIMEOUT)];
            o.resource = Some(crate::handlers::machine_resource(instances));
            o.publishes = vec![crate::VIEW.into(), "operation".into()];
            o.timeout = UPGRADE_TIMEOUT + SignedDuration::from_mins(2);
        },
    ))?);
    Ok(())
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_regressions;
