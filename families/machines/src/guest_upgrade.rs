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
const GUEST_AGENT_PATH: &str = "/usr/local/libexec/sw-guestd";
const GUEST_PREVIOUS_PATH: &str = "/usr/local/libexec/sw-guestd.previous";

const PROBE_SCRIPT: &str = "cat /proc/sys/kernel/random/boot_id 2>/dev/null || true; echo '---'; (/usr/local/libexec/sw-guestd --version 2>/dev/null || sw-guestd --version 2>/dev/null || true)";

const SWAP_SCRIPT: &str = r#"set -eu
dest="/usr/local/libexec/sw-guestd"
dest_dir="$(dirname "$dest")"
staged="${dest}.staged"
prev="${dest}.previous"
marker="/tmp/.sw-guestd-upgrade.pending"
deadline_s="${1:-10}"
priv=""
if [ ! -w "$dest_dir" ] 2>/dev/null || { [ -e "$dest" ] && [ ! -w "$dest" ]; }; then
  if [ "$(id -u)" != "0" ] && command -v sudo >/dev/null 2>&1; then
    priv="sudo -n"
  fi
fi
umask 077
tmp="/tmp/sw-guestd.staged.$$"
trap 'rm -f "$tmp"' EXIT
cat > "$tmp"
chmod 0755 "$tmp"
"$tmp" --version >/dev/null
if [ -n "$priv" ]; then $priv chown 0:0 "$tmp" 2>/dev/null || true; fi
$priv mkdir -p "$dest_dir"
$priv mv -f "$tmp" "$staged"
if [ -e "$dest" ]; then $priv cp -p "$dest" "$prev"; fi
printf '%s\n' "$deadline_s" > "$marker"
watchdog='sleep "$1"; if [ -f "$2" ] && [ -x "$3" ]; then cp -p "$3" "${4}.rb" && mv -f "${4}.rb" "$4"; if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet sw-guestd.service 2>/dev/null; then systemctl restart --no-block sw-guestd.service || true; fi; rm -f "$2"; fi'
if command -v systemd-run >/dev/null 2>&1 && systemctl is-active --quiet sw-guestd.service 2>/dev/null; then
  $priv systemd-run --quiet --no-block --collect -- sh -c "$watchdog" _ "$deadline_s" "$marker" "$prev" "$dest"
else
  (
    sleep "$deadline_s"
    if [ -f "$marker" ] && [ -x "$prev" ]; then
      $priv cp -p "$prev" "${dest}.rb"
      $priv mv -f "${dest}.rb" "$dest"
      if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet sw-guestd.service 2>/dev/null; then
        $priv systemctl restart --no-block sw-guestd.service || true
      fi
      rm -f "$marker"
    fi
  ) </dev/null >/dev/null 2>&1 &
fi
$priv mv -f "$staged" "$dest"
if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet sw-guestd.service 2>/dev/null; then
  if command -v systemd-run >/dev/null 2>&1; then
    $priv systemd-run --quiet --no-block --collect -- systemctl restart sw-guestd.service
  else
    $priv systemctl restart --no-block sw-guestd.service
  fi
fi"#;

const ROLLBACK_SCRIPT: &str = r#"set -eu
dest="/usr/local/libexec/sw-guestd"
dest_dir="$(dirname "$dest")"
prev="${dest}.previous"
marker="/tmp/.sw-guestd-upgrade.pending"
priv=""
if [ ! -w "$dest_dir" ] 2>/dev/null || { [ -e "$dest" ] && [ ! -w "$dest" ]; }; then
  if [ "$(id -u)" != "0" ] && command -v sudo >/dev/null 2>&1; then
    priv="sudo -n"
  fi
fi
test -x "$prev" || { echo "no previous sw-guestd to restore" >&2; exit 1; }
tmp="${dest}.rb.$$"
$priv cp -p "$prev" "$tmp"
$priv chmod 0755 "$tmp"
$priv mv -f "$tmp" "$dest"
rm -f "$marker"
"$dest" --version
if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet sw-guestd.service 2>/dev/null; then
  if command -v systemd-run >/dev/null 2>&1; then
    $priv systemd-run --quiet --no-block --collect -- systemctl restart sw-guestd.service
  else
    $priv systemctl restart --no-block sw-guestd.service
  fi
fi"#;

fn trust_roots_schema(_: &mut SchemaGenerator) -> Schema {
    json_schema!({"type": ["string", "object"]})
}

/// Input arguments for `guest.upgrade.v1`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
pub struct GuestUpgradeArguments {
    /// Machine name (`provider/name` or bare name on the host's instance).
    pub machine: String,
    /// Optional explicit provider instance ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub instance: Option<String>,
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

fn parse_version_line(text: &str) -> String {
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .and_then(|line| {
            serde_json::from_str::<Value>(line)
                .ok()
                .and_then(|v| v.get("version").and_then(Value::as_str).map(str::to_owned))
                .or_else(|| Some(line.to_owned()))
        })
        .unwrap_or_else(|| "unknown".to_owned())
}

fn parse_probe_output(stdout: &[u8]) -> (Option<String>, String) {
    let text = String::from_utf8_lossy(stdout);
    let (boot_part, ver_part) = text.split_once("---").unwrap_or((&text, ""));
    let boot_id = boot_part
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(str::to_owned);
    (boot_id, parse_version_line(ver_part))
}

async fn probe_guest(
    executor: &dyn Executor,
    op: &OperationContext,
    machine: &str,
    timeout: SignedDuration,
) -> Result<(Option<String>, String), String> {
    let out = guest_io::run_checked(
        executor,
        op,
        machine,
        vec!["sh".into(), "-c".into(), PROBE_SCRIPT.into()],
        Default::default(),
        None,
        false,
        timeout,
        "probe sw-guestd",
    )
    .await
    .map_err(|e| e.to_string())?;
    let (boot_id, version) = parse_probe_output(&out.stdout);
    if version == "unknown" {
        return Err("sw-guestd --version returned no version".into());
    }
    Ok((boot_id, version))
}

async fn verify_post_swap(
    executor: &dyn Executor,
    op: &OperationContext,
    clock: &Arc<dyn Clock>,
    machine: &str,
    pre_boot_id: Option<&str>,
    expected_version: &str,
    timeout_ms: u64,
) -> Result<(Option<String>, String), String> {
    let timeout_ms = timeout_ms.max(1);
    let step_ms = (timeout_ms / 4).clamp(1, 200);
    let deadline = clock
        .now()
        .checked_add(SignedDuration::from_millis(
            i64::try_from(timeout_ms).unwrap_or(5_000),
        ))
        .unwrap_or_else(|_| clock.now());
    loop {
        let probe = probe_guest(executor, op, machine, SignedDuration::from_secs(10)).await;
        match probe {
            Ok((post_boot_id, post_version)) => {
                if let (Some(pre), Some(post)) = (pre_boot_id, post_boot_id.as_deref())
                    && pre != post
                {
                    return Err(format!(
                        "guest boot_id changed across hot-swap ({pre} -> {post})"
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
                    return Ok((post_boot_id, post_version));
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

        let probe_out = guest_io::run_checked(
            &*executor,
            &op,
            &name.name,
            vec!["sh".into(), "-c".into(), PROBE_SCRIPT.into()],
            Default::default(),
            None,
            false,
            SignedDuration::from_secs(15),
            "probe pre-swap guestd",
        )
        .await
        .map_err(|e| refused(reason::SW_MACHINE_GUEST_UNREACHABLE, e.to_string()))?;
        let (pre_boot_id, from_version) = parse_probe_output(&probe_out.stdout);
        self.instances
            .record_guestd_version(&qualified, &from_version);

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

        let failure = match swap_proceed {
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
                Ok((post_boot_id, post_version)) => {
                    let _ = guest_io::run_raw(
                        &*executor,
                        &op,
                        &name.name,
                        vec![
                            "rm".into(),
                            "-f".into(),
                            "/tmp/.sw-guestd-upgrade.pending".into(),
                        ],
                        Default::default(),
                        None,
                        false,
                        SignedDuration::from_secs(10),
                    )
                    .await;
                    self.instances
                        .record_guestd_version(&qualified, &post_version);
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
            },
            Err(err) => err.to_string(),
        };

        let rb_out = guest_io::run_checked(
            &*executor,
            &op,
            &name.name,
            vec!["sh".into(), "-c".into(), ROLLBACK_SCRIPT.into()],
            Default::default(),
            None,
            false,
            SignedDuration::from_secs(30),
            "rollback sw-guestd",
        )
        .await;
        let rollback_ok = rb_out.is_ok();
        let detail = match rb_out {
            Ok(out) => {
                let restored_ver = parse_version_line(&String::from_utf8_lossy(&out.stdout));
                self.instances
                    .record_guestd_version(&qualified, &restored_ver);
                format!("{failure}; auto-restored {GUEST_PREVIOUS_PATH}")
            }
            Err(ref rb_err) => format!("{failure}; rollback failed: {rb_err}"),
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
                rollback_target: GUEST_PREVIOUS_PATH.to_owned(),
                rollback_ok,
                target: Some(qualified),
                boot_id: pre_boot_id,
            };
            let _ = append_evidence(&path, &packet);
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
