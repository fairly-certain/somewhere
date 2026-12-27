//! Inline lazy wake-time guest convergence on `machine.start.v1`.
//!
//! Host release verification, `sw` swap/rollback scripts, and probe parsing live in
//! [`release`].

use std::path::{Path, PathBuf};
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use sw_compute::{Clock, Executor, InstanceId, OperationContext, ProviderError, ProviderKind};

use crate::guest_release::{
    EVIDENCE_KIND_GUEST_ROLLED_BACK, EVIDENCE_SCHEMA_VERSION, UpgradeEvidence, append_evidence,
    host_arch_name,
};
use crate::guest_upgrade::{ROLLBACK_SCRIPT, SWAP_SCRIPT, disarm_guestd_watchdog, make_tx_id};
use crate::handlers::Instances;
use crate::reason;
use crate::stages::guest_io;

mod release;

use release::{
    WAKE_PROBE_SCRIPT, guestd_matches, load_verified_component, parse_wake_probe, sw_matches,
};
pub(crate) use release::{
    WakeProbe, cleanup_sw_guest, load_host_release, resolve_sw_binary_bytes, rollback_sw_guest,
    swap_sw_guest,
};

const WAKE_HEALTH_TIMEOUT_MS: u64 = 5_000;
const WAKE_WATCHDOG_DEADLINE_SECS: &str = "30";

/// Result attached additively to a `machine.start.v1` receipt when lazy wake convergence ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WakeConvergenceResult {
    pub(crate) guest_converged: bool,
    pub(crate) guest_upgrade_status: String,
    pub(crate) detail: Option<String>,
    pub(crate) guestd_version: Option<String>,
    pub(crate) guestd_commit: Option<String>,
    pub(crate) guest_sw_commit: Option<String>,
    pub(crate) manifest_digest: Option<String>,
}

struct VerifyTarget<'a> {
    machine: &'a str,
    pre_boot_id: Option<&'a str>,
    target_version: &'a str,
    target_commit: &'a str,
    expect_sw: bool,
}

struct RollbackReport<'a> {
    qualified: &'a str,
    from_version: String,
    to_version: String,
    manifest_digest: String,
    failure: &'a str,
    detail: &'a str,
    rollback_target: String,
    rollback_ok: bool,
    boot_id: Option<String>,
}

pub(crate) async fn probe_wake_guest(
    executor: &dyn Executor,
    op: &OperationContext,
    machine: &str,
) -> Result<WakeProbe, String> {
    let out = guest_io::run_checked(
        executor,
        op,
        machine,
        vec!["sh".into(), "-c".into(), WAKE_PROBE_SCRIPT.into()],
        Default::default(),
        None,
        false,
        SignedDuration::from_secs(15),
        "probe waking guest",
    )
    .await
    .map_err(|e| e.to_string())?;
    Ok(parse_wake_probe(&out.stdout))
}

async fn verify_wake_post_swap(
    executor: &dyn Executor,
    op: &OperationContext,
    clock: &Arc<dyn Clock>,
    target: &VerifyTarget<'_>,
) -> Result<WakeProbe, String> {
    let deadline = clock
        .now()
        .checked_add(SignedDuration::from_millis(WAKE_HEALTH_TIMEOUT_MS as i64))
        .unwrap_or_else(|_| clock.now());
    let mut last_err;
    loop {
        match probe_wake_guest(executor, op, target.machine).await {
            Ok(post) => {
                if let (Some(pre), Some(cur)) = (target.pre_boot_id, post.boot_id.as_deref())
                    && pre != cur
                {
                    return Err(format!(
                        "guest boot_id changed across swap ({pre} -> {cur})"
                    ));
                }
                let gd_ok = guestd_matches(&post, target.target_version, target.target_commit);
                let sw_ok = !target.expect_sw || sw_matches(&post, target.target_commit);
                if gd_ok && sw_ok {
                    return Ok(post);
                }
                last_err = format!(
                    "post-swap version mismatch (guestd={:?}/{:?}, sw={:?}, expected={}/{})",
                    post.guestd_version,
                    post.guestd_commit,
                    post.guest_sw_commit,
                    target.target_version,
                    target.target_commit
                );
            }
            Err(why) => last_err = why,
        }
        let now = clock.now();
        if now >= deadline {
            return Err(last_err);
        }
        let rem_ms = now.duration_until(deadline).as_millis().max(1);
        clock
            .sleep(SignedDuration::from_millis((rem_ms as i64).min(100)))
            .await;
    }
}

fn resolve_evidence_path(instances: &Instances) -> Option<PathBuf> {
    if let Some(path) = &instances.evidence_path {
        return Some(path.clone());
    }
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(|h| Path::new(&h).join(".local/state/somewhere/upgrade-evidence.jsonl"))
}

fn write_rollback_evidence(instances: &Instances, now: Timestamp, report: RollbackReport<'_>) {
    let Some(path) = resolve_evidence_path(instances) else {
        return;
    };
    let packet = UpgradeEvidence {
        schema_version: EVIDENCE_SCHEMA_VERSION,
        kind: EVIDENCE_KIND_GUEST_ROLLED_BACK.to_owned(),
        timestamp: now.to_string(),
        host_os: std::env::consts::OS.to_owned(),
        host_arch: host_arch_name().to_owned(),
        from_version: report.from_version,
        to_version: report.to_version,
        manifest_digest: report.manifest_digest,
        reason_code: reason::SW_MACHINE_GUEST_UNREACHABLE.as_str().to_owned(),
        summary: format!(
            "wake guest convergence rolled back on {}: {}",
            report.qualified, report.failure
        ),
        detail: report.detail.to_owned(),
        rollback_target: report.rollback_target,
        rollback_ok: report.rollback_ok,
        target: Some(report.qualified.to_owned()),
        boot_id: report.boot_id,
    };
    if let Err(err) = append_evidence(&path, &packet) {
        tracing::warn!(
            path = %path.display(),
            target = %report.qualified,
            error = %err,
            "failed to append wake rollback evidence"
        );
    }
}

fn refused_result(why: String) -> WakeConvergenceResult {
    tracing::warn!(error = %why, "wake-time guest convergence refused");
    WakeConvergenceResult {
        guest_converged: false,
        guest_upgrade_status: "refused".to_owned(),
        detail: Some(why),
        guestd_version: None,
        guestd_commit: None,
        guest_sw_commit: None,
        manifest_digest: None,
    }
}

/// Runs inline lazy wake-time guest convergence on a newly started machine before
/// `machine.start.v1` settles ready. Returns `None` when disabled or when the instance
/// has no executor.
pub(crate) async fn converge_on_wake(
    instances: &Instances,
    id: &InstanceId,
    kind: &ProviderKind,
    bare_name: &str,
    op: &OperationContext,
) -> Option<WakeConvergenceResult> {
    if !instances.lazy_wake_convergence {
        return None;
    }
    let release_dir = instances.host_release_dir.as_deref()?;
    let served = instances.by_id.get(id)?;
    if served.guest.is_none() && served.isolation != sw_compute::Isolation::Vm {
        return None;
    }
    let executor = served.executor.clone()?;
    // If no release-manifest.json is staged on this host at all (e.g. dev build or test
    // daemon), skip wake convergence cleanly without probing the guest. Symlinks, corrupt
    // manifests, and tampered binaries still reach `load_host_release` and fail closed.
    if let Err(err) = std::fs::symlink_metadata(release_dir.join("release-manifest.json"))
        && err.kind() == std::io::ErrorKind::NotFound
    {
        return None;
    }
    let clock = instances.clock();
    let now = clock.now();
    let qualified = format!("{kind}/{bare_name}");

    let probe = match probe_wake_guest(&*executor, op, bare_name).await {
        Ok(p) => p,
        Err(why) => {
            return Some(WakeConvergenceResult {
                guest_converged: false,
                guest_upgrade_status: "probe_failed".to_owned(),
                detail: Some(why),
                guestd_version: None,
                guestd_commit: None,
                guest_sw_commit: None,
                manifest_digest: None,
            });
        }
    };
    instances.record_guest_version_record(id, &qualified, probe.to_record(now));

    let release = match load_host_release(release_dir, instances.trust_roots.as_ref(), now) {
        Ok(r) => r,
        Err(why) => return Some(refused_result(why)),
    };
    let Some(arch) = probe.arch.as_deref() else {
        return Some(refused_result(
            "waking guest reported unsupported arch".into(),
        ));
    };
    let platform = format!("linux-{arch}");
    let Some(plat) = release.manifest.platforms.get(&platform) else {
        return Some(refused_result(format!(
            "release manifest has no platform {platform}"
        )));
    };
    let Some(guestd_comp) = plat.components.get("sw-guestd") else {
        return Some(refused_result(format!(
            "release manifest has no {platform}/sw-guestd component"
        )));
    };

    let need_guestd = !guestd_matches(&probe, &release.manifest.version, &release.commit);
    let sw_bytes = if let Some(sw_comp) = plat.components.get("sw") {
        match load_verified_component(release_dir, &platform, "sw", sw_comp, false, false) {
            Ok(b) => b,
            Err(why) => return Some(refused_result(why)),
        }
    } else {
        None
    };
    let need_sw = sw_bytes.is_some() && !sw_matches(&probe, &release.commit);
    if !need_guestd && !need_sw {
        return Some(WakeConvergenceResult {
            guest_converged: false,
            guest_upgrade_status: "up_to_date".to_owned(),
            detail: None,
            guestd_version: probe.guestd_version,
            guestd_commit: probe.guestd_commit,
            guest_sw_commit: probe.guest_sw_commit,
            manifest_digest: Some(release.manifest_digest),
        });
    }

    let guestd_bytes = if need_guestd {
        match load_verified_component(
            release_dir,
            &platform,
            "sw-guestd",
            guestd_comp,
            true,
            false,
        ) {
            Ok(Some(b)) => Some(b),
            Ok(None) => return Some(refused_result(format!("missing {platform}/sw-guestd"))),
            Err(why) => return Some(refused_result(why)),
        }
    } else {
        None
    };

    let sw_tx_id = make_tx_id(op, "sw");
    let guestd_tx_id = make_tx_id(op, "gd");
    let mut swapped_sw = false;
    let mut swapped_guestd = false;
    let mut failure: Option<String> = None;

    // Swap passive CLI `sw` FIRST (no watchdog needed while staging/swapping it).
    if need_sw && let Some(bytes) = sw_bytes {
        swapped_sw = true;
        if let Err(err) = swap_sw_guest(&*executor, op, bare_name, bytes, &sw_tx_id).await {
            failure = Some(err);
        }
    }

    // Swap `sw-guestd` SECOND with a generous watchdog deadline (only probe + disarm remain).
    if failure.is_none()
        && let Some(bytes) = guestd_bytes
    {
        swapped_guestd = true;
        let swap_res = guest_io::run_checked(
            &*executor,
            op,
            bare_name,
            vec![
                "sh".into(),
                "-c".into(),
                SWAP_SCRIPT.into(),
                "_".into(),
                WAKE_WATCHDOG_DEADLINE_SECS.into(),
                guestd_tx_id.clone(),
            ],
            Default::default(),
            Some(bytes),
            false,
            SignedDuration::from_secs(60),
            "wake swap sw-guestd",
        )
        .await;
        match swap_res {
            Ok(_) => {}
            Err(ProviderError::Failed { reason, .. })
                if reason == sw_compute::reason::SW_PROVIDER_READ_FAILED => {}
            Err(err) => failure = Some(err.to_string()),
        }
    }

    if failure.is_none() {
        let verify_target = VerifyTarget {
            machine: bare_name,
            pre_boot_id: probe.boot_id.as_deref(),
            target_version: &release.manifest.version,
            target_commit: &release.commit,
            expect_sw: swapped_sw,
        };
        match verify_wake_post_swap(&*executor, op, &clock, &verify_target).await {
            Ok(post) => {
                if swapped_guestd
                    && let Err(err) =
                        disarm_guestd_watchdog(&*executor, op, bare_name, &guestd_tx_id).await
                {
                    failure = Some(err);
                } else {
                    if swapped_sw {
                        cleanup_sw_guest(&*executor, op, bare_name, &sw_tx_id).await;
                    }
                    instances.record_guest_version_record(
                        id,
                        &qualified,
                        post.to_record(clock.now()),
                    );
                    return Some(WakeConvergenceResult {
                        guest_converged: true,
                        guest_upgrade_status: "upgraded".to_owned(),
                        detail: None,
                        guestd_version: post.guestd_version,
                        guestd_commit: post.guestd_commit,
                        guest_sw_commit: post.guest_sw_commit,
                        manifest_digest: Some(release.manifest_digest),
                    });
                }
            }
            Err(why) => failure = Some(why),
        }
    }

    let failure = failure.unwrap_or_else(|| "unknown wake upgrade failure".into());
    let mut rb_notes = Vec::new();
    let mut rb_ok = true;
    if swapped_guestd {
        match guest_io::run_checked(
            &*executor,
            op,
            bare_name,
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
            "wake rollback sw-guestd",
        )
        .await
        {
            Ok(_) => rb_notes.push("restored sw-guestd".to_owned()),
            Err(e) => {
                rb_ok = false;
                tracing::warn!(machine = %qualified, error = %e, "guest sw-guestd rollback failed");
                rb_notes.push("sw-guestd rollback failed".to_owned());
            }
        }
    }
    if swapped_sw {
        match rollback_sw_guest(&*executor, op, bare_name, &sw_tx_id).await {
            Ok(()) => rb_notes.push("restored sw".to_owned()),
            Err(e) => {
                rb_ok = false;
                tracing::warn!(machine = %qualified, error = %e, "guest sw rollback failed");
                rb_notes.push("sw rollback failed".to_owned());
            }
        }
    }
    let mut restored_probe = None;
    match probe_wake_guest(&*executor, op, bare_name).await {
        Ok(restored) => {
            if swapped_guestd
                && (restored.guestd_version != probe.guestd_version
                    || restored.guestd_commit != probe.guestd_commit)
            {
                rb_ok = false;
                rb_notes.push(format!(
                    "post-rollback sw-guestd mismatch (got {:?}/{:?}, expected {:?}/{:?})",
                    restored.guestd_version,
                    restored.guestd_commit,
                    probe.guestd_version,
                    probe.guestd_commit
                ));
            }
            if swapped_sw && restored.guest_sw_commit != probe.guest_sw_commit {
                rb_ok = false;
                rb_notes.push(format!(
                    "post-rollback sw mismatch (got {:?}, expected {:?})",
                    restored.guest_sw_commit, probe.guest_sw_commit
                ));
            }
            instances.record_guest_version_record(id, &qualified, restored.to_record(clock.now()));
            restored_probe = Some(restored);
        }
        Err(e) => {
            rb_ok = false;
            rb_notes.push(format!("post-rollback probe failed: {e}"));
        }
    }
    let detail = format!("{failure}; {}", rb_notes.join(", "));
    let rollback_target = if swapped_guestd {
        format!("/usr/local/libexec/sw-guestd.prev.{guestd_tx_id}")
    } else {
        format!("/usr/local/bin/sw.prev.{sw_tx_id}")
    };
    write_rollback_evidence(
        instances,
        clock.now(),
        RollbackReport {
            qualified: &qualified,
            from_version: probe.guestd_version.unwrap_or_else(|| "unknown".into()),
            to_version: release.manifest.version,
            manifest_digest: release.manifest_digest,
            failure: &failure,
            detail: &detail,
            rollback_target,
            rollback_ok: rb_ok,
            boot_id: probe.boot_id,
        },
    );
    let (guestd_version, guestd_commit, guest_sw_commit) = restored_probe
        .map(|p| (p.guestd_version, p.guestd_commit, p.guest_sw_commit))
        .unwrap_or((None, None, None));
    Some(WakeConvergenceResult {
        guest_converged: false,
        guest_upgrade_status: "rolled_back".to_owned(),
        detail: Some(detail),
        guestd_version,
        guestd_commit,
        guest_sw_commit,
        manifest_digest: None,
    })
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_regressions;
#[cfg(test)]
mod tests_support;
