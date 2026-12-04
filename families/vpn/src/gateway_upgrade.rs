//! `gateway.upgrade.v1`: signed cloud gateway (`sw-vpnd`) upgrade and rollback with
//! RFC 8785 + OpenSSH `sw-release` manifest verification, `/v1/health` verification, and
//! `gateway.upgrade.rolled_back` NDJSON evidence packets.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_kernel_types::EffectCall;
use sw_verb::schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use sw_verb::{Described, IdempotentWrite, Plain, Ran, Verb};

use crate::Family;
use crate::failure::VpnFailure;
use crate::host::StepError;
use crate::host::upgrade::{
    DEFAULT_HEALTH_TIMEOUT_MS, SignedUpgradeRequest, check_daemon_elf, read_go_build_info,
    run_signed_rollback, run_signed_upgrade,
};
use crate::output::Machine;
use crate::placement::Placement;
use crate::release::{prefixed_sha256, sha256_hex, verify_signed_manifest};
use crate::state::Activity;

/// The capability name.
pub const GATEWAY_UPGRADE: &str = GatewayUpgrade::NAME;

fn trust_roots_schema(_: &mut SchemaGenerator) -> Schema {
    json_schema!({"type": ["string", "object"]})
}

/// Input arguments for `gateway.upgrade.v1`.
#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
pub struct GatewayUpgradeArguments {
    /// Raw JSON text of `release-manifest.json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub manifest_json: Option<String>,
    /// OpenSSH SSHSIG PEM signature (`release-manifest.sig`) in namespace `sw-release`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub manifest_sig: Option<String>,
    /// Optional trust roots JSON object, JSON string, or `allowed_signers` text/path override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "trust_roots_schema")]
    pub trust_roots: Option<Value>,
    /// Absolute path to the `sw-vpnd` binary on the daemon's host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub binary: Option<String>,
    /// Alias for `binary`: absolute path to the `sw-vpnd` binary on the daemon's host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub binary_path: Option<String>,
    /// Restore `/usr/local/sbin/sw-vpnd.previous` instead of installing a new binary.
    #[serde(default)]
    pub rollback: bool,
    /// Post-swap `/v1/health` verification timeout in milliseconds (default 5000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub health_timeout_ms: Option<u64>,
}

fn clean_abs_path(path: &str) -> Result<&str, VpnFailure> {
    let clean = path.starts_with('/')
        && !path.ends_with('/')
        && !path.contains("//")
        && !path.split('/').any(|part| part == "." || part == "..");
    if clean {
        Ok(path)
    } else {
        Err(VpnFailure::Binary(path.to_owned()))
    }
}

fn resolve_evidence_path(family: &Family) -> Option<PathBuf> {
    if let Some(path) = &family.options.evidence_path {
        return Some(path.clone());
    }
    if let Some(steps) = &family.reach.steps
        && let Some(path) = steps.evidence_path()
    {
        return Some(path);
    }
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(|h| Path::new(&h).join(".local/state/somewhere/upgrade-evidence.jsonl"))
}

fn resolve_gateway_target(family: &Family) -> String {
    match &family.reach.gateway {
        Some(crate::gateway::Gateway::Remote(r)) => r.target.clone(),
        _ => crate::REMOTE_TARGET.to_owned(),
    }
}

/// `gateway.upgrade.v1`.
pub(crate) struct GatewayUpgrade {
    pub(crate) family: Arc<Family>,
}

impl Verb for GatewayUpgrade {
    const NAME: &'static str = "gateway.upgrade.v1";
    type Input = GatewayUpgradeArguments;
    type Output = Machine;
    type Class = IdempotentWrite;
    type Failure = VpnFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Verify and apply a signed sw-vpnd release or rollback on the cloud gateway.",
            "Never directly: invoked by sw vpn upgrade when signed_gateway_upgrade is enabled.",
        )
        .avoid_when("The operator has not approved upgrading or rolling back the cloud gateway.")
        .prerequisite(
            "vpn.placement is remote and the cloud gateway is reachable over Tailscale SSH",
            Some("Configure vpn.placement: remote and run sw vpn setup before upgrading."),
        )
        .example(json!({"rollback": true, "health_timeout_ms": 5000}))
        .arguments(&[
            (
                "manifest_json",
                "Raw release-manifest.json text to verify with RFC 8785 canonicalization.",
            ),
            (
                "manifest_sig",
                "OpenSSH SSHSIG PEM signature over the canonical manifest in namespace sw-release.",
            ),
            (
                "trust_roots",
                "Optional trust roots JSON object, JSON string, or allowed_signers override.",
            ),
            (
                "binary",
                "Absolute, clean path to the sw-vpnd Linux amd64 ELF binary on the host.",
            ),
            (
                "binary_path",
                "Alias for binary: absolute, clean path to the sw-vpnd binary.",
            ),
            (
                "rollback",
                "Restore /usr/local/sbin/sw-vpnd.previous and re-verify /v1/health.",
            ),
            (
                "health_timeout_ms",
                "Post-swap /v1/health verification timeout in milliseconds (default 5000).",
            ),
        ])
    }

    async fn run(
        &self,
        input: GatewayUpgradeArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<Machine>, VpnFailure> {
        let family = &self.family;
        let reach = &family.reach;
        if reach.placement != Placement::Remote {
            return Err(VpnFailure::UpgradeOnlyCloud);
        }
        let target = resolve_gateway_target(family);
        let timeout_ms = input.health_timeout_ms.unwrap_or(DEFAULT_HEALTH_TIMEOUT_MS);

        if input.rollback {
            let _guard = family
                .known
                .begin(Activity::Upgrading)
                .map_err(VpnFailure::Busy)?;
            let result = run_signed_rollback(
                &reach.runner,
                reach.gateway.as_ref(),
                &reach.clock,
                &target,
                reach.contract_version,
                timeout_ms,
            )
            .await
            .map_err(VpnFailure::Upgrade)?;
            let summary = result
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("The previous gateway daemon was restored.")
                .to_owned();
            return Ok(Ran::new(
                Machine { machine: result },
                json!({"rollback": true, "target": target, "rolled_back": true}),
                summary,
            ));
        }

        let now = if call.accepted == jiff::Timestamp::UNIX_EPOCH {
            reach.clock.now()
        } else {
            call.accepted
        };
        let explicit_binary = input.binary.as_deref().or(input.binary_path.as_deref());
        let (data, to_version, manifest_digest) = if let Some(manifest_json) = &input.manifest_json
        {
            let sig = input.manifest_sig.as_deref().ok_or_else(|| {
                VpnFailure::Upgrade(StepError::Failed(
                    "release manifest signature (manifest_sig) is required".into(),
                ))
            })?;
            let verified =
                verify_signed_manifest(manifest_json, sig, input.trust_roots.as_ref(), now)
                    .map_err(|e| VpnFailure::Upgrade(StepError::Failed(e)))?;
            let comp = verified
                .manifest
                .platforms
                .get("linux-amd64")
                .and_then(|p| p.components.get("sw-vpnd"))
                .ok_or_else(|| {
                    VpnFailure::Upgrade(StepError::Failed(
                        "release manifest has no linux-amd64/sw-vpnd component".into(),
                    ))
                })?;
            let bin_path = explicit_binary.ok_or_else(|| {
                VpnFailure::Binary("binary or binary_path is required with manifest_json".into())
            })?;
            let bin_path = clean_abs_path(bin_path)?;
            let data = std::fs::read(bin_path)
                .map_err(|e| VpnFailure::Upgrade(StepError::Failed(format!("{bin_path}: {e}"))))?;
            let actual_sha = sha256_hex(&data);
            if actual_sha != comp.binary_sha256 {
                return Err(VpnFailure::Upgrade(StepError::Failed(format!(
                    "sw-vpnd binary SHA-256 mismatch: got {actual_sha}, manifest expected {}",
                    comp.binary_sha256
                ))));
            }
            if comp.size > 0 && i64::try_from(data.len()).ok() != Some(comp.size) {
                return Err(VpnFailure::Upgrade(StepError::Failed(format!(
                    "sw-vpnd binary size mismatch: got {}, manifest expected {}",
                    data.len(),
                    comp.size
                ))));
            }
            check_daemon_elf(&data).map_err(|e| VpnFailure::Upgrade(StepError::Failed(e)))?;
            let _ = verified.signer_principal;
            (data, verified.manifest.version, verified.manifest_digest)
        } else {
            let bin_path = explicit_binary.ok_or_else(|| {
                VpnFailure::Binary("binary, manifest_json, or rollback=true is required".into())
            })?;
            let bin_path = clean_abs_path(bin_path)?;
            let data = std::fs::read(bin_path)
                .map_err(|e| VpnFailure::Upgrade(StepError::Failed(format!("{bin_path}: {e}"))))?;
            check_daemon_elf(&data).map_err(|e| VpnFailure::Upgrade(StepError::Failed(e)))?;
            let build =
                read_go_build_info(&data).map_err(|e| VpnFailure::Upgrade(StepError::Failed(e)))?;
            let digest = prefixed_sha256(&data);
            let version = if build.version.is_empty() {
                build.commit
            } else {
                build.version
            };
            (data, version, digest)
        };

        let _guard = family
            .known
            .begin(Activity::Upgrading)
            .map_err(VpnFailure::Busy)?;
        let evidence_path = resolve_evidence_path(family);
        let result = run_signed_upgrade(
            &reach.runner,
            reach.gateway.as_ref(),
            &reach.clock,
            SignedUpgradeRequest {
                target: &target,
                contract_version: reach.contract_version,
                data,
                to_version: to_version.clone(),
                manifest_digest: manifest_digest.clone(),
                health_timeout_ms: timeout_ms,
                evidence_path: evidence_path.as_deref(),
                now,
            },
        )
        .await
        .map_err(VpnFailure::Upgrade)?;

        let summary = result
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or("The gateway daemon was upgraded.")
            .to_owned();
        Ok(Ran::new(
            Machine { machine: result },
            json!({
                "target": target,
                "to_version": to_version,
                "manifest_digest": manifest_digest,
                "upgraded": true,
            }),
            summary,
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet, VecDeque};
    use std::sync::Mutex;

    use jiff::{SignedDuration, Timestamp};
    use ssh_key::{HashAlg, LineEnding, PrivateKey};
    use sw_compute::{Clock, ProcessError, ProcessOutput, ProcessRequest, ProcessRunner};
    use sw_core::Composer;
    use sw_kernel_types::{CapabilityName, Effect, EffectFuture, OperationId};
    use sw_verb::snapshot::DirectCall;

    use super::*;
    use crate::gateway::RemoteGateway;
    use crate::mode::ModeOptions;
    use crate::release::{RELEASE_NAMESPACE, UpgradeEvidence};
    use crate::{Gateway, Host, Reach, Settings, register_with_options};

    #[derive(Debug)]
    struct TestHost;
    impl Host for TestHost {
        fn placement(&self) -> Result<Placement, String> {
            Ok(Placement::Remote)
        }
        fn switched_off(&self) -> bool {
            false
        }
        fn record_switch(&self, _off: bool) -> Result<(), String> {
            Ok(())
        }
    }

    #[derive(Debug)]
    struct StepClock(Mutex<Timestamp>);
    impl Clock for StepClock {
        fn now(&self) -> Timestamp {
            *self.0.lock().expect("lock")
        }
        fn sleep(&self, span: SignedDuration) -> EffectFuture<'_, ()> {
            let mut g = self.0.lock().expect("lock");
            *g = g.checked_add(span).unwrap_or(*g);
            Box::pin(async {})
        }
        fn manual(&self) -> bool {
            true
        }
        fn awake(&self) -> std::time::Duration {
            std::time::Duration::ZERO
        }
    }

    #[derive(Debug)]
    struct ScriptRunner {
        commands: Mutex<Vec<Vec<String>>>,
        health_replies: Mutex<VecDeque<String>>,
        health_failing: Mutex<bool>,
        swap_fails: Mutex<bool>,
        rollback_fails: Mutex<bool>,
    }

    impl ScriptRunner {
        fn new(health_replies: Vec<String>) -> Self {
            Self {
                commands: Mutex::new(Vec::new()),
                health_replies: Mutex::new(VecDeque::from(health_replies)),
                health_failing: Mutex::new(false),
                swap_fails: Mutex::new(false),
                rollback_fails: Mutex::new(false),
            }
        }
    }

    impl ProcessRunner for ScriptRunner {
        fn run<'a>(
            &'a self,
            req: ProcessRequest,
        ) -> EffectFuture<'a, Result<ProcessOutput, ProcessError>> {
            self.commands.lock().expect("lock").push(req.args.clone());
            let joined = req.args.join(" ");
            let out = if joined.ends_with(" version") {
                ProcessOutput {
                    status: 0,
                    stdout: br#"{"commit":"old111","version":"0.1.0","modified":false}"#.to_vec(),
                    stderr: Vec::new(),
                    truncated: 0,
                }
            } else if joined.ends_with(" health") {
                let body = if *self.health_failing.lock().expect("lock") {
                    r#"{"services":{"forge-vpn-dns":"failed"},"problems":["dns service stopped"]}"#
                        .to_owned()
                } else {
                    self.health_replies
                        .lock()
                        .expect("lock")
                        .pop_front()
                        .unwrap_or_else(|| {
                            r#"{"services":{"forge-vpn-dns":"active"},"problems":[]}"#.to_owned()
                        })
                };
                ProcessOutput {
                    status: 0,
                    stdout: body.into_bytes(),
                    stderr: Vec::new(),
                    truncated: 0,
                }
            } else if joined.contains("sw-vpnd.previous") && joined.contains("test -x") {
                let fail = *self.rollback_fails.lock().expect("lock");
                if !fail {
                    *self.health_failing.lock().expect("lock") = false;
                }
                ProcessOutput {
                    status: i32::from(fail),
                    stdout: Vec::new(),
                    stderr: if fail {
                        b"no previous daemon to restore\n".to_vec()
                    } else {
                        Vec::new()
                    },
                    truncated: 0,
                }
            } else {
                let fail = *self.swap_fails.lock().expect("lock");
                ProcessOutput {
                    status: i32::from(fail),
                    stdout: Vec::new(),
                    stderr: if fail {
                        b"reconfigure failed\n".to_vec()
                    } else {
                        Vec::new()
                    },
                    truncated: 0,
                }
            };
            Box::pin(async move { Ok(out) })
        }
    }

    fn elf64_amd64_bytes() -> Vec<u8> {
        let mut out = vec![0u8; 64];
        out[0..4].copy_from_slice(b"\x7fELF");
        out[4] = 2;
        out[5] = 1;
        out[18..20].copy_from_slice(&62u16.to_le_bytes());
        out.extend_from_slice(b"\xff Go buildinf:");
        out.push(8);
        out.push(0x02);
        out.extend_from_slice(&[0u8; 16]);
        let ver = b"go1.26.0";
        out.push(ver.len() as u8);
        out.extend_from_slice(ver);
        let mod_info = b"build\tvcs.revision=new222\nbuild\tvcs.time=2026-11-26T10:00:00Z\nbuild\tvcs.modified=false\n";
        out.push(mod_info.len() as u8);
        out.extend_from_slice(mod_info);
        out
    }

    fn test_signing_key() -> (PrivateKey, String) {
        let seed = [42u8; 32];
        let kp = ssh_key::private::Ed25519Keypair::from_seed(&seed);
        let priv_key = PrivateKey::from(kp);
        let pub_openssh = priv_key
            .public_key()
            .to_openssh()
            .expect("openssh public key");
        let roots = json!({
            "schema_version": 1,
            "namespace": RELEASE_NAMESPACE,
            "rotation_policy": {"min_overlap_days": 30, "revoked_key_ids": []},
            "signers": [{
                "key_id": "test-2026",
                "principal": "release@fairlycertain.dev",
                "status": "active",
                "valid_from": "2026-01-01T00:00:00Z",
                "valid_until": "2028-01-01T00:00:00Z",
                "allowed_signer": format!("release@fairlycertain.dev namespaces=\"{RELEASE_NAMESPACE}\" {pub_openssh}"),
            }]
        })
        .to_string();
        (priv_key, roots)
    }

    fn sign_manifest(key: &PrivateKey, manifest_raw: &str, namespace: &str) -> String {
        let canon = sw_digest::canonicalize(manifest_raw).expect("canon");
        key.sign(namespace, HashAlg::Sha256, canon.as_bytes())
            .expect("sign")
            .to_pem(LineEnding::LF)
            .expect("pem")
    }

    fn compose_gateway_upgrade(
        placement: Placement,
        signed: bool,
        runner: Arc<ScriptRunner>,
        evidence_path: Option<PathBuf>,
    ) -> sw_core::Composition {
        let clock: Arc<dyn Clock> = Arc::new(StepClock(Mutex::new(
            "2026-11-26T12:00:00Z".parse().expect("ts"),
        )));
        let reach = Reach {
            placement,
            gateway: Some(Gateway::Remote(RemoteGateway {
                target: "gw.ts.net".into(),
                runner: runner.clone(),
            })),
            runner,
            clock,
            host: Arc::new(TestHost),
            steps: None,
            guards: false,
            contract_version: 8,
            profiles: BTreeMap::new(),
            default_vpn: "work".into(),
            multi_gateway: None,
            profile_store: None,
            secrets: None,
            gateway_controller: None,
            pack_source: None,
        };
        let options = ModeOptions {
            signed_gateway_upgrade: signed,
            evidence_path,
            ..ModeOptions::default()
        };
        let mut composer = Composer::new();
        register_with_options(&mut composer, Settings { follow: false }, reach, options)
            .expect("register");
        composer.compose(1).expect("compose")
    }

    #[test]
    fn registration_gates_on_signed_flag_and_remote_placement_and_describe_matches() {
        let runner = Arc::new(ScriptRunner::new(vec![]));
        let off = compose_gateway_upgrade(Placement::Remote, false, runner.clone(), None);
        assert!(
            off.registry
                .get(&CapabilityName::new(GATEWAY_UPGRADE).expect("cap"))
                .is_none()
        );
        let local = compose_gateway_upgrade(Placement::Native, true, runner.clone(), None);
        assert!(
            local
                .registry
                .get(&CapabilityName::new(GATEWAY_UPGRADE).expect("cap"))
                .is_none()
        );
        let on = compose_gateway_upgrade(Placement::Remote, true, runner, None);
        let decl = on
            .registry
            .get(&CapabilityName::new(GATEWAY_UPGRADE).expect("cap"))
            .expect("gateway.upgrade.v1 registered");
        let use_when = decl.describe.use_when.as_deref().expect("use_when");
        assert!(use_when.starts_with("Never directly:"), "{use_when}");
        assert!(!decl.describe.prerequisites.is_empty());
        let example = decl.describe.example.as_ref().expect("example");
        decl.input.check(example).expect("example validates");
        let props: BTreeSet<String> = decl
            .input
            .value()
            .get("properties")
            .and_then(Value::as_object)
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        let described: BTreeSet<String> = decl.describe.arguments.keys().cloned().collect();
        assert_eq!(props, described);
    }

    #[tokio::test]
    async fn verifies_signed_manifest_rejects_bad_sig_and_auto_rolls_back_on_health_regression() {
        let dir = tempfile::tempdir().expect("tempdir");
        let bin_path = dir.path().join("sw-vpnd");
        let bin_bytes = elf64_amd64_bytes();
        std::fs::write(&bin_path, &bin_bytes).expect("write bin");
        let bin_sha = sha256_hex(&bin_bytes);
        let evidence_path = dir.path().join("upgrade-evidence.jsonl");

        let (key, roots) = test_signing_key();
        let manifest_raw = json!({
            "schema_version": 2,
            "version": "v1.2.0",
            "channel": "stable",
            "commit": "new222",
            "build_date": "2026-11-26T10:00:00Z",
            "platforms": {
                "linux-amd64": {
                    "components": {
                        "sw-vpnd": {
                            "binary": "sw-vpnd",
                            "binary_sha256": bin_sha,
                            "size": bin_bytes.len()
                        }
                    }
                }
            }
        })
        .to_string();
        let good_sig = sign_manifest(&key, &manifest_raw, RELEASE_NAMESPACE);
        let wrong_ns_sig = sign_manifest(&key, &manifest_raw, "git");

        // 1. Happy path with signed manifest + healthy /v1/health.
        let runner = Arc::new(ScriptRunner::new(vec![
            r#"{"services":{"forge-vpn-dns":"active"},"problems":[]}"#.to_owned(),
        ]));
        let comp = compose_gateway_upgrade(
            Placement::Remote,
            true,
            runner.clone(),
            Some(evidence_path.clone()),
        );
        let decl = comp
            .registry
            .get(&CapabilityName::new(GATEWAY_UPGRADE).expect("cap"))
            .expect("decl");
        let Effect::IdempotentWrite(handler) = &decl.effect else {
            panic!("idempotent write expected");
        };
        let ts: Timestamp = "2026-11-26T12:00:00Z".parse().expect("ts");
        let ok_call = DirectCall::new(
            decl,
            OperationId::from_parts(ts, 1),
            json!({
                "manifest_json": manifest_raw,
                "manifest_sig": good_sig,
                "trust_roots": roots,
                "binary": bin_path.display().to_string(),
                "health_timeout_ms": 20
            }),
        )
        .expect("call");
        let receipt = handler.execute(ok_call.call()).await.expect("succeeds");
        assert_eq!(receipt.output["machine"]["upgraded"], json!(true));
        assert_eq!(receipt.output["machine"]["to_version"], json!("v1.2.0"));

        // 2. Wrong namespace signature rejected before touching gateway.
        let bad_ns_call = DirectCall::new(
            decl,
            OperationId::from_parts(ts, 2),
            json!({
                "manifest_json": manifest_raw,
                "manifest_sig": wrong_ns_sig,
                "trust_roots": roots,
                "binary": bin_path.display().to_string(),
            }),
        )
        .expect("call");
        let err = handler
            .execute(bad_ns_call.call())
            .await
            .expect_err("wrong ns must fail");
        assert_eq!(err.reason.as_str(), "SW_VPN_UPGRADE");

        // 3. Health regression triggers auto-rollback, verifies restored /v1/health, and writes NDJSON evidence.
        let reg_runner = Arc::new(ScriptRunner::new(vec![]));
        *reg_runner.health_failing.lock().expect("lock") = true;
        let reg_comp = compose_gateway_upgrade(
            Placement::Remote,
            true,
            reg_runner.clone(),
            Some(evidence_path.clone()),
        );
        let reg_decl = reg_comp
            .registry
            .get(&CapabilityName::new(GATEWAY_UPGRADE).expect("cap"))
            .expect("decl");
        let Effect::IdempotentWrite(reg_handler) = &reg_decl.effect else {
            panic!("idempotent write expected");
        };
        let reg_call = DirectCall::new(
            reg_decl,
            OperationId::from_parts(ts, 3),
            json!({
                "manifest_json": manifest_raw,
                "manifest_sig": good_sig,
                "trust_roots": roots,
                "binary_path": bin_path.display().to_string(),
                "health_timeout_ms": 10
            }),
        )
        .expect("call");
        let err = reg_handler
            .execute(reg_call.call())
            .await
            .expect_err("health regression must roll back and fail");
        assert_eq!(err.reason.as_str(), "SW_VPN_UPGRADE");
        assert!(err.message.contains("previous daemon restored"), "{err:?}");
        {
            let cmds = reg_runner.commands.lock().expect("lock");
            assert!(
                cmds.iter()
                    .any(|c| c.join(" ").contains("sw-vpnd.previous")),
                "rollback script must run"
            );
        }
        let raw_ev = std::fs::read_to_string(&evidence_path).expect("evidence written");
        let pkt: UpgradeEvidence =
            serde_json::from_str(raw_ev.lines().last().expect("line")).expect("json");
        assert_eq!(pkt.schema_version, 1);
        assert_eq!(pkt.kind, "gateway.upgrade.rolled_back");
        assert_eq!(pkt.to_version, "v1.2.0");
        assert!(pkt.rollback_ok);

        // 4. Explicit rollback: true restores previous daemon and verifies /v1/health.
        let rb_runner = Arc::new(ScriptRunner::new(vec![
            r#"{"services":{"forge-vpn-dns":"active"},"problems":[]}"#.to_owned(),
        ]));
        let rb_comp = compose_gateway_upgrade(Placement::Remote, true, rb_runner, None);
        let rb_decl = rb_comp
            .registry
            .get(&CapabilityName::new(GATEWAY_UPGRADE).expect("cap"))
            .expect("decl");
        let Effect::IdempotentWrite(rb_handler) = &rb_decl.effect else {
            panic!("idempotent write expected");
        };
        let rb_call = DirectCall::new(
            rb_decl,
            OperationId::from_parts(ts, 4),
            json!({"rollback": true, "health_timeout_ms": 10}),
        )
        .expect("call");
        let rb_receipt = rb_handler
            .execute(rb_call.call())
            .await
            .expect("rollback succeeds");
        assert_eq!(rb_receipt.output["machine"]["rolled_back"], json!(true));
        assert_eq!(rb_receipt.output["machine"]["restored"], json!(true));
    }
}
