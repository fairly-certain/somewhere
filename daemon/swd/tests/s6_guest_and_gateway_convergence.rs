//! Stage 6 end-to-end convergence test: ONE composed `forged` instance with `guest_upgrade`
//! and `signed_gateway_upgrade` enabled, proving:
//! (a) `guest.upgrade.v1`: upgrades `sw-guestd`, updates the `machines` View
//!     (`guestd_version` and `guest_update_available`), preserves `boot_id`, and on injected
//!     post-swap failure rolls back cleanly emitting `guest.upgrade.rolled_back` NDJSON evidence.
//! (b) `gateway.upgrade.v1`: verifies signed manifest + `/v1/health` and on injected
//!     `/v1/health` failure auto-rolls back emitting `gateway.upgrade.rolled_back` NDJSON evidence.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ssh_key::{HashAlg, LineEnding, PrivateKey};
use sw_compute::{
    Allocation, Clock, Constraints, CoverageScope, ExecChunk, ExecSession, Executor, Factory,
    Instance, InstanceId, Inventory, InventoryPage, InventoryQuery, Isolation, LifecycleAction,
    LookupContext, MachineState, ManualClock, OperationContext, PageCoverage, Persistence,
    Platform, ProcessError, ProcessOutput, ProcessRequest, ProcessRunner, ProviderError,
    ProviderKind, Resource, ResourceGeneration, ResourceId, RunReply, RunRequest, Verb,
};
use sw_core::driver::{self, Open, Started};
use sw_core::{DriverConfig, OperationRead};
use sw_family_machines::GuestUpgradeOptions;
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{
    CapabilityName, CoverageStatus, Disposition, EffectFuture, Intent, IntentKey, KernelConfig,
    Observation, OperationState, Principal, ProviderClass, RngIds, SchemaDoc, Terminal,
    TerminalKind, ViewRequest,
};
use sw_names as names;
use swd::readiness::Running;
use swd::serve::{Extras, Paths, compose_offline};

const RELEASE_NAMESPACE: &str = "sw-release";

#[derive(Debug)]
struct FakeGuest {
    boot_id: String,
    initial_version: String,
    swapped_version: String,
    current_version: Mutex<String>,
    fail_post_swap: Mutex<bool>,
}

impl FakeGuest {
    fn new(boot_id: &str, initial_version: &str, swapped_version: &str) -> Arc<Self> {
        Arc::new(Self {
            boot_id: boot_id.to_owned(),
            initial_version: initial_version.to_owned(),
            swapped_version: swapped_version.to_owned(),
            current_version: Mutex::new(initial_version.to_owned()),
            fail_post_swap: Mutex::new(false),
        })
    }
}

impl Inventory for FakeGuest {
    fn observe<'a>(
        &'a self,
        _query: InventoryQuery,
    ) -> EffectFuture<'a, Result<InventoryPage, ProviderError>> {
        Box::pin(async {
            Ok(InventoryPage {
                resources: vec![Resource {
                    id: ResourceId("res_fc_m1".into()),
                    name: "m1".into(),
                    external_id: None,
                    state: MachineState::Running,
                    generation: ResourceGeneration(3),
                    platform: Platform {
                        os: "linux".into(),
                        arch: "amd64".into(),
                    },
                    memory_mib: Some(4096),
                    actions: LifecycleAction::both(),
                    idle_since: None,
                    provenance: None,
                    channel: None,
                    address: None,
                    metadata: BTreeMap::new(),
                }],
                coverage: vec![PageCoverage {
                    scope: CoverageScope::Inventory,
                    status: CoverageStatus::Checked,
                    complete: true,
                    detail: None,
                }],
                etag: None,
                not_modified: false,
            })
        })
    }
}

impl Executor for FakeGuest {
    fn run<'a>(
        &'a self,
        _op: &'a OperationContext,
        request: RunRequest,
    ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
        let cmd = request.argv.join(" ");
        let (status, stdout, stderr) = if cmd.contains("boot_id") {
            let ver = self.current_version.lock().expect("lock").clone();
            if *self.fail_post_swap.lock().expect("lock") && ver == self.swapped_version {
                (1, Vec::new(), b"ping failed after swap\n".to_vec())
            } else {
                let body = format!(
                    "{}\n---\n{{\"product\":\"somewhere\",\"command\":\"sw-guestd\",\"version\":\"{ver}\",\"protocol\":1}}\n",
                    self.boot_id
                );
                (0, body.into_bytes(), Vec::new())
            }
        } else if cmd.contains(".staged") {
            *self.current_version.lock().expect("lock") = self.swapped_version.clone();
            (0, Vec::new(), Vec::new())
        } else if cmd.contains("no previous sw-guestd") {
            *self.current_version.lock().expect("lock") = self.initial_version.clone();
            (
                0,
                format!("{{\"version\":\"{}\"}}\n", self.initial_version).into_bytes(),
                Vec::new(),
            )
        } else {
            (0, Vec::new(), Vec::new())
        };
        Box::pin(async move {
            Ok(RunReply::Ran(ExecSession::replay([
                ExecChunk::Stdout(stdout),
                ExecChunk::Stderr(stderr),
                ExecChunk::Exit(status),
            ])))
        })
    }

    fn reconcile<'a>(
        &'a self,
        _lookup: &'a LookupContext,
        _request: &'a RunRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(async {
            Ok(Disposition::Unknown {
                observation: Observation {
                    provider: "firecracker".into(),
                    native: json!({}),
                },
            })
        })
    }
}

#[derive(Debug, Default)]
struct FakeGatewayRunner {
    commands: Mutex<Vec<Vec<String>>>,
    health_failing: Mutex<bool>,
}

impl ProcessRunner for FakeGatewayRunner {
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
            } else {
                r#"{"services":{"forge-vpn-dns":"active"},"problems":[]}"#
            };
            ProcessOutput {
                status: 0,
                stdout: body.as_bytes().to_vec(),
                stderr: Vec::new(),
                truncated: 0,
            }
        } else if joined.contains("sw-vpnd.previous") && joined.contains("test -x") {
            *self.health_failing.lock().expect("lock") = false;
            ProcessOutput {
                status: 0,
                stdout: Vec::new(),
                stderr: Vec::new(),
                truncated: 0,
            }
        } else {
            ProcessOutput {
                status: 0,
                stdout: Vec::new(),
                stderr: Vec::new(),
                truncated: 0,
            }
        };
        Box::pin(async move { Ok(out) })
    }
}

struct TestExtras {
    guest: Arc<FakeGuest>,
    runner: Arc<FakeGatewayRunner>,
    guest_evidence_path: PathBuf,
    target_guestd_version: String,
}

impl Extras for TestExtras {
    fn command(&self) -> &'static str {
        "forged"
    }

    fn kinds(&self) -> Result<Vec<Factory>, swd::SwdError> {
        let guest = self.guest.clone();
        Ok(vec![Factory {
            kind: ProviderKind::new("firecracker").expect("kind"),
            schema: SchemaDoc::parse(r#"{"type":"object","additionalProperties":true}"#)
                .expect("schema"),
            verbs: BTreeSet::from([Verb::Inventory, Verb::Run]),
            class: ProviderClass::EvidenceOnly,
            constraints: Constraints {
                architectures: vec!["amd64".into()],
                isolation: Isolation::Vm,
                persistence: Persistence::Persistent,
                max_memory_mib: None,
                allocation: Allocation::Enroll,
                hosts: Vec::new(),
                channel: false,
            },
            build: Arc::new(move |factory, config, _deps| {
                let mut inst = Instance::new(config.id.clone(), factory);
                inst.inventory = Some(guest.clone());
                inst.executor = Some(guest.clone());
                Ok(inst)
            }),
        }])
    }

    fn observe_accounts_at_start(&self) -> bool {
        false
    }

    fn follow_aws_session(&self, _configured: bool) -> bool {
        false
    }

    fn follow_vpn(&self, _configured: bool) -> bool {
        false
    }

    fn follow_mirrors(&self) -> bool {
        false
    }

    fn serve_web_proxy(&self) -> bool {
        false
    }

    fn process_runner(&self) -> Arc<dyn ProcessRunner> {
        self.runner.clone()
    }

    fn guest_upgrade_options(&self, defaults: GuestUpgradeOptions) -> GuestUpgradeOptions {
        GuestUpgradeOptions {
            target_guestd_version: Some(self.target_guestd_version.clone()),
            evidence_path: Some(self.guest_evidence_path.clone()),
            ..defaults
        }
    }
}

fn allow_all() -> Policy {
    let yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
    Policy {
        layers: vec![Layer::parse("test", yaml).expect("policy")],
        ceilings: BTreeMap::new(),
        saved: Saved::new("test", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"test"}"#).expect("digest"),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn synthetic_guestd_elf() -> Vec<u8> {
    let identity = b"somewhere:sw-guestd:protocol=1\0";
    let shstrtab: Vec<u8> = b"\0.shstrtab\0.sw.guestd\0".to_vec();
    let id_offset = 64usize;
    let str_offset = id_offset + identity.len();
    let shoff = str_offset + shstrtab.len();
    let mut out = vec![0u8; shoff + 3 * 64];
    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = 2;
    out[5] = 1;
    out[6] = 1;
    out[16..18].copy_from_slice(&3u16.to_le_bytes());
    out[18..20].copy_from_slice(&62u16.to_le_bytes());
    out[20..24].copy_from_slice(&1u32.to_le_bytes());
    out[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
    out[52..54].copy_from_slice(&64u16.to_le_bytes());
    out[58..60].copy_from_slice(&64u16.to_le_bytes());
    out[60..62].copy_from_slice(&3u16.to_le_bytes());
    out[62..64].copy_from_slice(&1u16.to_le_bytes());
    out[id_offset..str_offset].copy_from_slice(identity);
    out[str_offset..shoff].copy_from_slice(&shstrtab);

    let s1 = shoff + 64;
    out[s1..s1 + 4].copy_from_slice(&1u32.to_le_bytes());
    out[s1 + 4..s1 + 8].copy_from_slice(&3u32.to_le_bytes());
    out[s1 + 24..s1 + 32].copy_from_slice(&(str_offset as u64).to_le_bytes());
    out[s1 + 32..s1 + 40].copy_from_slice(&(shstrtab.len() as u64).to_le_bytes());

    let s2 = shoff + 2 * 64;
    out[s2..s2 + 4].copy_from_slice(&11u32.to_le_bytes());
    out[s2 + 4..s2 + 8].copy_from_slice(&1u32.to_le_bytes());
    out[s2 + 8..s2 + 16].copy_from_slice(&2u64.to_le_bytes());
    out[s2 + 24..s2 + 32].copy_from_slice(&(id_offset as u64).to_le_bytes());
    out[s2 + 32..s2 + 40].copy_from_slice(&(identity.len() as u64).to_le_bytes());
    out
}

fn synthetic_vpnd_elf() -> Vec<u8> {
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
    let kp = ssh_key::private::Ed25519Keypair::from_seed(&[19u8; 32]);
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
            "key_id": "s6-test-2026",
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

fn sign_manifest(key: &PrivateKey, manifest_raw: &str) -> String {
    let canon = sw_digest::canonicalize(manifest_raw).expect("canon");
    key.sign(RELEASE_NAMESPACE, HashAlg::Sha256, canon.as_bytes())
        .expect("sign")
        .to_pem(LineEnding::LF)
        .expect("pem")
}

async fn submit_and_settle(
    started: &Started,
    clock: &ManualClock,
    cap: &str,
    key: &str,
    arguments: Value,
) -> (TerminalKind, Option<String>, OperationRead) {
    let daemon = &started.daemon;
    let accepted = daemon
        .submit(Intent {
            principal: Principal::Daemon(daemon.info().id),
            delegation: None,
            parent: None,
            key: IntentKey::new(key).expect("key"),
            capability: CapabilityName::new(cap).expect("cap"),
            arguments,
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        })
        .await
        .expect("submit");
    for _ in 0..20_000 {
        if let Some(op) = daemon.operation(accepted.operation()).await.expect("op")
            && let OperationState::Settled(terminal) = &op.record.state
        {
            let kind = terminal.kind();
            let reason = match terminal {
                Terminal::Failed(r) | Terminal::Faulted(r) => Some(r.to_string()),
                _ => None,
            };
            return (kind, reason, op);
        }
        clock.advance(SignedDuration::from_millis(5));
        tokio::task::yield_now().await;
    }
    panic!("operation {cap} under {key} never settled");
}

#[tokio::test]
async fn one_forged_instance_exposes_and_converges_guest_and_gateway_upgrades() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let config_dir = home.join(".config").join("somewhere");
    let state_dir = home.join(".local").join("state").join("somewhere");
    std::fs::create_dir_all(&config_dir).expect("config dir");
    std::fs::create_dir_all(&state_dir).expect("state dir");

    let config_path = config_dir.join("forge.yaml");
    std::fs::write(
        &config_path,
        r#"
fleet:
  local_name: s6-test
vpn:
  placement: remote
  mode: managed
  remote_target: gw.s6.ts.net
instances:
  - id: local
    kind: firecracker
"#,
    )
    .expect("write forge.yaml");

    let guest_evidence_path = state_dir.join("guest-upgrade-evidence.jsonl");
    let gateway_evidence_path = state_dir.join("upgrade-evidence.jsonl");

    let config = swd::config::load(&config_path).expect("load config");
    let paths = Paths {
        home: home.clone(),
        socket: state_dir.join("sw-api.sock"),
        store: state_dir.join("swd.db"),
        state: state_dir.clone(),
        config: config_path.clone(),
        control: None,
    };

    let guest = FakeGuest::new("boot-s6-42", "0.1.0", "0.2.0");
    let gateway_runner = Arc::new(FakeGatewayRunner::default());
    let extras = TestExtras {
        guest: guest.clone(),
        runner: gateway_runner.clone(),
        guest_evidence_path: guest_evidence_path.clone(),
        target_guestd_version: "0.2.0".into(),
    };
    let ts: Timestamp = "2026-11-26T12:00:00Z".parse().expect("ts");
    let clock_manual = Arc::new(ManualClock::new(ts));
    let clock: Arc<dyn Clock> = clock_manual.clone();

    let composed = compose_offline(
        &extras,
        &clock,
        &config,
        &paths,
        Running {
            activated: false,
            schedules: false,
        },
    )
    .expect("compose forged");

    assert!(
        composed
            .composition
            .registry
            .get(&CapabilityName::new(names::GUEST_UPGRADE_V1).expect("cap"))
            .is_some(),
        "forged registry must expose guest.upgrade.v1"
    );
    assert!(
        composed
            .composition
            .registry
            .get(&CapabilityName::new(names::GATEWAY_UPGRADE_V1).expect("cap"))
            .is_some(),
        "forged registry must expose gateway.upgrade.v1"
    );
    let local_inst = composed
        .composition
        .instances
        .get(&InstanceId::new("local").expect("id"))
        .expect("local instance");
    assert!(
        local_inst
            .capabilities
            .iter()
            .any(|c| c.as_str() == names::GUEST_UPGRADE_V1),
        "local instance must offer guest.upgrade.v1"
    );

    let started = driver::open(
        &composed.composition,
        Open {
            path: &paths.store,
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(64)),
            clock: clock_manual.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open driver");

    for (name, outcome) in started
        .daemon
        .submit_start_reads(&composed.composition.at_start)
        .await
    {
        outcome.unwrap_or_else(|e| panic!("start read {name} refused: {e}"));
    }

    let (key, roots) = test_signing_key();

    // (a) guest.upgrade.v1: dry_run populates observed version, live swap updates machines View
    //     and preserves boot_id, and post-swap failure rolls back + writes NDJSON evidence.
    let guest_bin_bytes = synthetic_guestd_elf();
    let guest_bin_path = dir.path().join("sw-guestd");
    std::fs::write(&guest_bin_path, &guest_bin_bytes).expect("write guest bin");
    let guest_manifest = json!({
        "schema_version": 2,
        "version": "0.2.0",
        "channel": "stable",
        "commit": "guest222",
        "platforms": {
            "linux-amd64": {
                "components": {
                    "sw-guestd": {
                        "binary": "sw-guestd",
                        "binary_sha256": sha256_hex(&guest_bin_bytes),
                        "size": guest_bin_bytes.len()
                    }
                }
            }
        }
    })
    .to_string();
    let guest_sig = sign_manifest(&key, &guest_manifest);

    let (kind, reason, dry_res) = submit_and_settle(
        &started,
        &clock_manual,
        names::GUEST_UPGRADE_V1,
        "s6-guest-dry-run",
        json!({
            "machine": "firecracker/m1",
            "manifest_json": guest_manifest,
            "manifest_sig": guest_sig,
            "trust_roots": roots,
            "dry_run": true
        }),
    )
    .await;
    assert_eq!(kind, TerminalKind::Succeeded, "reason={reason:?}");
    let dry_out = dry_res.record.result.expect("dry result").output;
    assert_eq!(dry_out["from_version"], json!("0.1.0"));
    assert_eq!(dry_out["update_available"], json!(true));

    let (kind, reason, _) = submit_and_settle(
        &started,
        &clock_manual,
        names::INVENTORY_OBSERVE_V1,
        "s6-inv-before",
        json!({"instance": "local"}),
    )
    .await;
    assert_eq!(kind, TerminalKind::Succeeded, "reason={reason:?}");
    let machines_before = started
        .daemon
        .view(ViewRequest {
            view: "machines".into(),
            ..ViewRequest::default()
        })
        .await
        .expect("machines view");
    assert_eq!(machines_before.rows.len(), 1);
    assert_eq!(
        machines_before.rows[0]["current"]["guestd_version"],
        json!("0.1.0")
    );
    assert_eq!(
        machines_before.rows[0]["current"]["guest_update_available"],
        json!(true)
    );

    let (kind, reason, swap_res) = submit_and_settle(
        &started,
        &clock_manual,
        names::GUEST_UPGRADE_V1,
        "s6-guest-live-swap",
        json!({
            "machine": "firecracker/m1",
            "manifest_json": guest_manifest,
            "manifest_sig": guest_sig,
            "trust_roots": roots,
            "binary": guest_bin_path.display().to_string(),
            "health_timeout_ms": 20
        }),
    )
    .await;
    assert_eq!(kind, TerminalKind::Succeeded, "reason={reason:?}");
    let swap_out = swap_res.record.result.expect("swap result").output;
    assert_eq!(swap_out["upgraded"], json!(true));
    assert_eq!(swap_out["to_version"], json!("0.2.0"));
    assert_eq!(swap_out["boot_id"], json!("boot-s6-42"));
    assert_eq!(swap_out["update_available"], json!(false));

    let (kind, reason, _) = submit_and_settle(
        &started,
        &clock_manual,
        names::INVENTORY_OBSERVE_V1,
        "s6-inv-after",
        json!({"instance": "local"}),
    )
    .await;
    assert_eq!(kind, TerminalKind::Succeeded, "reason={reason:?}");
    let machines_after = started
        .daemon
        .view(ViewRequest {
            view: "machines".into(),
            ..ViewRequest::default()
        })
        .await
        .expect("machines view");
    assert_eq!(
        machines_after.rows[0]["current"]["guestd_version"],
        json!("0.2.0")
    );
    assert_eq!(
        machines_after.rows[0]["current"]["guest_update_available"],
        json!(false)
    );

    *guest.current_version.lock().expect("lock") = "0.1.0".into();
    *guest.fail_post_swap.lock().expect("lock") = true;
    let (fail_kind, fail_reason, _) = submit_and_settle(
        &started,
        &clock_manual,
        names::GUEST_UPGRADE_V1,
        "s6-guest-fail-rollback",
        json!({
            "machine": "firecracker/m1",
            "manifest_json": guest_manifest,
            "manifest_sig": guest_sig,
            "trust_roots": roots,
            "binary": guest_bin_path.display().to_string(),
            "health_timeout_ms": 10
        }),
    )
    .await;
    assert_eq!(fail_kind, TerminalKind::Failed);
    assert_eq!(fail_reason.as_deref(), Some("SW_MACHINE_GUEST_UNREACHABLE"));
    assert_eq!(*guest.current_version.lock().expect("lock"), "0.1.0");
    let guest_ev_raw = std::fs::read_to_string(&guest_evidence_path).expect("guest evidence");
    let guest_ev: Value =
        serde_json::from_str(guest_ev_raw.lines().last().expect("evidence line")).expect("json");
    assert_eq!(guest_ev["schema_version"], json!(1));
    assert_eq!(guest_ev["kind"], json!("guest.upgrade.rolled_back"));
    assert_eq!(guest_ev["boot_id"], json!("boot-s6-42"));
    assert_eq!(guest_ev["target"], json!("firecracker/m1"));
    assert_eq!(guest_ev["rollback_ok"], json!(true));

    // (b) gateway.upgrade.v1: verifies signed manifest + /v1/health and auto-rolls back
    //     on /v1/health failure emitting gateway.upgrade.rolled_back NDJSON evidence.
    let vpnd_bin_bytes = synthetic_vpnd_elf();
    let vpnd_bin_path = dir.path().join("sw-vpnd");
    std::fs::write(&vpnd_bin_path, &vpnd_bin_bytes).expect("write vpnd bin");
    let gw_manifest = json!({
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
                        "binary_sha256": sha256_hex(&vpnd_bin_bytes),
                        "size": vpnd_bin_bytes.len()
                    }
                }
            }
        }
    })
    .to_string();
    let gw_sig = sign_manifest(&key, &gw_manifest);

    let (kind, reason, gw_ok) = submit_and_settle(
        &started,
        &clock_manual,
        names::GATEWAY_UPGRADE_V1,
        "s6-gw-ok",
        json!({
            "manifest_json": gw_manifest,
            "manifest_sig": gw_sig,
            "trust_roots": roots,
            "binary": vpnd_bin_path.display().to_string(),
            "health_timeout_ms": 20
        }),
    )
    .await;
    assert_eq!(kind, TerminalKind::Succeeded, "reason={reason:?}");
    let gw_out = gw_ok.record.result.expect("gw result").output;
    assert_eq!(gw_out["machine"]["upgraded"], json!(true));
    assert_eq!(gw_out["machine"]["to_version"], json!("v1.2.0"));
    assert_eq!(gw_out["machine"]["rolled_back"], json!(false));

    *gateway_runner.health_failing.lock().expect("lock") = true;
    let (gw_fail_kind, gw_fail_reason, _) = submit_and_settle(
        &started,
        &clock_manual,
        names::GATEWAY_UPGRADE_V1,
        "s6-gw-fail-rollback",
        json!({
            "manifest_json": gw_manifest,
            "manifest_sig": gw_sig,
            "trust_roots": roots,
            "binary": vpnd_bin_path.display().to_string(),
            "health_timeout_ms": 10
        }),
    )
    .await;
    assert_eq!(gw_fail_kind, TerminalKind::Failed);
    assert_eq!(gw_fail_reason.as_deref(), Some("SW_VPN_UPGRADE"));
    {
        let cmds = gateway_runner.commands.lock().expect("lock");
        assert!(
            cmds.iter()
                .any(|c| c.join(" ").contains("sw-vpnd.previous")),
            "gateway rollback script must execute"
        );
    }
    let gw_ev_raw = std::fs::read_to_string(&gateway_evidence_path).expect("gateway evidence");
    let gw_ev: Value =
        serde_json::from_str(gw_ev_raw.lines().last().expect("evidence line")).expect("json");
    assert_eq!(gw_ev["schema_version"], json!(1));
    assert_eq!(gw_ev["kind"], json!("gateway.upgrade.rolled_back"));
    assert_eq!(gw_ev["to_version"], json!("v1.2.0"));
    assert_eq!(gw_ev["target"], json!("gw.s6.ts.net"));
    assert_eq!(gw_ev["rollback_ok"], json!(true));
}
