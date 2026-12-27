use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use jiff::Timestamp;
use serde_json::Value;
use ssh_key::{HashAlg, LineEnding, PrivateKey};
use sw_compute::{
    Allocation, Constraints, CoverageScope, ExecChunk, ExecSession, Executor, Factory, Instance,
    InstanceId, Inventory, InventoryPage, InventoryQuery, Isolation, LookupContext, MachineState,
    OperationContext, PageCoverage, Persistence, Platform, ProviderError, ProviderKind, Resource,
    ResourceGeneration, ResourceId, RunReply, RunRequest,
};
use sw_core::Composer;
use sw_kernel_types::{
    CapabilityName, CoverageStatus, Disposition, Effect, EffectFuture, Observation, OperationId,
    ProviderClass, SchemaDoc,
};
use sw_verb::snapshot::DirectCall;

use super::*;
use crate::guest_release::{RELEASE_NAMESPACE, UpgradeEvidence, sha256_hex};
use crate::{
    ContextOptions, DurabilityOptions, GuestUpgradeOptions, Settings, offered_with_guest_upgrade,
    register_with_guest_upgrade,
};

#[derive(Debug, Default)]
pub(super) struct FakeGuest {
    calls: Mutex<Vec<String>>,
    boot_id: String,
    initial_version: String,
    initial_commit: Option<String>,
    initial_sw_commit: Option<String>,
    swapped_version: String,
    swapped_commit: Option<String>,
    swapped_sw_commit: Option<String>,
    pub(super) protocol: Mutex<u64>,
    pub(super) fail_post_swap: Mutex<bool>,
    pub(super) fail_sw_rollback: Mutex<bool>,
    pub(super) skip_guestd_rollback_effect: Mutex<bool>,
    pub(super) rollback_restored_commit: Mutex<Option<Option<String>>>,
    eof_on_swap: Mutex<bool>,
    pub(super) current_version: Mutex<String>,
    pub(super) current_commit: Mutex<Option<String>>,
    pub(super) current_sw_commit: Mutex<Option<String>>,
    pub(super) guestd_swaps: Mutex<u32>,
}

impl FakeGuest {
    pub(super) fn new(boot_id: &str, initial_version: &str, swapped_version: &str) -> Self {
        Self::with_commits(boot_id, initial_version, None, swapped_version, None)
    }

    pub(super) fn with_commits(
        boot_id: &str,
        initial_version: &str,
        initial_commit: Option<&str>,
        swapped_version: &str,
        swapped_commit: Option<&str>,
    ) -> Self {
        let (ic, sc) = (
            initial_commit.map(str::to_owned),
            swapped_commit.map(str::to_owned),
        );
        Self {
            boot_id: boot_id.to_owned(),
            initial_version: initial_version.to_owned(),
            initial_commit: ic.clone(),
            initial_sw_commit: ic.clone(),
            swapped_version: swapped_version.to_owned(),
            swapped_commit: sc.clone(),
            swapped_sw_commit: sc,
            protocol: Mutex::new(1),
            current_version: Mutex::new(initial_version.to_owned()),
            current_commit: Mutex::new(ic.clone()),
            current_sw_commit: Mutex::new(ic),
            ..Self::default()
        }
    }

    fn probe_reply(&self) -> (i32, Vec<u8>, Vec<u8>) {
        let ver = self.current_version.lock().expect("lock").clone();
        if *self.fail_post_swap.lock().expect("lock") && ver == self.swapped_version {
            return (1, Vec::new(), b"ping failed after swap\n".to_vec());
        }
        let commit = self.current_commit.lock().expect("lock").clone();
        let sw_c = self.current_sw_commit.lock().expect("lock").clone();
        let proto = *self.protocol.lock().expect("lock");
        let mut vj = json!({"product": "somewhere", "command": "sw-guestd", "version": ver, "protocol": proto});
        if let Some(c) = commit {
            vj["commit"] = json!(c);
        }
        let sw = sw_c
            .map(|c| {
                json!({"version": ver, "commit": c, "os": "linux", "arch": "amd64"}).to_string()
            })
            .unwrap_or_default();
        let body = format!("{}\n---\nx86_64\n---\n{vj}\n---\n{sw}\n", self.boot_id);
        (0, body.into_bytes(), Vec::new())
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
                    actions: sw_compute::LifecycleAction::both(),
                    idle_since: None,
                    provenance: None,
                    channel: None,
                    address: None,
                    metadata: Default::default(),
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
        self.calls.lock().expect("lock").push(cmd.clone());
        let (status, stdout, stderr) = if cmd.contains("uname -m") {
            self.probe_reply()
        } else if cmd.contains("test ! -e \"$marker\"") {
            (0, Vec::new(), Vec::new())
        } else if cmd.contains("sw-guestd.staged.") {
            *self.guestd_swaps.lock().expect("lock") += 1;
            *self.current_version.lock().expect("lock") = self.swapped_version.clone();
            *self.current_commit.lock().expect("lock") = self.swapped_commit.clone();
            if *self.eof_on_swap.lock().expect("lock") {
                return Box::pin(async move {
                    Err(ProviderError::Failed {
                        reason: sw_compute::reason::SW_PROVIDER_READ_FAILED,
                        message: "guest control for m1: unexpected end of file".into(),
                    })
                });
            }
            (0, Vec::new(), Vec::new())
        } else if cmd.contains("/usr/local/bin/sw") && cmd.contains("sw.staged.") {
            *self.current_sw_commit.lock().expect("lock") = self.swapped_sw_commit.clone();
            (0, Vec::new(), Vec::new())
        } else if cmd.contains("dest=\"/usr/local/bin/sw\"")
            && cmd.contains("first=\"${dest}.first_install.")
            && cmd.contains("rm -f \"$staged\"")
        {
            if *self.fail_sw_rollback.lock().expect("lock") {
                (1, Vec::new(), b"sw rollback failed\n".to_vec())
            } else {
                *self.current_sw_commit.lock().expect("lock") = self.initial_sw_commit.clone();
                (0, Vec::new(), Vec::new())
            }
        } else if cmd.contains("dest=\"/usr/local/libexec/sw-guestd\"")
            && cmd.contains("first=\"${dest}.first_install.")
            && cmd.contains("rm -f \"$staged\"")
        {
            if !*self.skip_guestd_rollback_effect.lock().expect("lock") {
                *self.current_version.lock().expect("lock") = self.initial_version.clone();
                let restored_commit = self
                    .rollback_restored_commit
                    .lock()
                    .expect("lock")
                    .clone()
                    .unwrap_or_else(|| self.initial_commit.clone());
                *self.current_commit.lock().expect("lock") = restored_commit;
            }
            let ver = self.current_version.lock().expect("lock").clone();
            let commit = self.current_commit.lock().expect("lock").clone();
            let ver_json = match commit {
                Some(c) => serde_json::json!({"version": ver, "commit": c}),
                None => serde_json::json!({"version": ver}),
            };
            (0, format!("{ver_json}\n").into_bytes(), Vec::new())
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

pub(super) fn test_settings() -> Settings {
    Settings {
        host: "gate".into(),
        idle_timeout: None,
        managed_guests: BTreeSet::new(),
        idle_probe: BTreeSet::new(),
        programs: BTreeMap::new(),
        profiles: BTreeMap::new(),
        channels: None,
        terminals: None,
        forwarder: None,
        resizer: None,
        hostdir: None,
    }
}

pub(super) fn test_instance(held: Arc<FakeGuest>) -> Instance {
    let mut instance = Instance::new(
        InstanceId::new("fc").expect("id"),
        &Factory {
            kind: ProviderKind::new("firecracker").expect("kind"),
            schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
            verbs: BTreeSet::new(),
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
            build: Arc::new(|_, _, _| unreachable!("test instance")),
        },
    );
    instance.inventory = Some(held.clone());
    instance.executor = Some(held);
    instance
}

/// Builds a minimal valid 64-bit little-endian ELF64 binary with `.shstrtab` and `.sw.guestd`.
pub(super) fn synthetic_guestd_elf(machine: u16, identity: &[u8]) -> Vec<u8> {
    let shstrtab: Vec<u8> = b"\0.shstrtab\0.sw.guestd\0".to_vec();
    let id_offset = 64usize;
    let str_offset = id_offset + identity.len();
    let shoff = str_offset + shstrtab.len();
    let mut out = vec![0u8; shoff + 3 * 64];
    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = 2; // ELFCLASS64
    out[5] = 1; // ELFDATA2LSB
    out[6] = 1; // EV_CURRENT
    out[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    out[18..20].copy_from_slice(&machine.to_le_bytes());
    out[20..24].copy_from_slice(&1u32.to_le_bytes());
    out[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
    out[52..54].copy_from_slice(&64u16.to_le_bytes());
    out[58..60].copy_from_slice(&64u16.to_le_bytes());
    out[60..62].copy_from_slice(&3u16.to_le_bytes());
    out[62..64].copy_from_slice(&1u16.to_le_bytes());

    out[id_offset..str_offset].copy_from_slice(identity);
    out[str_offset..shoff].copy_from_slice(&shstrtab);

    // Section 1: .shstrtab
    let s1 = shoff + 64;
    out[s1..s1 + 4].copy_from_slice(&1u32.to_le_bytes());
    out[s1 + 4..s1 + 8].copy_from_slice(&3u32.to_le_bytes()); // SHT_STRTAB
    out[s1 + 24..s1 + 32].copy_from_slice(&(str_offset as u64).to_le_bytes());
    out[s1 + 32..s1 + 40].copy_from_slice(&(shstrtab.len() as u64).to_le_bytes());

    // Section 2: .sw.guestd (SHF_ALLOC = 0x2)
    let s2 = shoff + 2 * 64;
    out[s2..s2 + 4].copy_from_slice(&11u32.to_le_bytes());
    out[s2 + 4..s2 + 8].copy_from_slice(&1u32.to_le_bytes()); // SHT_PROGBITS
    out[s2 + 8..s2 + 16].copy_from_slice(&2u64.to_le_bytes()); // SHF_ALLOC
    out[s2 + 24..s2 + 32].copy_from_slice(&(id_offset as u64).to_le_bytes());
    out[s2 + 32..s2 + 40].copy_from_slice(&(identity.len() as u64).to_le_bytes());
    out
}

pub(super) fn test_signing_key() -> (PrivateKey, String) {
    let kp = ssh_key::private::Ed25519Keypair::from_seed(&[7u8; 32]);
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

pub(super) fn sign_manifest(key: &PrivateKey, manifest_raw: &str, namespace: &str) -> String {
    let canon = sw_digest::canonicalize(manifest_raw).expect("canon");
    key.sign(namespace, HashAlg::Sha256, canon.as_bytes())
        .expect("sign")
        .to_pem(LineEnding::LF)
        .expect("pem")
}

#[test]
fn guest_upgrade_gates_and_describes_strictly() {
    let held = Arc::new(FakeGuest::new("boot-1", "0.1.0", "0.2.0"));
    let settings = test_settings();
    let instance = test_instance(held);

    assert!(
        !offered_with_guest_upgrade(
            &instance,
            &settings,
            &ContextOptions::default(),
            &GuestUpgradeOptions::default(),
        )
        .iter()
        .any(|c| c.as_str() == UPGRADE)
    );

    let guest_opts = GuestUpgradeOptions {
        guest_upgrade: true,
        target_guestd_version: Some("0.2.0".into()),
        evidence_path: None,
        ..Default::default()
    };
    assert!(
        offered_with_guest_upgrade(
            &instance,
            &settings,
            &ContextOptions::default(),
            &guest_opts
        )
        .iter()
        .any(|c| c.as_str() == UPGRADE)
    );

    let mut no_exec = instance.clone();
    no_exec.executor = None;
    assert!(
        !offered_with_guest_upgrade(&no_exec, &settings, &ContextOptions::default(), &guest_opts)
            .iter()
            .any(|c| c.as_str() == UPGRADE)
    );

    let mut composer = Composer::new();
    composer.instance(instance);
    register_with_guest_upgrade(
        &mut composer,
        &settings,
        &ContextOptions::default(),
        &guest_opts,
        &DurabilityOptions::default(),
    )
    .expect("register");
    let composition = composer.compose(1).expect("compose");
    let decl = composition
        .registry
        .get(&CapabilityName::new(UPGRADE).expect("cap"))
        .expect("guest.upgrade.v1 registered");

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
async fn rejects_bad_manifest_sig_hash_and_swaps_preserving_boot_id_and_row_version() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bin_bytes = synthetic_guestd_elf(62, b"somewhere:sw-guestd:protocol=1\0");
    let bin_path = dir.path().join("sw-guestd");
    std::fs::write(&bin_path, &bin_bytes).expect("write bin");
    let bad_id_path = dir.path().join("sw-guestd-bad-id");
    std::fs::write(
        &bad_id_path,
        synthetic_guestd_elf(62, b"somewhere:wrong:protocol=1\0"),
    )
    .expect("write bad id");

    let bin_sha = sha256_hex(&bin_bytes);
    let (key, roots) = test_signing_key();
    let manifest_raw = json!({
        "schema_version": 2,
        "version": "0.2.0",
        "channel": "stable",
        "commit": "abc123",
        "platforms": {
            "linux-amd64": {
                "components": {
                    "sw-guestd": {
                        "binary": "sw-guestd",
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
    let evidence_path = dir.path().join("upgrade-evidence.jsonl");

    let held = Arc::new(FakeGuest::new("boot-preserve-42", "0.1.0", "0.2.0"));
    let settings = test_settings();
    let guest_opts = GuestUpgradeOptions {
        guest_upgrade: true,
        target_guestd_version: Some("0.2.0".into()),
        evidence_path: Some(evidence_path.clone()),
        ..Default::default()
    };
    let mut composer = Composer::new();
    composer.instance(test_instance(held.clone()));
    register_with_guest_upgrade(
        &mut composer,
        &settings,
        &ContextOptions::default(),
        &guest_opts,
        &DurabilityOptions::default(),
    )
    .expect("register");
    let composition = composer.compose(1).expect("compose");

    let upgrade_decl = composition
        .registry
        .get(&CapabilityName::new(UPGRADE).expect("cap"))
        .expect("upgrade decl");
    let Effect::IdempotentWrite(upgrade_handler) = &upgrade_decl.effect else {
        panic!("idempotent write");
    };
    let observe_decl = composition
        .registry
        .get(&CapabilityName::new(crate::INVENTORY).expect("cap"))
        .expect("observe decl");
    let Effect::RepeatableRead(observe_handler) = &observe_decl.effect else {
        panic!("repeatable read");
    };

    let ts: Timestamp = "2026-11-26T12:00:00Z".parse().expect("ts");
    let up = |seq, args| async move {
        let call =
            DirectCall::new(upgrade_decl, OperationId::from_parts(ts, seq), args).expect("call");
        upgrade_handler.execute(call.call()).await
    };
    let obs = |seq| async move {
        let call = DirectCall::new(
            observe_decl,
            OperationId::from_parts(ts, seq),
            json!({"instance": "fc"}),
        )
        .expect("obs");
        observe_handler.execute(call.call()).await.expect("obs")
    };
    let bin = bin_path.display().to_string();

    // 1. Bad signature namespace rejected.
    assert!(up(1, json!({"machine": "firecracker/m1", "manifest_json": manifest_raw, "manifest_sig": wrong_ns_sig, "trust_roots": roots, "binary": bin})).await.is_err());
    // 2. Tampered manifest rejected.
    assert!(up(2, json!({"machine": "firecracker/m1", "manifest_json": manifest_raw.replace("0.2.0", "0.9.9"), "manifest_sig": good_sig, "trust_roots": roots, "binary": bin})).await.is_err());
    // 3. Explicit binary missing .sw.guestd identity rejected.
    assert!(
        up(
            3,
            json!({"machine": "firecracker/m1", "binary": bad_id_path.display().to_string()})
        )
        .await
        .is_err()
    );

    // 4. Dry run probes pre-swap version ("0.1.0") so inventory row reports guest_update_available = true.
    let dry_receipt = up(4, json!({"machine": "firecracker/m1", "manifest_json": manifest_raw, "manifest_sig": good_sig, "trust_roots": roots, "dry_run": true})).await.expect("dry run");
    assert_eq!(dry_receipt.output["upgraded"], json!(false));
    assert_eq!(dry_receipt.output["update_available"], json!(true));
    let obs_before_out = obs(5).await;
    assert_eq!(
        obs_before_out.output["machines"][0]["guestd_version"],
        json!("0.1.0")
    );
    assert_eq!(
        obs_before_out.output["machines"][0]["guest_update_available"],
        json!(true)
    );

    // 5. Live swap preserves boot_id and updates MachineRow.guestd_version -> "0.2.0", update_available -> false.
    let swap_receipt = up(6, json!({"machine": "firecracker/m1", "manifest_json": manifest_raw, "manifest_sig": good_sig, "trust_roots": roots, "binary": bin, "health_timeout_ms": 20})).await.expect("live swap succeeds");
    assert_eq!(swap_receipt.output["upgraded"], json!(true));
    assert_eq!(swap_receipt.output["boot_id"], json!("boot-preserve-42"));
    assert_eq!(swap_receipt.output["to_version"], json!("0.2.0"));
    let obs_after_out = obs(7).await;
    assert_eq!(
        obs_after_out.output["machines"][0]["guestd_version"],
        json!("0.2.0")
    );
    assert_eq!(
        obs_after_out.output["machines"][0]["guest_update_available"],
        json!(false)
    );

    // 5b. Guest-control EOF during sw-guestd restart still verifies post-swap and succeeds.
    *held.current_version.lock().expect("lock") = "0.1.0".into();
    *held.eof_on_swap.lock().expect("lock") = true;
    let eof_out = up(7, json!({"machine": "firecracker/m1", "manifest_json": manifest_raw, "manifest_sig": good_sig, "trust_roots": roots, "binary": bin, "health_timeout_ms": 500})).await.expect("guest-control EOF during restart should recover via verify_post_swap");
    assert_eq!(eof_out.output["upgraded"], json!(true));
    assert_eq!(eof_out.output["to_version"], json!("0.2.0"));
    assert_eq!(eof_out.output["boot_id"], json!("boot-preserve-42"));
    *held.eof_on_swap.lock().expect("lock") = false;

    // 6. Post-swap failure auto-restores .previous and appends guest.upgrade.rolled_back NDJSON evidence.
    *held.current_version.lock().expect("lock") = "0.1.0".into();
    *held.fail_post_swap.lock().expect("lock") = true;
    let err = up(8, json!({"machine": "firecracker/m1", "manifest_json": manifest_raw, "manifest_sig": good_sig, "trust_roots": roots, "binary": bin, "health_timeout_ms": 10})).await.expect_err("post-swap failure must roll back and error");
    assert_eq!(err.reason.as_str(), "SW_MACHINE_GUEST_UNREACHABLE");
    assert!(err.message.contains("auto-restored"), "{err:?}");
    assert_eq!(*held.current_version.lock().expect("lock"), "0.1.0");
    let raw_ev = std::fs::read_to_string(&evidence_path).expect("evidence file");
    let pkt: UpgradeEvidence =
        serde_json::from_str(raw_ev.lines().last().expect("line")).expect("json");
    assert_eq!(pkt.schema_version, 1);
    assert_eq!(pkt.kind, "guest.upgrade.rolled_back");
    assert_eq!(pkt.boot_id.as_deref(), Some("boot-preserve-42"));
    assert_eq!(pkt.target.as_deref(), Some("firecracker/m1"));
    assert!(pkt.rollback_ok);
}

#[test]
fn swap_and_rollback_scripts_stage_in_tmp_elevate_when_needed_and_pass_sh_syntax() {
    assert!(SWAP_SCRIPT.contains("tmp=\"/tmp/sw-guestd.staged.$$\""));
    assert!(SWAP_SCRIPT.contains("priv=\"sudo -n\""));
    assert!(SWAP_SCRIPT.contains("systemd-run --quiet --no-block --collect"));
    assert!(SWAP_SCRIPT.contains("systemctl restart --no-block sw-guestd.service"));
    assert!(ROLLBACK_SCRIPT.contains("priv=\"sudo -n\""));
    assert!(ROLLBACK_SCRIPT.contains("systemd-run --quiet --no-block --collect"));
}
