use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use jiff::Timestamp;
use serde_json::{Value, json};
use ssh_key::{HashAlg, LineEnding, PrivateKey};
use sw_compute::{
    Allocation, Constraints, CoverageScope, ExecChunk, ExecSession, Executor, Factory, Instance,
    InstanceId, Inventory, InventoryPage, InventoryQuery, Isolation, Lifecycle, LifecycleAction,
    LookupContext, MachineState, OperationContext, PageCoverage, Persistence, Platform,
    ProviderError, ProviderKind, Resource, ResourceGeneration, ResourceId, RunReply, RunRequest,
    TransitionReceipt, TransitionRequest,
};
use sw_core::Composer;
use sw_kernel_types::{
    CapabilityName, CoverageStatus, Disposition, Effect, EffectFuture, Observation, OperationId,
    ProviderClass, SchemaDoc,
};
use sw_verb::snapshot::DirectCall;

use crate::guest_release::{RELEASE_NAMESPACE, sha256_hex};
use crate::{
    ContextOptions, DurabilityOptions, GuestUpgradeOptions, Settings, register_with_guest_upgrade,
};

#[derive(Debug)]
pub(super) struct FakeWakeGuest {
    pub(super) state: Mutex<MachineState>,
    pub(super) boot_id: String,
    pub(super) guestd_version: Mutex<String>,
    pub(super) guestd_commit: Mutex<String>,
    pub(super) sw_version: Mutex<Option<String>>,
    pub(super) sw_commit: Mutex<Option<String>>,
    pub(super) prev_guestd: Mutex<Option<(String, String)>>,
    pub(super) prev_sw: Mutex<Option<Option<(String, String)>>>,
    pub(super) next_guestd_ver: String,
    pub(super) next_guestd_commit: String,
    pub(super) next_sw_ver: String,
    pub(super) next_sw_commit: String,
    pub(super) fail_post_swap_guestd: Mutex<bool>,
    pub(super) fail_disarm: Mutex<bool>,
    pub(super) fail_sw_staging: Mutex<bool>,
    pub(super) stale_sw_previous: Mutex<Option<(String, String)>>,
    pub(super) swap_calls: Mutex<Vec<String>>,
}

impl FakeWakeGuest {
    pub(super) fn new(v1: &str, c1: &str, v2: &str, c2: &str) -> Self {
        Self {
            state: Mutex::new(MachineState::Stopped),
            boot_id: "boot-wake-99".to_owned(),
            guestd_version: Mutex::new(v1.to_owned()),
            guestd_commit: Mutex::new(c1.to_owned()),
            sw_version: Mutex::new(Some(v1.to_owned())),
            sw_commit: Mutex::new(Some(c1.to_owned())),
            prev_guestd: Mutex::new(None),
            prev_sw: Mutex::new(None),
            next_guestd_ver: v2.to_owned(),
            next_guestd_commit: c2.to_owned(),
            next_sw_ver: v2.to_owned(),
            next_sw_commit: c2.to_owned(),
            fail_post_swap_guestd: Mutex::new(false),
            fail_disarm: Mutex::new(false),
            fail_sw_staging: Mutex::new(false),
            stale_sw_previous: Mutex::new(None),
            swap_calls: Mutex::new(Vec::new()),
        }
    }

    fn resource(&self) -> Resource {
        Resource {
            id: ResourceId("res_fc_sleep1".into()),
            name: "sleep1".into(),
            external_id: None,
            state: self.state.lock().expect("lock").clone(),
            generation: ResourceGeneration(5),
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
            metadata: Default::default(),
        }
    }
}

impl Inventory for FakeWakeGuest {
    fn observe<'a>(
        &'a self,
        _query: InventoryQuery,
    ) -> EffectFuture<'a, Result<InventoryPage, ProviderError>> {
        let res = self.resource();
        Box::pin(async move {
            Ok(InventoryPage {
                resources: vec![res],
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

impl Lifecycle for FakeWakeGuest {
    fn transition<'a>(
        &'a self,
        _op: &'a OperationContext,
        request: TransitionRequest,
    ) -> EffectFuture<'a, Result<TransitionReceipt, ProviderError>> {
        let changed = match request.action {
            LifecycleAction::Start => {
                let mut st = self.state.lock().expect("lock");
                let c = *st != MachineState::Running;
                *st = MachineState::Running;
                c
            }
            LifecycleAction::Stop => {
                let mut st = self.state.lock().expect("lock");
                let c = *st != MachineState::Stopped;
                *st = MachineState::Stopped;
                c
            }
        };
        let resource = self.resource();
        Box::pin(async move {
            Ok(TransitionReceipt {
                action: request.action,
                resource,
                changed,
                repeated: false,
                native: json!({}),
            })
        })
    }

    fn adopt<'a>(
        &'a self,
        _op: &'a OperationContext,
        _resource: &'a str,
    ) -> EffectFuture<'a, Result<(), ProviderError>> {
        Box::pin(async { Ok(()) })
    }

    fn reconcile<'a>(
        &'a self,
        _lookup: &'a LookupContext,
        _request: &'a TransitionRequest,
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

impl Executor for FakeWakeGuest {
    fn run<'a>(
        &'a self,
        _op: &'a OperationContext,
        request: RunRequest,
    ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
        let cmd = request.argv.join(" ");
        let (status, stdout, stderr) = if cmd.contains("uname -m") {
            let gv = self.guestd_version.lock().expect("lock").clone();
            let gc = self.guestd_commit.lock().expect("lock").clone();
            if *self.fail_post_swap_guestd.lock().expect("lock") && gv == self.next_guestd_ver {
                (1, Vec::new(), b"broken v2 guestd\n".to_vec())
            } else {
                let sw_part = match (
                    self.sw_version.lock().expect("lock").clone(),
                    self.sw_commit.lock().expect("lock").clone(),
                ) {
                    (Some(sv), Some(sc)) => json!({
                        "version": sv,
                        "commit": sc,
                        "build_date": "2026-12-27T00:00:00Z",
                        "os": "linux",
                        "arch": "amd64",
                        "go_version": "go1.27.5"
                    })
                    .to_string(),
                    _ => String::new(),
                };
                let body = format!(
                    "{}\n---\nx86_64\n---\n{{\"product\":\"somewhere\",\"command\":\"sw-guestd\",\"version\":\"{gv}\",\"commit\":\"{gc}\",\"protocol\":1}}\n---\n{sw_part}\n",
                    self.boot_id
                );
                (0, body.into_bytes(), Vec::new())
            }
        } else if cmd.contains("test ! -e \"$marker\"") {
            if *self.fail_disarm.lock().expect("lock") {
                (1, Vec::new(), b"cannot remove watchdog marker\n".to_vec())
            } else {
                (0, Vec::new(), Vec::new())
            }
        } else if cmd.contains("/usr/local/libexec/sw-guestd") && cmd.contains("sw-guestd.staged.")
        {
            self.swap_calls
                .lock()
                .expect("lock")
                .push("sw-guestd".into());
            let mut gv = self.guestd_version.lock().expect("lock");
            let mut gc = self.guestd_commit.lock().expect("lock");
            *self.prev_guestd.lock().expect("lock") = Some((gv.clone(), gc.clone()));
            *gv = self.next_guestd_ver.clone();
            *gc = self.next_guestd_commit.clone();
            (0, Vec::new(), Vec::new())
        } else if cmd.contains("/usr/local/bin/sw") && cmd.contains("sw.staged.") {
            if *self.fail_sw_staging.lock().expect("lock") {
                (1, Vec::new(), b"staging sw failed before backup\n".to_vec())
            } else {
                self.swap_calls.lock().expect("lock").push("sw".into());
                let mut sv = self.sw_version.lock().expect("lock");
                let mut sc = self.sw_commit.lock().expect("lock");
                let prior = sv.clone().zip(sc.clone());
                *self.prev_sw.lock().expect("lock") = Some(prior);
                *sv = Some(self.next_sw_ver.clone());
                *sc = Some(self.next_sw_commit.clone());
                (0, Vec::new(), Vec::new())
            }
        } else if cmd.contains("dest=\"/usr/local/libexec/sw-guestd\"")
            && cmd.contains("first=\"${dest}.first_install.")
            && cmd.contains("rm -f \"$staged\"")
        {
            if let Some((pv, pc)) = self.prev_guestd.lock().expect("lock").take() {
                *self.guestd_version.lock().expect("lock") = pv;
                *self.guestd_commit.lock().expect("lock") = pc;
            }
            let gv = self.guestd_version.lock().expect("lock").clone();
            let gc = self.guestd_commit.lock().expect("lock").clone();
            (
                0,
                format!("{{\"version\":\"{gv}\",\"commit\":\"{gc}\"}}\n").into_bytes(),
                Vec::new(),
            )
        } else if cmd.contains("dest=\"/usr/local/bin/sw\"")
            && cmd.contains("first=\"${dest}.first_install.")
            && cmd.contains("rm -f \"$staged\"")
        {
            if let Some(prev) = self.prev_sw.lock().expect("lock").take() {
                match prev {
                    Some((pv, pc)) => {
                        *self.sw_version.lock().expect("lock") = Some(pv);
                        *self.sw_commit.lock().expect("lock") = Some(pc);
                    }
                    None => {
                        *self.sw_version.lock().expect("lock") = None;
                        *self.sw_commit.lock().expect("lock") = None;
                    }
                }
            }
            let out = match (
                self.sw_version.lock().expect("lock").clone(),
                self.sw_commit.lock().expect("lock").clone(),
            ) {
                (Some(sv), Some(sc)) => format!(
                    "sw {sv} (commit: {sc}, built: 2026-12-27T00:00:00Z, linux/amd64, go1.27.5)\n"
                ),
                _ => String::new(),
            };
            (0, out.into_bytes(), Vec::new())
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

fn synthetic_guestd_elf(machine: u16) -> Vec<u8> {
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
    out[18..20].copy_from_slice(&machine.to_le_bytes());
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

pub(super) fn test_signing_key() -> (PrivateKey, Value) {
    let kp = ssh_key::private::Ed25519Keypair::from_seed(&[19u8; 32]);
    let priv_key = PrivateKey::from(kp);
    let pub_openssh = priv_key
        .public_key()
        .to_openssh()
        .expect("openssh public key");
    let roots = json!({
        "schema_version": 1,
        "namespace": RELEASE_NAMESPACE,
        "supported_algorithms": ["ssh-ed25519"],
        "rotation_policy": {"min_overlap_days": 30, "revoked_key_ids": []},
        "signers": [{
            "key_id": "wake-test-2026",
            "principal": "release@fairlycertain.dev",
            "algorithm": "ssh-ed25519",
            "status": "active",
            "valid_from": "2026-01-01T00:00:00Z",
            "valid_until": "2028-01-01T00:00:00Z",
            "allowed_signer": format!("release@fairlycertain.dev namespaces=\"{RELEASE_NAMESPACE}\" {pub_openssh}"),
        }]
    });
    (priv_key, roots)
}

pub(super) fn write_release_dir(dir: &std::path::Path, version: &str, commit: &str) -> Value {
    let (key, roots) = test_signing_key();
    let arch_dir = dir.join("linux-amd64");
    std::fs::create_dir_all(&arch_dir).expect("mkdir");
    let guestd_bytes = synthetic_guestd_elf(62);
    let sw_bytes = b"#!/bin/sh\necho sw 0.2.0\n".to_vec();
    std::fs::write(arch_dir.join("sw-guestd"), &guestd_bytes).expect("write guestd");
    std::fs::write(arch_dir.join("sw"), &sw_bytes).expect("write sw");
    let manifest = json!({
        "schema_version": 2,
        "version": version,
        "commit": commit,
        "channel": "canary",
        "platforms": {
            "linux-amd64": {
                "components": {
                    "sw-guestd": {
                        "binary": "sw-guestd",
                        "binary_sha256": sha256_hex(&guestd_bytes),
                        "size": guestd_bytes.len()
                    },
                    "sw": {
                        "binary": "sw",
                        "binary_sha256": sha256_hex(&sw_bytes),
                        "size": sw_bytes.len()
                    }
                }
            }
        }
    });
    let manifest_bytes = serde_json::to_vec_pretty(&manifest).expect("json");
    let canon = sw_digest::canonicalize(std::str::from_utf8(&manifest_bytes).expect("utf8"))
        .expect("canon");
    let sig = key
        .sign(RELEASE_NAMESPACE, HashAlg::Sha256, canon.as_bytes())
        .expect("sign")
        .to_pem(LineEnding::LF)
        .expect("pem");
    std::fs::write(dir.join("release-manifest.json"), &manifest_bytes).expect("write manifest");
    std::fs::write(dir.join("release-manifest.sig"), sig).expect("write sig");
    roots
}

pub(super) fn compose_wake(
    held: Arc<FakeWakeGuest>,
    release_dir: std::path::PathBuf,
    versions_path: std::path::PathBuf,
    evidence_path: std::path::PathBuf,
    trust_roots: Option<Value>,
) -> sw_core::Composition {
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
    instance.lifecycle = Some(held.clone());
    instance.executor = Some(held);

    let settings = Settings {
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
    };
    let guest_opts = GuestUpgradeOptions {
        guest_upgrade: true,
        target_guestd_version: Some("0.2.0".into()),
        evidence_path: Some(evidence_path),
        host_release_dir: Some(release_dir),
        guest_versions_path: Some(versions_path),
        lazy_wake_convergence: true,
        trust_roots,
    };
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
    composer.compose(1).expect("compose")
}

pub(super) async fn run_start(
    comp: &sw_core::Composition,
    ts: Timestamp,
    seq: u128,
) -> sw_kernel_types::Receipt {
    let decl = comp
        .registry
        .get(&CapabilityName::new(crate::START).expect("cap"))
        .expect("start decl");
    let Effect::ReconcilableWrite(h) = &decl.effect else {
        panic!("reconcilable write");
    };
    h.execute(
        DirectCall::new(
            decl,
            OperationId::from_parts(ts, seq),
            json!({"machine": "firecracker/sleep1"}),
        )
        .expect("call")
        .call(),
    )
    .await
    .expect("start succeeds")
}
