//! End-to-end proof that large (> 256 KiB) offload artefacts are durably captured via
//! `offload.capture-artifacts.v1` BEFORE ephemeral sandbox deletion, survive sandbox deletion,
//! enforce `ContextId` isolation, and return verified `artifact_id` receipts.

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use jiff::Timestamp;
use serde_json::{Map, Value, json};
use sw_compute::{
    AbortStagedRequest, Allocation, BillingModel, CommitStagedReply, CommitStagedRequest,
    Constraints, DailySpendTracker, DownloadRangeReply, DownloadRangeRequest, Economics,
    EconomicsSource, Factory, FileTransfer, FileTransferReply, HostPressure, HostPressureSource,
    Instance, InstanceId, Isolation, ManualClock, NetworkScope, OffloadArtifactStore,
    OffloadArtifactWriter, OpenedOffloadArtifact, OperationContext, Persistence, PressureBand,
    ProviderEconomics, ProviderError, ProviderKind, ProviderRefusal, StageWriteReply,
    StageWriteRequest, StoredOffloadArtifact, TransferCapabilities, TransferEntryKind,
    TransferFuture, TransferStatReply, TransferStatRequest, sha256_hex,
    validate_offload_artifact_id,
};
use sw_core::{Composer, DriverConfig, Open, Started, driver};
use sw_family_compute::{OFFLOAD_RUN, Settings, register_with_policy_spend_and_artifacts};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Effect, EffectCall, EffectError, EffectFuture, Execute,
    FoldSpec, Intent, IntentKey, KernelConfig, OperationState, Principal, Receipt, RngIds,
    SchemaDoc, Terminal, ViewDecl,
};

use crate::world::{accepted, rows, settled, until};

#[derive(Debug)]
struct StaticPressure(HostPressure);
impl HostPressureSource for StaticPressure {
    fn pressure(&self) -> HostPressure {
        self.0.clone()
    }
}

#[derive(Debug)]
struct PoolEconomics;
impl Economics for PoolEconomics {
    fn observe(&self) -> EffectFuture<'_, Result<ProviderEconomics, ProviderError>> {
        Box::pin(async {
            Ok(ProviderEconomics {
                currency: "USD".into(),
                billing_model: BillingModel::IncludedPool,
                source: EconomicsSource::Api,
                as_of: None,
                observed_at: Some("2026-12-15T00:00:00Z".into()),
                tiers: Vec::new(),
                allowance: None,
                quotas: None,
                account_scope: Some("scope-pool".into()),
                server_ttl_exempt: true,
                data_locality: None,
                notes: None,
            })
        })
    }
}

/// Synthetic ephemeral sandbox `FileTransfer` whose files are wiped when `deleted` flips true.
#[derive(Debug)]
struct EphemeralSandboxTransfer {
    files: Mutex<BTreeMap<String, Vec<u8>>>,
    deleted: Arc<AtomicBool>,
    events: Arc<Mutex<Vec<String>>>,
}

impl FileTransfer for EphemeralSandboxTransfer {
    fn capabilities(&self) -> TransferCapabilities {
        TransferCapabilities {
            read_range: true,
            write_range: true,
            immutable_read: true,
            source_digest: true,
            staging: true,
            atomic_file_replace: true,
            atomic_tree_swap: false,
            conditional_commit: false,
            durable_resume: false,
            guest_companion: false,
            binary_stream: true,
            sparse_extents: false,
            max_request_bytes: 512 * 1024,
            max_response_bytes: 4 * 1024 * 1024,
            max_parallel: 4,
            network_scope: NetworkScope::LocalOnly,
        }
    }

    fn stat_file<'a>(
        &'a self,
        _op: &'a OperationContext,
        request: TransferStatRequest,
    ) -> TransferFuture<'a, TransferStatReply> {
        Box::pin(async move {
            assert!(
                !self.deleted.load(Ordering::SeqCst),
                "artifact capture attempted AFTER sandbox deletion!"
            );
            self.events
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push("capture".into());
            let files = self.files.lock().unwrap_or_else(PoisonError::into_inner);
            match files.get(&request.path) {
                Some(bytes) => Ok(FileTransferReply::Ok(TransferStatReply {
                    exists: true,
                    kind: Some(TransferEntryKind::Regular),
                    size: bytes.len() as u64,
                    sha256: Some(sha256_hex(bytes)),
                    mode: Some(0o644),
                })),
                None => Ok(FileTransferReply::Ok(TransferStatReply {
                    exists: false,
                    kind: None,
                    size: 0,
                    sha256: None,
                    mode: None,
                })),
            }
        })
    }

    fn download_range<'a>(
        &'a self,
        _op: &'a OperationContext,
        request: DownloadRangeRequest,
    ) -> TransferFuture<'a, DownloadRangeReply> {
        Box::pin(async move {
            assert!(
                !self.deleted.load(Ordering::SeqCst),
                "download_range attempted AFTER sandbox deletion!"
            );
            let files = self.files.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(bytes) = files.get(&request.path) else {
                return Err(ProviderRefusal::new(
                    sw_compute::reason::SW_PROVIDER_TARGET_ABSENT,
                    "absent",
                )
                .into());
            };
            let start = (request.offset as usize).min(bytes.len());
            let end = start
                .saturating_add(request.length as usize)
                .min(bytes.len());
            let slice = bytes[start..end].to_vec();
            let chunk_sha256 = sha256_hex(&slice);
            Ok(FileTransferReply::Ok(DownloadRangeReply {
                data: slice,
                offset: request.offset,
                total_size: bytes.len() as u64,
                eof: end >= bytes.len(),
                chunk_sha256,
            }))
        })
    }

    fn stage_write_range<'a>(
        &'a self,
        _op: &'a OperationContext,
        _request: StageWriteRequest,
    ) -> TransferFuture<'a, StageWriteReply> {
        Box::pin(async { unreachable!("not used in download capture") })
    }

    fn commit_staged_file<'a>(
        &'a self,
        _op: &'a OperationContext,
        _request: CommitStagedRequest,
    ) -> TransferFuture<'a, CommitStagedReply> {
        Box::pin(async { unreachable!("not used in download capture") })
    }

    fn abort_staged_file<'a>(
        &'a self,
        _op: &'a OperationContext,
        _request: AbortStagedRequest,
    ) -> TransferFuture<'a, ()> {
        Box::pin(async { Ok(FileTransferReply::Ok(())) })
    }
}

/// Temp-dir-backed `OffloadArtifactStore` for family integration testing.
#[derive(Debug)]
struct TempDiskArtifactStore {
    root: PathBuf,
    index: Mutex<BTreeMap<String, (String, String, String, u64)>>,
    seq: Mutex<u64>,
}

impl TempDiskArtifactStore {
    fn new(root: PathBuf) -> Self {
        std::fs::create_dir_all(&root).expect("mkdir");
        Self {
            root,
            index: Mutex::new(BTreeMap::new()),
            seq: Mutex::new(0),
        }
    }
}

struct TempWriter {
    root: PathBuf,
    index: Arc<TempDiskArtifactStore>,
    id: String,
    context_id: String,
    path: String,
    buf: Vec<u8>,
}

impl OffloadArtifactWriter for TempWriter {
    fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), String> {
        self.buf.extend_from_slice(chunk);
        Ok(())
    }

    fn commit(
        self: Box<Self>,
        expected_sha256: Option<&str>,
    ) -> Result<StoredOffloadArtifact, String> {
        let got = sha256_hex(&self.buf);
        if let Some(exp) = expected_sha256 {
            let clean = exp.trim().strip_prefix("sha256:").unwrap_or(exp.trim());
            if clean != got {
                return Err(format!("sha256 mismatch: want {clean}, got {got}"));
            }
        }
        let file_path = self.root.join(format!("{}.bin", self.id));
        let mut f = std::fs::File::create(&file_path).map_err(|e| e.to_string())?;
        f.write_all(&self.buf).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        let size = self.buf.len() as u64;
        self.index
            .index
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                self.id.clone(),
                (self.context_id, self.path.clone(), got.clone(), size),
            );
        Ok(StoredOffloadArtifact {
            artifact_id: self.id,
            path: self.path,
            sha256: got,
            size_bytes: size,
        })
    }
}

#[derive(Debug)]
struct SharedTempStore(Arc<TempDiskArtifactStore>);

impl OffloadArtifactStore for SharedTempStore {
    fn begin_write(
        &self,
        context_id: &str,
        declared_path: &str,
    ) -> Result<Box<dyn OffloadArtifactWriter>, String> {
        let mut s = self.0.seq.lock().unwrap_or_else(PoisonError::into_inner);
        *s += 1;
        let id = format!("art_{:032x}", *s);
        Ok(Box::new(TempWriter {
            root: self.0.root.clone(),
            index: self.0.clone(),
            id,
            context_id: context_id.to_owned(),
            path: declared_path.to_owned(),
            buf: Vec::new(),
        }))
    }

    fn open_for_context(
        &self,
        artifact_id: &str,
        context_id: &str,
    ) -> Result<Option<OpenedOffloadArtifact>, String> {
        let idx = self.0.index.lock().unwrap_or_else(PoisonError::into_inner);
        let Some((owner_ctx, path, sha256, size_bytes)) = idx.get(artifact_id) else {
            return Ok(None);
        };
        if owner_ctx != context_id {
            return Ok(None);
        }
        let file = std::fs::File::open(self.0.root.join(format!("{artifact_id}.bin")))
            .map_err(|e| e.to_string())?;
        Ok(Some(OpenedOffloadArtifact {
            artifact_id: artifact_id.to_owned(),
            path: path.clone(),
            sha256: sha256.clone(),
            size_bytes: *size_bytes,
            file,
        }))
    }
}

fn permissive_policy() -> Policy {
    Policy {
        layers: vec![Layer::shipped("test").expect("shipped")],
        ceilings: BTreeMap::new(),
        saved: Saved::new(
            "approvals",
            vec![
                SavedPattern {
                    scope: LayerName::User,
                    principal: "*@*".into(),
                    action: "placement.*".into(),
                    resources: vec!["*".into()],
                    context: Default::default(),
                },
                SavedPattern {
                    scope: LayerName::User,
                    principal: "*@*".into(),
                    action: "offload.*".into(),
                    resources: vec!["*".into()],
                    context: Default::default(),
                },
                SavedPattern {
                    scope: LayerName::User,
                    principal: "*@*".into(),
                    action: "machine.*".into(),
                    resources: vec!["*".into()],
                    context: Default::default(),
                },
            ],
        )
        .expect("saved"),
        evaluator: FoldSpec {
            view: "evaluator".into(),
            key: "/k".into(),
            replace: false,
            stale_seconds: None,
            unavailable_seconds: None,
        }
        .digest()
        .expect("digest"),
    }
}

fn person_intent(key: &str, cap: &str, args: Value) -> Intent {
    Intent {
        principal: "example@gate".parse::<Principal>().expect("principal"),
        delegation: None,
        parent: None,
        key: IntentKey::new(key).expect("key"),
        capability: CapabilityName::new(cap).expect("cap"),
        arguments: args,
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    }
}

#[tokio::test]
async fn large_offload_artifact_survives_ephemeral_sandbox_deletion_with_verified_sha256() {
    // 1.2 MiB (> 256 KiB inline cap) binary payload.
    let payload: Vec<u8> = (0..(1200 * 1024 + 29))
        .map(|i| ((i * 61 + 7) % 256) as u8)
        .collect();
    let expected_hex = sha256_hex(&payload);
    let expected_digest = format!("sha256:{expected_hex}");

    let deleted = Arc::new(AtomicBool::new(false));
    let events = Arc::new(Mutex::new(Vec::<String>::new()));
    let mut initial_files = BTreeMap::new();
    initial_files.insert("/home/dev/repo/dist/large.bin".to_owned(), payload.clone());
    let transfer = Arc::new(EphemeralSandboxTransfer {
        files: Mutex::new(initial_files),
        deleted: deleted.clone(),
        events: events.clone(),
    });

    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(
        "2026-12-15T00:00:00Z".parse().expect("ts"),
    ));
    let artifact_store: Arc<dyn OffloadArtifactStore> = Arc::new(SharedTempStore(Arc::new(
        TempDiskArtifactStore::new(dir.path().join("offload-artifacts")),
    )));

    let make_factory = |kind: &str| Factory {
        kind: ProviderKind::new(kind).expect("kind"),
        schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
        verbs: std::collections::BTreeSet::new(),
        class: sw_kernel::ProviderClass::EvidenceOnly,
        constraints: Constraints {
            architectures: vec!["amd64".into()],
            isolation: Isolation::Vm,
            persistence: Persistence::Persistent,
            max_memory_mib: Some(16_384),
            allocation: Allocation::Allocate,
            hosts: Vec::new(),
            channel: false,
        },
        build: Arc::new(|_, _, _| unreachable!()),
    };

    let mut local = Instance::new(
        InstanceId::new("local").expect("id"),
        &make_factory("local"),
    );
    local.capabilities = vec![CapabilityName::new("machine.start.v1").expect("cap")];
    local.host_pressure = Some(Arc::new(StaticPressure(HostPressure {
        cpu_load_ratio: 1.5,
        mem_available_mib: 2048,
        mem_total_mib: 16384,
        active_heavy_jobs: 3,
        band: PressureBand::Saturated,
        observed_at: Timestamp::UNIX_EPOCH,
    })));
    local.placement.capacity_mib = Some(16_384);

    let mut remote = Instance::new(
        InstanceId::new("exe-eu").expect("id"),
        &make_factory("remote"),
    );
    remote.capabilities = vec![CapabilityName::new("machine.start.v1").expect("cap")];
    remote.economics = Some(Arc::new(PoolEconomics));
    remote.placement.capacity_mib = Some(16_384);
    remote.file_transfer = Some(transfer.clone());

    #[derive(Debug)]
    struct SimpleInventory;
    impl Execute for SimpleInventory {
        fn execute<'a>(
            &'a self,
            call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            let instance = call.arguments["instance"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            Box::pin(async move {
                let mut output = Map::new();
                output.insert("machines".into(), json!([]));
                Ok(Receipt {
                    provider: instance,
                    native: json!({}),
                    output,
                    summary: "ok".into(),
                    resource_generation: None,
                })
            })
        }
    }

    #[derive(Debug)]
    struct OkCreate;
    impl Execute for OkCreate {
        fn execute<'a>(
            &'a self,
            _call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            Box::pin(async {
                Ok(Receipt {
                    provider: "exe-eu".into(),
                    native: json!({}),
                    output: Map::new(),
                    summary: "created".into(),
                    resource_generation: None,
                })
            })
        }
    }

    #[derive(Debug)]
    struct LargeHashExec {
        digest: String,
        events: Arc<Mutex<Vec<String>>>,
    }
    impl Execute for LargeHashExec {
        fn execute<'a>(
            &'a self,
            call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            let argv: Vec<String> = call.arguments["argv"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect();
            let is_hash = argv.iter().any(|a| a == "sw-offload-hash");
            if is_hash {
                assert!(
                    !argv.iter().any(|a| a.contains("base64")),
                    "durable capture must use digest-only hash script without base64: {argv:?}"
                );
            }
            self.events
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(if is_hash { "hash" } else { "exec" }.into());
            let digest = self.digest.clone();
            Box::pin(async move {
                let mut output = Map::new();
                output.insert("status".into(), json!(0));
                if is_hash {
                    output.insert(
                        "stdout".into(),
                        json!(format!(
                            "__sw_root__\t/home/dev/repo\n{digest}\tdist/large.bin\n"
                        )),
                    );
                }
                Ok(Receipt {
                    provider: "exe-eu".into(),
                    native: json!({}),
                    output,
                    summary: "ok".into(),
                    resource_generation: None,
                })
            })
        }
    }

    #[derive(Debug)]
    struct WipingDelete {
        transfer: Arc<EphemeralSandboxTransfer>,
    }
    impl Execute for WipingDelete {
        fn execute<'a>(
            &'a self,
            _call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            self.transfer.deleted.store(true, Ordering::SeqCst);
            self.transfer
                .files
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clear();
            self.transfer
                .events
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push("delete".into());
            Box::pin(async {
                Ok(Receipt {
                    provider: "exe-eu".into(),
                    native: json!({}),
                    output: Map::new(),
                    summary: "deleted".into(),
                    resource_generation: None,
                })
            })
        }
    }

    let mut composer = Composer::new();
    composer.instance(local);
    composer.instance(remote);
    let mut inv = CapabilityDecl::new(
        CapabilityName::new(sw_family_compute::INVENTORY).expect("cap"),
        SchemaDoc::parse(
            r#"{"type":"object","required":["instance"],"properties":{"instance":{"type":"string"}}}"#,
        )
        .expect("in"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
        Effect::RepeatableRead(Arc::new(SimpleInventory)),
        "local",
    );
    inv.instance = Some("/instance".into());
    inv.publishes = vec!["machines".into(), "operation".into()];
    composer.capability(inv);
    let mut machines = ViewDecl::new(
        FoldSpec {
            view: "machines".into(),
            key: "/machine".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        CapabilityName::new(sw_family_compute::INVENTORY).expect("cap"),
        "/machines",
    );
    machines.source = Some("/instance".into());
    composer.fold(machines);
    composer.capability(CapabilityDecl::new(
        CapabilityName::new(sw_names::MACHINE_CREATE_V1).expect("cap"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
        Effect::IdempotentWrite(Arc::new(OkCreate)),
        "exe-eu",
    ));
    composer.capability(CapabilityDecl::new(
        CapabilityName::new(sw_names::MACHINE_EXEC_V1).expect("cap"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
        Effect::IdempotentWrite(Arc::new(LargeHashExec {
            digest: expected_digest.clone(),
            events: events.clone(),
        })),
        "exe-eu",
    ));
    composer.capability(CapabilityDecl::new(
        CapabilityName::new(sw_names::MACHINE_DELETE_V1).expect("cap"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
        Effect::IdempotentWrite(Arc::new(WipingDelete {
            transfer: transfer.clone(),
        })),
        "exe-eu",
    ));

    register_with_policy_spend_and_artifacts(
        &mut composer,
        Settings {
            primary: Some(InstanceId::new("local").expect("id")),
            contract_version: 8,
            follow: false,
        },
        None,
        Arc::new(DailySpendTracker::open(None)),
        Some(artifact_store.clone()),
    )
    .expect("register compute family");

    let composition = composer.compose(1).expect("compose");
    let Started { daemon, thread, .. } = driver::open(
        &composition,
        Open {
            path: &dir.path().join("store.db"),
            policy: permissive_policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(42)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open daemon");

    for inst in ["local", "exe-eu"] {
        let op = accepted(
            &daemon,
            person_intent(
                &format!("inv-{inst}"),
                sw_family_compute::INVENTORY,
                json!({"instance": inst}),
            ),
        )
        .await;
        settled(&daemon, op).await;
    }
    accepted(
        &daemon,
        person_intent(
            "observe-providers",
            sw_family_compute::PROVIDERS_OBSERVE,
            json!({}),
        ),
    )
    .await;
    until(&daemon, "providers view populates", || async {
        rows(&daemon, "providers").await.len() == 2
    })
    .await;

    let op = accepted(
        &daemon,
        person_intent(
            "offload-large-artifact",
            OFFLOAD_RUN,
            json!({
                "workload": "build",
                "command": ["cargo", "build", "--release"],
                "artifacts": ["dist/large.bin"],
                "mode": "remote",
                "memory_mib": 4096,
            }),
        ),
    )
    .await;
    let done = settled(&daemon, op).await;
    assert_eq!(
        done.state,
        OperationState::Settled(Terminal::Succeeded),
        "offload.run.v1 failed: {:?}",
        done.result
    );
    assert!(
        deleted.load(Ordering::SeqCst),
        "ephemeral sandbox must have been deleted"
    );
    assert_eq!(
        *events.lock().unwrap_or_else(PoisonError::into_inner),
        vec!["exec", "hash", "capture", "delete"],
        "capture-artifacts must run strictly between hash-artifacts and machine.delete.v1"
    );

    let res = done.result.as_ref().expect("result");
    let arts = res.output["output_artifacts"]
        .as_array()
        .expect("output_artifacts array");
    assert_eq!(arts.len(), 1);
    assert_eq!(arts[0]["path"], "dist/large.bin");
    assert_eq!(arts[0]["sha256"], expected_digest);
    assert_eq!(arts[0]["size_bytes"], payload.len() as u64);
    assert!(
        arts[0].get("content_base64").is_none(),
        "large artefact must not inline base64 into the kernel log"
    );
    let artifact_id = arts[0]["artifact_id"]
        .as_str()
        .expect("durable artifact_id");
    assert!(validate_offload_artifact_id(artifact_id));

    // Even AFTER the ephemeral sandbox was deleted and wiped, the artefact survives in the
    // owning Context and is hidden from any other Context!
    assert!(
        artifact_store
            .open_for_context(artifact_id, "other-context")
            .expect("cross-context check")
            .is_none()
    );
    let mut opened = artifact_store
        .open_for_context(artifact_id, "default")
        .expect("open durable artifact")
        .expect("artifact must survive sandbox deletion");
    let mut read_back = Vec::new();
    opened.file.read_to_end(&mut read_back).expect("read");
    assert_eq!(read_back, payload);
    assert_eq!(opened.sha256, expected_hex);

    // Distinctive sentinel slice from payload (raw, base64 at all 3 alignments, and hex) MUST NOT
    // appear in SQLite store bytes OR WAL/SHM sidecar files!
    let sentinel = &payload[0..32];
    let hex_sentinel: String = sentinel.iter().map(|b| format!("{b:02x}")).collect();
    let b64_enc = |slice: &[u8]| -> String {
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(slice.len().div_ceil(3) * 4);
        for chunk in slice.chunks(3) {
            let n = (u32::from(chunk[0]) << 16)
                | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
                | u32::from(*chunk.get(2).unwrap_or(&0));
            for i in 0..4 {
                if i <= chunk.len() {
                    out.push(char::from(A[((n >> (18 - 6 * i)) & 63) as usize]));
                } else {
                    out.push('=');
                }
            }
        }
        out
    };
    let b64_0 = b64_enc(&payload[0..30]);
    let b64_1 = b64_enc(&payload[1..31]);
    let b64_2 = b64_enc(&payload[2..32]);
    for suffix in ["store.db", "store.db-wal", "store.db-shm"] {
        let p = dir.path().join(suffix);
        if !p.exists() {
            continue;
        }
        let db_bytes = std::fs::read(&p).expect("read sqlite file");
        assert!(
            !db_bytes.windows(sentinel.len()).any(|w| w == sentinel),
            "raw artifact payload bytes must never be stored in {suffix}"
        );
        for encoded in [
            b64_0.as_bytes(),
            b64_1.as_bytes(),
            b64_2.as_bytes(),
            hex_sentinel.as_bytes(),
        ] {
            assert!(
                !db_bytes.windows(encoded.len()).any(|w| w == encoded),
                "encoded artifact payload bytes must never be stored in {suffix}"
            );
        }
    }

    // Manually forged capture child targeting an unrelated machine under the offload parent
    // MUST fail BEFORE touching the provider (zero extra capture events).
    let events_before = events.lock().unwrap_or_else(PoisonError::into_inner).len();
    let mut forged = person_intent(
        "forged-capture",
        sw_family_compute::OFFLOAD_CAPTURE_ARTIFACTS,
        json!({
            "instance": "exe-eu",
            "machine": "exe-eu/unrelated-sandbox",
            "checkout_dir": "/home/dev/repo",
            "artifacts": [{
                "path": "dist/large.bin",
                "sha256": expected_digest,
            }],
        }),
    );
    forged.parent = Some(op);
    if let Ok(sw_kernel::Submitted::Accepted {
        operation: forged_op,
        ..
    }) = daemon.submit(forged).await
    {
        let forged_done = settled(&daemon, forged_op).await;
        assert_ne!(
            forged_done.state,
            OperationState::Settled(Terminal::Succeeded),
            "forged capture child must not succeed"
        );
    }
    assert_eq!(
        events.lock().unwrap_or_else(PoisonError::into_inner).len(),
        events_before,
        "forged capture child must be refused before any provider call"
    );

    daemon.stop();
    let _ = thread.join();
}
