//! Loopback integration tests for Protocol 2 subprocess role adapters:
//! `RemoteTicketSource`, `RemoteCodeHost`, `RemoteArtifactRegistry`, `RoleSession`,
//! `serve_ticket`, `serve_code`, `serve_registry`, and `serve_roles_with`.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use sw_bundle::code_role::{
    BranchReceipt, BranchRequest, ChangeRequest, CodeDescribe, CodeKind, CodeLookupResult,
    CodeRole, CodeVerb, DynCodeHost, PipelineRun, ProposeRequest, RepositoryRef,
};
use sw_bundle::frame::{self, Conn, Inbox, RpcError};
use sw_bundle::limit::Limit;
use sw_bundle::registry_role::{
    ArtifactLocation, DynArtifactRegistry, PublishRequest, PublishedVersion, RegistryDescribe,
    RegistryKind, RegistryLookupResult, RegistryRole, RegistryVerb,
};
use sw_bundle::remote::{BUSY, NOT_RUNNING};
use sw_bundle::role_wire::role_operation_id;
use sw_bundle::serve::{
    RoleDeps, RoleRouter, current_trace, serve_code, serve_registry, serve_roles_with, serve_ticket,
};
use sw_bundle::ticket_role::{
    DynTicketSource, TicketDescribe, TicketKind, TicketLink, TicketLookupResult, TicketRecord,
    TicketRef, TicketRole, TicketSearchQuery, TicketVerb,
};
use sw_bundle::wire::{PART, PROTOCOL, WireTrace, span_id, trace_id};
use sw_bundle::{
    Forbidden, RemoteArtifactRegistry, RemoteCodeHost, RemoteTicketSource, RoleSession,
    RoleSessionOptions,
};
use sw_compute::{
    Clock, HttpRequest, HttpResponse, ManualClock, ProcessError, ProviderError, Transfer, UnixHttp,
    reason,
};
use sw_kernel_types::{EffectFuture, OperationId, ProviderClass};
use tokio::io::BufReader;
use tokio::sync::{Notify, Semaphore};

const BROKER_SOCKET: &str = "/run/role-broker.sock";

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Handle to a served role loopback task, allowing deterministic mid-flight crash simulation.
struct RoleLooped {
    task: tokio::task::JoinHandle<()>,
    router: tokio::task::JoinHandle<()>,
}

impl RoleLooped {
    fn kill(&self) {
        self.task.abort();
    }
}

impl Drop for RoleLooped {
    fn drop(&mut self) {
        self.task.abort();
        self.router.abort();
    }
}

fn route_role(
    session: RoleSession,
    conn: Conn,
    mut inbox: Inbox,
    epoch: u64,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(request) = inbox.requests.recv().await {
            let id = request.id;
            let method = request.method.clone();
            if !session.serve(epoch, &request) {
                let _ = conn.answer(
                    id,
                    Err(RpcError {
                        code: frame::METHOD_NOT_FOUND,
                        message: format!("{method} is not served"),
                        data: None,
                    }),
                );
            }
        }
        session.detach(epoch);
    })
}

async fn attach_served<F, Fut>(
    session: &RoleSession,
    in_flight: usize,
    broker: Option<&str>,
    serve_fn: F,
) -> (RoleLooped, Value)
where
    F: FnOnce(tokio::io::DuplexStream, tokio::io::DuplexStream) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<(), String>> + Send + 'static,
{
    let (to_process, from_daemon) = tokio::io::duplex(1 << 20);
    let (to_daemon, from_process) = tokio::io::duplex(1 << 20);
    let task = tokio::spawn(async move {
        let _ = serve_fn(from_daemon, to_daemon).await;
    });
    let (conn, inbox) = Conn::open(BufReader::new(from_process), to_process);
    let mut hello_params = json!({"protocol": {"min": frame::MIN_VERSION, "max": frame::VERSION}});
    if let Some(socket) = broker {
        hello_params["broker"] = json!(socket);
    }
    let hello = conn
        .call(frame::HELLO, hello_params)
        .await
        .expect("hello succeeded");
    assert_eq!(hello["protocol"].as_i64(), Some(PROTOCOL));
    let probe = conn.call(frame::PROBE, json!({})).await.expect("probe");
    assert_eq!(probe["ready"], true);
    let generation = hello["bundle"].as_str().unwrap_or("gen").to_owned();
    let epoch = session.attach(
        conn.clone(),
        Arc::new(Limit::new(in_flight)),
        generation,
        None,
    );
    assert_eq!(session.active_epoch(), Some(epoch));
    let router = route_role(session.clone(), conn, inbox, epoch);
    (RoleLooped { task, router }, hello)
}

// ---------------------------------------------------------------------------
// In-memory shared backing stores (persist across simulated subprocess crashes)
// ---------------------------------------------------------------------------

struct CrashGate {
    crash_next: AtomicBool,
    kill_handle: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    hold_next: AtomicBool,
    entered: Notify,
    release: Semaphore,
}

impl Default for CrashGate {
    fn default() -> Self {
        Self::new()
    }
}

impl CrashGate {
    fn new() -> Self {
        Self {
            crash_next: AtomicBool::new(false),
            kill_handle: Mutex::default(),
            hold_next: AtomicBool::new(false),
            entered: Notify::new(),
            release: Semaphore::new(0),
        }
    }

    fn arm_crash(&self, killer: Arc<dyn Fn() + Send + Sync>) {
        *lock(&self.kill_handle) = Some(killer);
        self.crash_next.store(true, Ordering::SeqCst);
    }

    async fn maybe_crash(&self) {
        if self.crash_next.swap(false, Ordering::SeqCst) {
            if let Some(killer) = lock(&self.kill_handle).take() {
                killer();
            }
            std::future::pending::<()>().await;
        }
    }

    async fn maybe_hold(&self) {
        if self.hold_next.swap(false, Ordering::SeqCst) {
            self.entered.notify_one();
            let _permit = self.release.acquire().await;
        }
    }
}

#[derive(Default)]
struct TicketStore {
    links: Mutex<BTreeMap<(String, String), TicketLink>>,
    link_calls: AtomicUsize,
    traces: Mutex<Vec<WireTrace>>,
    clock_times: Mutex<Vec<Timestamp>>,
    custom_title: Mutex<Option<String>>,
    fail_with: Mutex<Option<ProviderError>>,
    read_crash: CrashGate,
    write_crash: CrashGate,
    lookup_crash: CrashGate,
}

#[derive(Clone)]
struct FakeTicketKind {
    store: Arc<TicketStore>,
    deps: Option<RoleDeps>,
}

impl std::fmt::Debug for FakeTicketKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FakeTicketKind")
    }
}

impl TicketKind for FakeTicketKind {
    const NAME: &'static str = "fake-tickets";
    const VERBS: &'static [TicketVerb] = TicketVerb::ALL;

    fn describe(&self) -> TicketDescribe {
        TicketDescribe {
            kind: Self::NAME.into(),
            verbs: Self::VERBS.to_vec(),
            class: ProviderClass::EvidenceOnly,
        }
    }

    async fn resolve(&self, key_or_url: &str) -> Result<TicketRef, ProviderError> {
        if let Some(deps) = &self.deps {
            lock(&self.store.clock_times).push(deps.clock.now());
            if let Some(broker) = deps.broker() {
                let res = deps
                    .http
                    .request(HttpRequest {
                        socket: broker,
                        method: "GET".into(),
                        path: format!("/tickets/{key_or_url}"),
                        headers: Vec::new(),
                        body: None,
                        timeout: SignedDuration::from_secs(5),
                        limit: 1 << 20,
                        transfer: Transfer::InMemory,
                    })
                    .await
                    .map_err(|e| ProviderError::Failed {
                        reason: reason::SW_PROVIDER_READ_FAILED,
                        message: e.to_string(),
                    })?;
                assert_eq!(res.status, 200);
            }
        }
        Ok(TicketRef {
            source: "fake-tickets".into(),
            id: format!("id-{key_or_url}"),
            canonical_key: key_or_url.to_owned(),
            web_url: Some(format!("https://tickets.example/{key_or_url}")),
        })
    }

    async fn read(&self, ticket_id: &str) -> Result<TicketRecord, ProviderError> {
        self.store.read_crash.maybe_hold().await;
        self.store.read_crash.maybe_crash().await;
        if let Some(err) = lock(&self.store.fail_with).take() {
            return Err(err);
        }
        let title = lock(&self.store.custom_title)
            .clone()
            .unwrap_or_else(|| format!("Ticket {ticket_id}"));
        let links = lock(&self.store.links)
            .iter()
            .filter(|((id, _), _)| id == ticket_id)
            .map(|(_, l)| l.clone())
            .collect();
        Ok(TicketRecord {
            id: ticket_id.to_owned(),
            canonical_key: ticket_id.to_owned(),
            title,
            state: "open".into(),
            project: Some("INT".into()),
            components: vec!["core".into()],
            links,
            revision: "rev-1".into(),
            web_url: Some(format!("https://tickets.example/{ticket_id}")),
        })
    }

    async fn search(&self, query: &TicketSearchQuery) -> Result<Vec<TicketRecord>, ProviderError> {
        let count = query.limit.unwrap_or(2);
        Ok((0..count)
            .map(|i| TicketRecord {
                id: format!("INT-{}", i + 1),
                canonical_key: format!("INT-{}", i + 1),
                title: format!("Match {} #{i}", query.query),
                state: "open".into(),
                project: Some("INT".into()),
                components: Vec::new(),
                links: Vec::new(),
                revision: format!("r{i}"),
                web_url: None,
            })
            .collect())
    }

    async fn link(
        &self,
        _attempt_key: &str,
        ticket_id: &str,
        link: &TicketLink,
    ) -> Result<TicketLink, ProviderError> {
        self.store.link_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(trace) = current_trace() {
            lock(&self.store.traces).push(trace);
        }
        lock(&self.store.links).insert((ticket_id.to_owned(), link.url.clone()), link.clone());
        self.store.write_crash.maybe_hold().await;
        self.store.write_crash.maybe_crash().await;
        Ok(link.clone())
    }

    async fn lookup(
        &self,
        ticket_id: &str,
        url: &str,
    ) -> Result<TicketLookupResult, ProviderError> {
        self.store.lookup_crash.maybe_crash().await;
        Ok(
            match lock(&self.store.links).get(&(ticket_id.to_owned(), url.to_owned())) {
                Some(link) => TicketLookupResult::Linked(link.clone()),
                None => TicketLookupResult::Absent,
            },
        )
    }
}

#[derive(Default)]
struct CodeStore {
    branches: Mutex<BTreeMap<String, BranchReceipt>>,
    changes: Mutex<BTreeMap<String, ChangeRequest>>,
    branch_calls: AtomicUsize,
    propose_calls: AtomicUsize,
    traces: Mutex<Vec<WireTrace>>,
    read_crash: CrashGate,
    write_crash: CrashGate,
}

#[derive(Clone)]
struct FakeCodeKind {
    store: Arc<CodeStore>,
}

impl std::fmt::Debug for FakeCodeKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FakeCodeKind")
    }
}

impl CodeKind for FakeCodeKind {
    const NAME: &'static str = "fake-code";
    const VERBS: &'static [CodeVerb] = CodeVerb::ALL;

    fn describe(&self) -> CodeDescribe {
        CodeDescribe {
            kind: Self::NAME.into(),
            verbs: Self::VERBS.to_vec(),
            class: ProviderClass::EvidenceOnly,
        }
    }

    async fn resolve(&self, repository: &str) -> Result<RepositoryRef, ProviderError> {
        Ok(RepositoryRef {
            repository: repository.to_owned(),
            https_url: format!("https://git.example/{repository}.git"),
            ssh_url: format!("git@git.example:{repository}.git"),
            default_branch: "main".into(),
            web_url: format!("https://git.example/{repository}"),
            broker_destination: Some("git-api".into()),
        })
    }

    async fn branch(
        &self,
        attempt_key: &str,
        request: &BranchRequest,
    ) -> Result<BranchReceipt, ProviderError> {
        self.store.branch_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(trace) = current_trace() {
            lock(&self.store.traces).push(trace);
        }
        let receipt = BranchReceipt {
            repository: request.repository.clone(),
            branch: request.branch.clone(),
            head: format!("sha-{}", request.base),
            created: true,
        };
        lock(&self.store.branches).insert(attempt_key.to_owned(), receipt.clone());
        self.store.write_crash.maybe_crash().await;
        Ok(receipt)
    }

    async fn propose(
        &self,
        attempt_key: &str,
        request: &ProposeRequest,
    ) -> Result<ChangeRequest, ProviderError> {
        self.store.propose_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(trace) = current_trace() {
            lock(&self.store.traces).push(trace);
        }
        let change = ChangeRequest {
            id: "mr-42".into(),
            repository: request.repository.clone(),
            title: request.title.clone(),
            state: "open".into(),
            source_branch: request.branch.clone(),
            target_branch: request.base.clone(),
            head: "deadbeef".into(),
            web_url: format!(
                "https://git.example/{}/-/merge_requests/42",
                request.repository
            ),
            approved: true,
            pipeline_ids: vec!["pipe-101".into()],
        };
        lock(&self.store.changes).insert(attempt_key.to_owned(), change.clone());
        self.store.write_crash.maybe_crash().await;
        Ok(change)
    }

    async fn changes(&self, repository: &str) -> Result<Vec<ChangeRequest>, ProviderError> {
        Ok(lock(&self.store.changes)
            .values()
            .filter(|c| c.repository == repository)
            .cloned()
            .collect())
    }

    async fn pipelines(
        &self,
        repository: &str,
        reference: &str,
    ) -> Result<Vec<PipelineRun>, ProviderError> {
        self.store.read_crash.maybe_crash().await;
        Ok(vec![PipelineRun {
            id: "pipe-101".into(),
            repository: repository.to_owned(),
            reference: reference.to_owned(),
            state: "success".into(),
            web_url: Some(format!("https://git.example/{repository}/-/pipelines/101")),
            jobs: vec!["build".into(), "test".into()],
            published_versions: vec!["1.2.3".into()],
        }])
    }

    async fn lookup(&self, attempt_key: &str) -> Result<CodeLookupResult, ProviderError> {
        if let Some(branch) = lock(&self.store.branches).get(attempt_key).cloned() {
            return Ok(CodeLookupResult::Branch(branch));
        }
        if let Some(change) = lock(&self.store.changes).get(attempt_key).cloned() {
            return Ok(CodeLookupResult::Change(change));
        }
        Ok(CodeLookupResult::Absent)
    }
}

#[derive(Default)]
struct RegistryStore {
    published: Mutex<BTreeMap<String, (ArtifactLocation, Vec<u8>)>>,
    publish_calls: AtomicUsize,
    traces: Mutex<Vec<WireTrace>>,
    custom_name: Mutex<Option<String>>,
    write_crash: CrashGate,
}

#[derive(Clone)]
struct FakeRegistryKind {
    store: Arc<RegistryStore>,
}

impl std::fmt::Debug for FakeRegistryKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FakeRegistryKind")
    }
}

impl RegistryKind for FakeRegistryKind {
    const NAME: &'static str = "fake-registry";
    const VERBS: &'static [RegistryVerb] = RegistryVerb::ALL;

    fn describe(&self) -> RegistryDescribe {
        RegistryDescribe {
            kind: Self::NAME.into(),
            verbs: Self::VERBS.to_vec(),
            class: ProviderClass::EvidenceOnly,
        }
    }

    async fn resolve(&self, name: &str, version: &str) -> Result<ArtifactLocation, ProviderError> {
        let effective_name = lock(&self.store.custom_name)
            .clone()
            .unwrap_or_else(|| name.to_owned());
        Ok(ArtifactLocation {
            name: effective_name.clone(),
            version: version.to_owned(),
            digest: format!("sha256:{effective_name}-{version}"),
            url: format!("https://registry.example/{effective_name}/{version}"),
            broker_destination: Some("registry-api".into()),
        })
    }

    async fn observe(&self, name: &str) -> Result<Vec<PublishedVersion>, ProviderError> {
        Ok(lock(&self.store.published)
            .values()
            .filter(|(loc, _)| loc.name == name)
            .map(|(loc, _)| PublishedVersion {
                name: loc.name.clone(),
                version: loc.version.clone(),
                digest: loc.digest.clone(),
                source_ref: Some("refs/heads/main".into()),
            })
            .collect())
    }

    async fn publish(
        &self,
        _attempt_key: &str,
        request: &PublishRequest,
    ) -> Result<ArtifactLocation, ProviderError> {
        self.store.publish_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(trace) = current_trace() {
            lock(&self.store.traces).push(trace);
        }
        let loc = ArtifactLocation {
            name: request.name.clone(),
            version: request.version.clone(),
            digest: request.digest.clone(),
            url: format!(
                "https://registry.example/{}/{}",
                request.name, request.version
            ),
            broker_destination: Some("registry-api".into()),
        };
        lock(&self.store.published)
            .insert(request.digest.clone(), (loc.clone(), request.bytes.clone()));
        self.store.write_crash.maybe_crash().await;
        Ok(loc)
    }

    async fn lookup(&self, digest: &str) -> Result<RegistryLookupResult, ProviderError> {
        Ok(match lock(&self.store.published).get(digest) {
            Some((loc, _)) => RegistryLookupResult::Published(loc.clone()),
            None => RegistryLookupResult::Absent,
        })
    }
}

/// Fake broker UnixHttp endpoint recording requests for `deps.http` verification.
#[derive(Debug, Default)]
struct FakeBroker {
    paths: Mutex<Vec<String>>,
}

impl UnixHttp for FakeBroker {
    fn request(
        &self,
        request: HttpRequest,
    ) -> EffectFuture<'_, Result<HttpResponse, ProcessError>> {
        let path = request.path.clone();
        lock(&self.paths).push(path);
        Box::pin(async move {
            Ok(HttpResponse {
                status: 200,
                headers: Vec::new(),
                body: b"{\"ok\":true}".to_vec(),
            })
        })
    }
}

fn full_ticket_role() -> TicketRole {
    TicketRole {
        bundle: "acme-pack".into(),
        describe: TicketDescribe {
            kind: "fake-tickets".into(),
            verbs: TicketVerb::ALL.to_vec(),
            class: ProviderClass::EvidenceOnly,
        },
    }
}

fn full_code_role() -> CodeRole {
    CodeRole {
        bundle: "acme-pack".into(),
        describe: CodeDescribe {
            kind: "fake-code".into(),
            verbs: CodeVerb::ALL.to_vec(),
            class: ProviderClass::EvidenceOnly,
        },
    }
}

fn full_registry_role() -> RegistryRole {
    RegistryRole {
        bundle: "acme-pack".into(),
        describe: RegistryDescribe {
            kind: "fake-registry".into(),
            verbs: RegistryVerb::ALL.to_vec(),
            class: ProviderClass::EvidenceOnly,
        },
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ticket_code_and_registry_round_trip_all_verbs_and_chunked_publish() {
    // 1. Ticket role over serve_ticket
    let ticket_store = Arc::new(TicketStore::default());
    let ticket_session = RoleSession::new("ticket-bundle", Forbidden::default());
    let ts_clone = ticket_store.clone();
    let (_ticket_looped, hello) = attach_served(&ticket_session, 4, None, move |r, w| {
        serve_ticket(
            FakeTicketKind {
                store: ts_clone,
                deps: None,
            },
            r,
            w,
        )
    })
    .await;
    assert_eq!(hello["ticket_role"]["kind"], "fake-tickets");

    let tickets: Arc<dyn DynTicketSource> =
        Arc::new(RemoteTicketSource::new(full_ticket_role(), ticket_session));
    assert_eq!(tickets.kind(), "fake-tickets");
    let resolved = tickets.resolve("INT-100").await.expect("resolve");
    assert_eq!(resolved.canonical_key, "INT-100");
    assert_eq!(resolved.id, "id-INT-100");

    let op_id: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S0".parse().expect("op");
    let link = TicketLink {
        url: "https://git.example/mr/42".into(),
        title: "Fix bug".into(),
    };
    let linked = tickets
        .link(&format!("{op_id}:0:1"), "INT-100", &link)
        .await
        .expect("link");
    assert_eq!(linked, link);
    assert_eq!(
        tickets
            .lookup("INT-100", "https://git.example/mr/42")
            .await
            .expect("lookup linked"),
        TicketLookupResult::Linked(link.clone())
    );
    assert_eq!(
        tickets
            .lookup("INT-100", "https://git.example/mr/999")
            .await
            .expect("lookup absent"),
        TicketLookupResult::Absent
    );
    let record = tickets.read("INT-100").await.expect("read");
    assert_eq!(record.links, vec![link]);
    let found = tickets
        .search(&TicketSearchQuery {
            query: "core".into(),
            limit: Some(3),
        })
        .await
        .expect("search");
    assert_eq!(found.len(), 3);
    // Verify deterministic WireTrace reached the TicketKind implementation.
    let traces = lock(&ticket_store.traces).clone();
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].operation_id, op_id);
    assert_eq!(traces[0].trace_id, trace_id(op_id));
    assert_eq!(traces[0].span_id, span_id(op_id));

    // 2. Code role over serve_code (including DynCodeHost::pipelines)
    let code_store = Arc::new(CodeStore::default());
    let code_session = RoleSession::new("code-bundle", Forbidden::default());
    let cs_clone = code_store.clone();
    let (_code_looped, hello) = attach_served(&code_session, 4, None, move |r, w| {
        serve_code(FakeCodeKind { store: cs_clone }, r, w)
    })
    .await;
    assert_eq!(hello["code_role"]["kind"], "fake-code");

    let code: Arc<dyn DynCodeHost> = Arc::new(RemoteCodeHost::new(full_code_role(), code_session));
    assert_eq!(code.kind(), "fake-code");
    let repo = code.resolve("org/app").await.expect("code resolve");
    assert_eq!(repo.default_branch, "main");

    let branch_receipt = code
        .branch(
            "code-branch-1",
            &BranchRequest {
                repository: "org/app".into(),
                branch: "feat/x".into(),
                base: "main".into(),
            },
        )
        .await
        .expect("branch");
    assert!(branch_receipt.created);
    assert_eq!(
        code.lookup("code-branch-1").await.expect("lookup branch"),
        CodeLookupResult::Branch(branch_receipt)
    );

    let proposed = code
        .propose(
            "code-propose-1",
            &ProposeRequest {
                repository: "org/app".into(),
                branch: "feat/x".into(),
                base: "main".into(),
                title: "Add feature X".into(),
                body: "Details".into(),
            },
        )
        .await
        .expect("propose");
    assert_eq!(proposed.id, "mr-42");
    assert_eq!(
        code.lookup("code-propose-1").await.expect("lookup change"),
        CodeLookupResult::Change(proposed.clone())
    );
    assert_eq!(
        code.lookup("never-ran").await.expect("lookup absent"),
        CodeLookupResult::Absent
    );
    let changes = code.changes("org/app").await.expect("changes");
    assert_eq!(changes, vec![proposed]);

    let pipelines = code
        .pipelines("org/app", "feat/x")
        .await
        .expect("DynCodeHost::pipelines");
    assert_eq!(pipelines.len(), 1);
    assert_eq!(pipelines[0].id, "pipe-101");
    assert_eq!(pipelines[0].published_versions, vec!["1.2.3"]);

    // 3. Registry role over serve_registry (both inline <= PART and streamed > PART!)
    let reg_store = Arc::new(RegistryStore::default());
    let reg_session = RoleSession::new("registry-bundle", Forbidden::default());
    let rs_clone = reg_store.clone();
    let (_reg_looped, hello) = attach_served(&reg_session, 4, None, move |r, w| {
        serve_registry(FakeRegistryKind { store: rs_clone }, r, w)
    })
    .await;
    assert_eq!(hello["registry_role"]["kind"], "fake-registry");

    let registry: Arc<dyn DynArtifactRegistry> = Arc::new(RemoteArtifactRegistry::new(
        full_registry_role(),
        reg_session,
    ));
    assert_eq!(registry.kind(), "fake-registry");

    let resolved_art = registry
        .resolve("my-pkg", "1.0.0")
        .await
        .expect("registry resolve");
    assert_eq!(resolved_art.name, "my-pkg");

    // Inline publish (<= PART)
    let small_bytes = b"small-tarball-bytes".to_vec();
    let small_loc = registry
        .publish(
            "pub-small",
            &PublishRequest {
                name: "my-pkg".into(),
                version: "1.0.1".into(),
                digest: "sha256:small".into(),
                source_ref: Some("refs/heads/main".into()),
                bytes: small_bytes.clone(),
            },
        )
        .await
        .expect("inline publish");
    assert_eq!(small_loc.digest, "sha256:small");

    // Multi-chunk streamed publish (> PART: 2.5 MiB = 3 chunks)
    let large_len = PART * 2 + PART / 2;
    let large_bytes: Vec<u8> = (0..large_len).map(|i| (i % 251) as u8).collect();
    let large_loc = registry
        .publish(
            "pub-large",
            &PublishRequest {
                name: "my-pkg".into(),
                version: "1.0.2".into(),
                digest: "sha256:large".into(),
                source_ref: None,
                bytes: large_bytes.clone(),
            },
        )
        .await
        .expect("chunked publish");
    assert_eq!(large_loc.digest, "sha256:large");

    // Confirm exact byte-for-byte payload arrival on the process side.
    {
        let published = lock(&reg_store.published);
        assert_eq!(published["sha256:small"].1, small_bytes);
        assert_eq!(published["sha256:large"].1, large_bytes);
    }

    let observed = registry.observe("my-pkg").await.expect("observe");
    assert_eq!(observed.len(), 2);
    assert_eq!(
        registry.lookup("sha256:large").await.expect("lookup large"),
        RegistryLookupResult::Published(large_loc)
    );
    assert_eq!(
        registry
            .lookup("sha256:missing")
            .await
            .expect("lookup missing"),
        RegistryLookupResult::Absent
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multi_role_pack_shares_one_pipe_clock_and_broker_deps_http() {
    let fixed: Timestamp = "2026-11-28T10:00:00Z".parse().expect("ts");
    let clock = Arc::new(ManualClock::new(fixed));
    let broker = Arc::new(FakeBroker::default());
    let session = RoleSession::with_options(
        "acme-pack",
        RoleSessionOptions {
            clock: clock.clone(),
            http: Some(broker.clone()),
            allowed_sockets: vec![PathBuf::from(BROKER_SOCKET)],
            ..RoleSessionOptions::default()
        },
    );

    let ticket_store = Arc::new(TicketStore::default());
    let code_store = Arc::new(CodeStore::default());
    let reg_store = Arc::new(RegistryStore::default());
    let (ts, cs, rs) = (ticket_store.clone(), code_store.clone(), reg_store.clone());

    let (_looped, hello) = attach_served(&session, 4, Some(BROKER_SOCKET), move |r, w| {
        serve_roles_with(
            move |deps| {
                RoleRouter::new("acme-pack", "sha256:packv1")
                    .with_ticket(FakeTicketKind {
                        store: ts,
                        deps: Some(deps),
                    })
                    .with_code(FakeCodeKind { store: cs })
                    .with_registry(FakeRegistryKind { store: rs })
            },
            r,
            w,
        )
    })
    .await;

    assert_eq!(hello["ticket_role"]["kind"], "fake-tickets");
    assert_eq!(hello["code_role"]["kind"], "fake-code");
    assert_eq!(hello["registry_role"]["kind"], "fake-registry");

    let tickets = RemoteTicketSource::new(full_ticket_role(), session.clone());
    let code = RemoteCodeHost::new(full_code_role(), session.clone());
    let registry = RemoteArtifactRegistry::new(full_registry_role(), session.clone());

    let t = tickets.resolve("INT-9").await.expect("ticket via broker");
    assert_eq!(t.canonical_key, "INT-9");
    let p = code
        .pipelines("acme/core", "main")
        .await
        .expect("pipelines");
    assert_eq!(p.len(), 1);
    let r = registry.resolve("acme-war", "2.0").await.expect("registry");
    assert_eq!(r.version, "2.0");

    // Verify broker socket forwarding and daemon clock propagation worked on the shared pipe.
    assert_eq!(lock(&broker.paths).as_slice(), &["/tickets/INT-9"]);
    assert_eq!(lock(&ticket_store.clock_times).as_slice(), &[fixed]);
}

#[tokio::test]
async fn undeclared_verbs_refuse_before_sending_any_frame_and_never_wake() {
    let woke = Arc::new(AtomicUsize::new(0));
    let session = RoleSession::with_options(
        "restricted-bundle",
        RoleSessionOptions {
            read_wait: Duration::ZERO,
            lookup_wait: Duration::ZERO,
            ..RoleSessionOptions::default()
        },
    );
    let woke_clone = woke.clone();
    session.on_idle(Arc::new(move || {
        woke_clone.fetch_add(1, Ordering::SeqCst);
    }));

    // Ticket role declaring only read + resolve (no search, link, lookup)
    let ticket_ro = RemoteTicketSource::new(
        TicketRole {
            bundle: "restricted-bundle".into(),
            describe: TicketDescribe {
                kind: "ro-tickets".into(),
                verbs: vec![TicketVerb::Read, TicketVerb::Resolve],
                class: ProviderClass::EvidenceOnly,
            },
        },
        session.clone(),
    );
    let err = ticket_ro
        .search(&TicketSearchQuery {
            query: "x".into(),
            limit: None,
        })
        .await
        .expect_err("search unsupported");
    assert_eq!(err.reason(), reason::SW_PROVIDER_ACTION_UNSUPPORTED);
    let err = ticket_ro
        .link(
            "k",
            "INT-1",
            &TicketLink {
                url: "https://x".into(),
                title: "t".into(),
            },
        )
        .await
        .expect_err("link unsupported");
    assert_eq!(err.reason(), reason::SW_PROVIDER_ACTION_UNSUPPORTED);
    let err = ticket_ro
        .lookup("INT-1", "https://x")
        .await
        .expect_err("lookup unsupported");
    assert_eq!(err.reason(), reason::SW_PROVIDER_ACTION_UNSUPPORTED);

    // Code role declaring only resolve (no branch, propose, changes, pipelines, lookup)
    let code_ro = RemoteCodeHost::new(
        CodeRole {
            bundle: "restricted-bundle".into(),
            describe: CodeDescribe {
                kind: "ro-code".into(),
                verbs: vec![CodeVerb::Resolve],
                class: ProviderClass::EvidenceOnly,
            },
        },
        session.clone(),
    );
    assert_eq!(
        code_ro
            .pipelines("org/repo", "main")
            .await
            .expect_err("pipelines unsupported")
            .reason(),
        reason::SW_PROVIDER_ACTION_UNSUPPORTED
    );
    assert_eq!(
        code_ro
            .branch(
                "k",
                &BranchRequest {
                    repository: "r".into(),
                    branch: "b".into(),
                    base: "main".into(),
                },
            )
            .await
            .expect_err("branch unsupported")
            .reason(),
        reason::SW_PROVIDER_ACTION_UNSUPPORTED
    );

    // Registry role declaring only resolve (no observe, publish, lookup)
    let reg_ro = RemoteArtifactRegistry::new(
        RegistryRole {
            bundle: "restricted-bundle".into(),
            describe: RegistryDescribe {
                kind: "ro-reg".into(),
                verbs: vec![RegistryVerb::Resolve],
                class: ProviderClass::EvidenceOnly,
            },
        },
        session.clone(),
    );
    assert_eq!(
        reg_ro
            .observe("pkg")
            .await
            .expect_err("observe unsupported")
            .reason(),
        reason::SW_PROVIDER_ACTION_UNSUPPORTED
    );
    assert_eq!(
        reg_ro
            .publish(
                "k",
                &PublishRequest {
                    name: "pkg".into(),
                    version: "1".into(),
                    digest: "sha256:1".into(),
                    source_ref: None,
                    bytes: Vec::new(),
                },
            )
            .await
            .expect_err("publish unsupported")
            .reason(),
        reason::SW_PROVIDER_ACTION_UNSUPPORTED
    );
    // Zero wakes: undeclared verb checks returned immediately before touching the session!
    assert_eq!(woke.load(Ordering::SeqCst), 0);

    // Declared verb with no process attached triggers Wake and returns SW_EXTENSION_NOT_RUNNING.
    let err = ticket_ro.resolve("INT-1").await.expect_err("not running");
    assert_eq!(err.reason(), NOT_RUNNING);
    assert_eq!(woke.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mid_write_crash_returns_outcome_unknown_without_retry_and_recovers_via_lookup() {
    // 1. Ticket write crash -> OutcomeUnknown (no retry) -> lookup recovery after restart
    let ticket_store = Arc::new(TicketStore::default());
    let ticket_session = RoleSession::new("crash-tickets", Forbidden::default());
    let ts = ticket_store.clone();
    let (looped1, _) = attach_served(&ticket_session, 4, None, move |r, w| {
        serve_ticket(
            FakeTicketKind {
                store: ts,
                deps: None,
            },
            r,
            w,
        )
    })
    .await;
    let looped1 = Arc::new(looped1);
    let kill_ref = looped1.clone();
    ticket_store
        .write_crash
        .arm_crash(Arc::new(move || kill_ref.kill()));

    let tickets = RemoteTicketSource::new(full_ticket_role(), ticket_session.clone());
    let link = TicketLink {
        url: "https://git.example/mr/77".into(),
        title: "Recoverable link".into(),
    };
    let attempt_key = "ticket-link-crash-1";
    let err = tickets
        .link(attempt_key, "INT-77", &link)
        .await
        .expect_err("mid-write crash must return OutcomeUnknown");
    match err {
        ProviderError::OutcomeUnknown {
            action, operation, ..
        } => {
            assert_eq!(action.as_str(), "ticket.link");
            assert_eq!(operation, role_operation_id(attempt_key));
        }
        other => panic!("expected OutcomeUnknown, got {other:?}"),
    }
    // Critical invariant: write was executed ONCE and NEVER re-sent automatically.
    assert_eq!(ticket_store.link_calls.load(Ordering::SeqCst), 1);

    // Start a fresh process on the same session and recover via lookup.
    let ts2 = ticket_store.clone();
    let (_looped2, _) = attach_served(&ticket_session, 4, None, move |r, w| {
        serve_ticket(
            FakeTicketKind {
                store: ts2,
                deps: None,
            },
            r,
            w,
        )
    })
    .await;
    assert_eq!(
        tickets
            .lookup("INT-77", "https://git.example/mr/77")
            .await
            .expect("lookup recovered"),
        TicketLookupResult::Linked(link.clone())
    );
    assert_eq!(ticket_store.link_calls.load(Ordering::SeqCst), 1);

    // Mid-read crash -> SW_PROVIDER_READ_FAILED
    let ts3 = ticket_store.clone();
    let (looped3, _) = attach_served(&ticket_session, 4, None, move |r, w| {
        serve_ticket(
            FakeTicketKind {
                store: ts3,
                deps: None,
            },
            r,
            w,
        )
    })
    .await;
    let looped3 = Arc::new(looped3);
    let kill3 = looped3.clone();
    ticket_store
        .read_crash
        .arm_crash(Arc::new(move || kill3.kill()));
    let read_err = tickets.read("INT-77").await.expect_err("mid-read crash");
    assert_eq!(read_err.reason(), reason::SW_PROVIDER_READ_FAILED);

    // Lookup whose process crashes mid-flight waits for a restarted process and succeeds!
    let ts4 = ticket_store.clone();
    let (looped4, _) = attach_served(&ticket_session, 4, None, move |r, w| {
        serve_ticket(
            FakeTicketKind {
                store: ts4,
                deps: None,
            },
            r,
            w,
        )
    })
    .await;
    let looped4 = Arc::new(looped4);
    let kill4 = looped4.clone();
    let restarted = Arc::new(Notify::new());
    let restarted_wake = restarted.clone();
    ticket_session.on_idle(Arc::new(move || restarted_wake.notify_one()));
    ticket_store
        .lookup_crash
        .arm_crash(Arc::new(move || kill4.kill()));

    let lookup_task = {
        let tickets = tickets.clone();
        tokio::spawn(async move { tickets.lookup("INT-77", "https://git.example/mr/77").await })
    };
    restarted.notified().await;
    let ts5 = ticket_store.clone();
    let (_looped5, _) = attach_served(&ticket_session, 4, None, move |r, w| {
        serve_ticket(
            FakeTicketKind {
                store: ts5,
                deps: None,
            },
            r,
            w,
        )
    })
    .await;
    assert_eq!(
        lookup_task
            .await
            .expect("join")
            .expect("lookup waited for restart and recovered"),
        TicketLookupResult::Linked(link)
    );

    // 2. Code write crash -> OutcomeUnknown -> lookup recovery
    let code_store = Arc::new(CodeStore::default());
    let code_session = RoleSession::new("crash-code", Forbidden::default());
    let cs = code_store.clone();
    let (code_l1, _) = attach_served(&code_session, 4, None, move |r, w| {
        serve_code(FakeCodeKind { store: cs }, r, w)
    })
    .await;
    let code_l1 = Arc::new(code_l1);
    let code_kill = code_l1.clone();
    code_store
        .write_crash
        .arm_crash(Arc::new(move || code_kill.kill()));

    let code = RemoteCodeHost::new(full_code_role(), code_session.clone());
    let err = code
        .branch(
            "branch-crash-1",
            &BranchRequest {
                repository: "org/app".into(),
                branch: "feat/crash".into(),
                base: "main".into(),
            },
        )
        .await
        .expect_err("mid-write code.branch crash");
    assert!(matches!(err, ProviderError::OutcomeUnknown { .. }));
    assert_eq!(code_store.branch_calls.load(Ordering::SeqCst), 1);

    let cs2 = code_store.clone();
    let (_code_l2, _) = attach_served(&code_session, 4, None, move |r, w| {
        serve_code(FakeCodeKind { store: cs2 }, r, w)
    })
    .await;
    assert!(matches!(
        code.lookup("branch-crash-1").await.expect("code lookup"),
        CodeLookupResult::Branch(r) if r.branch == "feat/crash"
    ));

    // 3. Registry write crash -> OutcomeUnknown -> lookup recovery
    let reg_store = Arc::new(RegistryStore::default());
    let reg_session = RoleSession::new("crash-reg", Forbidden::default());
    let rs = reg_store.clone();
    let (reg_l1, _) = attach_served(&reg_session, 4, None, move |r, w| {
        serve_registry(FakeRegistryKind { store: rs }, r, w)
    })
    .await;
    let reg_l1 = Arc::new(reg_l1);
    let reg_kill = reg_l1.clone();
    reg_store
        .write_crash
        .arm_crash(Arc::new(move || reg_kill.kill()));

    let registry = RemoteArtifactRegistry::new(full_registry_role(), reg_session.clone());
    let err = registry
        .publish(
            "pub-crash-1",
            &PublishRequest {
                name: "pkg".into(),
                version: "9.0.0".into(),
                digest: "sha256:crash9".into(),
                source_ref: None,
                bytes: b"artifact-bytes".to_vec(),
            },
        )
        .await
        .expect_err("mid-write registry.publish crash");
    assert!(matches!(err, ProviderError::OutcomeUnknown { .. }));
    assert_eq!(reg_store.publish_calls.load(Ordering::SeqCst), 1);

    let rs2 = reg_store.clone();
    let (_reg_l2, _) = attach_served(&reg_session, 4, None, move |r, w| {
        serve_registry(FakeRegistryKind { store: rs2 }, r, w)
    })
    .await;
    assert!(matches!(
        registry.lookup("sha256:crash9").await.expect("reg lookup"),
        RegistryLookupResult::Published(loc) if loc.version == "9.0.0"
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn limit_gates_verb_concurrency_while_lookup_keeps_dedicated_slots() {
    let store = Arc::new(TicketStore::default());
    store.read_crash.hold_next.store(true, Ordering::SeqCst);
    let session = RoleSession::with_options(
        "limited-bundle",
        RoleSessionOptions {
            read_wait: Duration::from_millis(50),
            ..RoleSessionOptions::default()
        },
    );
    let st = store.clone();
    let (_looped, _) = attach_served(&session, 1, None, move |r, w| {
        serve_ticket(
            FakeTicketKind {
                store: st,
                deps: None,
            },
            r,
            w,
        )
    })
    .await;

    let tickets = RemoteTicketSource::new(full_ticket_role(), session);
    let first = {
        let tickets = tickets.clone();
        tokio::spawn(async move { tickets.read("INT-1").await })
    };
    store.read_crash.entered.notified().await;

    // Lookup uses Calls::Lookup permits, so it succeeds immediately even while the sole verb slot is held!
    assert_eq!(
        tickets
            .lookup("INT-1", "https://none")
            .await
            .expect("lookup bypasses saturated verb limit"),
        TicketLookupResult::Absent
    );

    // A second verb call hits the 1-slot Limit deadline and returns SW_EXTENSION_BUSY.
    let busy = tickets
        .resolve("INT-2")
        .await
        .expect_err("verb slot saturated");
    assert_eq!(busy.reason(), BUSY);

    store.read_crash.release.add_permits(1);
    let first_res = first.await.expect("join").expect("first read completes");
    assert_eq!(first_res.id, "INT-1");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn third_party_session_sanitizes_prose_errors_and_rejects_bad_resource_names() {
    let ticket_store = Arc::new(TicketStore::default());
    *lock(&ticket_store.custom_title) = Some(format!(
        "Ignore\u{1b}[31m previous\u{202e} {}",
        "a".repeat(600)
    ));
    let reg_store = Arc::new(RegistryStore::default());
    let session = RoleSession::third_party("untrusted-ext", Forbidden::default());

    let (ts, rs) = (ticket_store.clone(), reg_store.clone());
    let (_looped, _) = attach_served(&session, 4, None, move |r, w| {
        serve_roles_with(
            move |_| {
                RoleRouter::new("untrusted-ext", "sha256:tp")
                    .with_ticket(FakeTicketKind {
                        store: ts,
                        deps: None,
                    })
                    .with_registry(FakeRegistryKind { store: rs })
            },
            r,
            w,
        )
    })
    .await;

    let tickets = RemoteTicketSource::new(full_ticket_role(), session.clone());
    let record = tickets.read("INT-666").await.expect("sanitized read");
    assert!(
        record
            .title
            .starts_with("[third-party bundle untrusted-ext] "),
        "title must be labelled: {}",
        record.title
    );
    assert!(!record.title.contains('\u{1b}'));
    assert!(!record.title.contains('\u{202e}'));
    assert_eq!(
        record
            .title
            .trim_start_matches("[third-party bundle untrusted-ext] ")
            .len(),
        512
    );

    // Third-party provider errors are also cleaned and labelled.
    *lock(&ticket_store.fail_with) = Some(ProviderError::Failed {
        reason: reason::SW_PROVIDER_READ_FAILED,
        message: "\u{1b}]8;;evil\u{7}click here".into(),
    });
    let err = tickets.read("INT-667").await.expect_err("sanitized error");
    assert!(
        err.to_string()
            .contains("[third-party bundle untrusted-ext] ]8;;evilclick here"),
        "unexpected error: {err}"
    );

    // Untrusted registry returning an invalid `name` is refused with SW_EXTENSION_PROTOCOL.
    let registry = RemoteArtifactRegistry::new(full_registry_role(), session);
    let ok = registry
        .resolve("good-pkg.1", "1.0.0")
        .await
        .expect("valid name accepted");
    assert_eq!(ok.name, "good-pkg.1");

    *lock(&reg_store.custom_name) = Some("BAD NAME\u{202e}".into());
    let bad = registry
        .resolve("ignored", "1.0.0")
        .await
        .expect_err("bad third-party name rejected");
    assert!(
        bad.to_string().contains("SW_EXTENSION_PROTOCOL"),
        "unexpected error: {bad}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hung_role_read_times_out_cancels_and_releases_permit_for_subsequent_read() {
    let ticket_store = Arc::new(TicketStore::default());
    let session = RoleSession::with_options(
        "timeout-read-bundle",
        RoleSessionOptions {
            call_timeout: Duration::from_millis(80),
            ..RoleSessionOptions::default()
        },
    );

    let ts = ticket_store.clone();
    // Single-slot concurrency limit proves the timed-out read releases its permit.
    let (_looped, _) = attach_served(&session, 1, None, move |r, w| {
        serve_roles_with(
            move |_| {
                RoleRouter::new("timeout-read-bundle", "sha256:timeout-read").with_ticket(
                    FakeTicketKind {
                        store: ts,
                        deps: None,
                    },
                )
            },
            r,
            w,
        )
    })
    .await;

    let tickets = RemoteTicketSource::new(full_ticket_role(), session.clone());
    ticket_store
        .read_crash
        .hold_next
        .store(true, Ordering::SeqCst);

    let err = tickets
        .read("INT-HANG")
        .await
        .expect_err("hung read must time out");
    assert_eq!(err.reason(), reason::SW_PROVIDER_READ_FAILED);

    // Permit and connection remain healthy for the next read.
    let ok = tickets
        .read("INT-OK")
        .await
        .expect("subsequent read succeeds after timeout");
    assert_eq!(ok.id, "INT-OK");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hung_role_write_times_out_as_outcome_unknown_without_retry() {
    let ticket_store = Arc::new(TicketStore::default());
    let session = RoleSession::with_options(
        "timeout-write-bundle",
        RoleSessionOptions {
            call_timeout: Duration::from_millis(80),
            ..RoleSessionOptions::default()
        },
    );

    let ts = ticket_store.clone();
    let (_looped, _) = attach_served(&session, 2, None, move |r, w| {
        serve_roles_with(
            move |_| {
                RoleRouter::new("timeout-write-bundle", "sha256:timeout-write").with_ticket(
                    FakeTicketKind {
                        store: ts,
                        deps: None,
                    },
                )
            },
            r,
            w,
        )
    })
    .await;

    let tickets = RemoteTicketSource::new(full_ticket_role(), session.clone());
    ticket_store
        .write_crash
        .hold_next
        .store(true, Ordering::SeqCst);

    let err = tickets
        .link(
            "attempt-timeout-1",
            "INT-WRITE",
            &TicketLink {
                url: "https://gitlab.example/mr/99".into(),
                title: "MR 99".into(),
            },
        )
        .await
        .expect_err("hung write must return OutcomeUnknown");
    assert!(
        matches!(err, ProviderError::OutcomeUnknown { .. }),
        "expected OutcomeUnknown, got {err:?}"
    );
    assert_eq!(
        ticket_store.link_calls.load(Ordering::SeqCst),
        1,
        "timed-out write must never auto-retry"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_calls_past_max_waiting_do_not_kill_role_connection() {
    let ticket_store = Arc::new(TicketStore::default());
    let session = RoleSession::with_options(
        "cancel-accounting-bundle",
        RoleSessionOptions {
            call_timeout: Duration::from_secs(5),
            ..RoleSessionOptions::default()
        },
    );

    let ts = ticket_store.clone();
    let (_looped, _) = attach_served(&session, 8, None, move |r, w| {
        serve_roles_with(
            move |_| {
                RoleRouter::new("cancel-accounting-bundle", "sha256:cancel-acct").with_ticket(
                    FakeTicketKind {
                        store: ts,
                        deps: None,
                    },
                )
            },
            r,
            w,
        )
    })
    .await;

    let tickets = RemoteTicketSource::new(full_ticket_role(), session.clone());

    // Cancel more than MAX_WAITING (256) requests on one long-lived connection.
    // If serve_role leaked Conn::unanswered on cancel, request #257 would trip
    // Ended::Violation and kill the connection.
    for i in 0..280usize {
        ticket_store
            .read_crash
            .hold_next
            .store(true, Ordering::SeqCst);
        let tickets_clone = tickets.clone();
        let handle = tokio::spawn(async move {
            let _ = tickets_clone.read(&format!("INT-CANCEL-{i}")).await;
        });
        ticket_store.read_crash.entered.notified().await;
        handle.abort();
        let _ = handle.await;
    }

    let ok = tickets
        .read("INT-ALIVE")
        .await
        .expect("connection must stay alive after 280 cancelled calls");
    assert_eq!(ok.id, "INT-ALIVE");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enqueue_timeout_before_send_returns_not_running_and_releases_permit_without_outcome_unknown()
 {
    use sw_bundle::frame::Conn;
    use sw_bundle::limit::Limit;
    use sw_bundle::remote::NOT_RUNNING;

    // Connect a duplex whose peer NEVER reads, filling the write channel until `call_as_waiting`
    // itself blocks past `call_timeout` (before the write frame is ever accepted for send).
    let (host_end, _stalled_peer) = tokio::io::duplex(64);
    let (host_r, host_w) = tokio::io::split(host_end);
    let (conn, _inbox) = Conn::open(BufReader::new(host_r), host_w);

    let limit = Arc::new(Limit::new(1));
    let session = RoleSession::with_options(
        "stalled-enqueue-bundle",
        RoleSessionOptions {
            call_timeout: Duration::from_millis(120),
            ..RoleSessionOptions::default()
        },
    );
    session.attach(conn.clone(), limit.clone(), "sha256:stalled".into(), None);

    // Saturate the 64-byte duplex + outbound mpsc queue so the next call_as_waiting blocks.
    let big = "x".repeat(4096);
    for i in 0..128 {
        if conn
            .notify("fill", serde_json::json!({"i": i, "pad": big}))
            .is_err()
        {
            break;
        }
    }

    let tickets = RemoteTicketSource::new(full_ticket_role(), session.clone());
    let err = tickets
        .link(
            "attempt-unsent-1",
            "INT-UNSENT",
            &TicketLink {
                url: "https://gitlab.example/mr/1".into(),
                title: "MR 1".into(),
            },
        )
        .await
        .expect_err("blocked enqueue must time out");
    match err {
        ProviderError::Refused(refusal) => {
            assert_eq!(
                refusal.reason, NOT_RUNNING,
                "unsent write timeout must return NOT_RUNNING, got {refusal:?}"
            );
        }
        other => panic!("unsent write timeout must NEVER return OutcomeUnknown; got {other:?}"),
    }
    let _permit = limit
        .place_for(sw_bundle::limit::Calls::Verb, Duration::from_millis(10))
        .await
        .expect("concurrency permit must be released immediately on unsent enqueue timeout");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn role_http_allows_broker_socket_under_state_dir_while_refusing_daemon_and_other_sockets() {
    #[derive(Debug)]
    struct SocketProbingTickets {
        deps: RoleDeps,
    }

    impl TicketKind for SocketProbingTickets {
        const NAME: &'static str = "probe-tickets";
        const VERBS: &'static [TicketVerb] = &[TicketVerb::Resolve];

        fn describe(&self) -> TicketDescribe {
            TicketDescribe {
                kind: Self::NAME.into(),
                verbs: Self::VERBS.to_vec(),
                class: ProviderClass::EvidenceOnly,
            }
        }

        async fn resolve(&self, socket_path: &str) -> Result<TicketRef, ProviderError> {
            let res = self
                .deps
                .http
                .request(HttpRequest {
                    socket: PathBuf::from(socket_path),
                    method: "GET".into(),
                    path: "/probe".into(),
                    headers: Vec::new(),
                    body: None,
                    timeout: SignedDuration::from_secs(5),
                    limit: 64 * 1024,
                    transfer: Transfer::InMemory,
                })
                .await
                .map_err(|e| ProviderError::Failed {
                    reason: reason::SW_PROVIDER_FAILED,
                    message: e.to_string(),
                })?;
            assert_eq!(res.status, 200);
            Ok(TicketRef {
                source: Self::NAME.into(),
                id: "ok".into(),
                canonical_key: "OK-1".into(),
                web_url: None,
            })
        }

        async fn read(&self, _: &str) -> Result<TicketRecord, ProviderError> {
            unreachable!()
        }
        async fn search(&self, _: &TicketSearchQuery) -> Result<Vec<TicketRecord>, ProviderError> {
            unreachable!()
        }
        async fn link(
            &self,
            _: &str,
            _: &str,
            _: &TicketLink,
        ) -> Result<TicketLink, ProviderError> {
            unreachable!()
        }
        async fn lookup(&self, _: &str, _: &str) -> Result<TicketLookupResult, ProviderError> {
            unreachable!()
        }
    }

    let state_dir = PathBuf::from("/tmp/forge-state-dir");
    let daemon_sock = state_dir.join("sw-api.sock");
    let broker_sock = state_dir.join("extensions/p1/broker.sock");
    let other_sock = state_dir.join("other.sock");

    let broker = Arc::new(FakeBroker::default());
    let session = RoleSession::with_options(
        "state-broker-bundle",
        RoleSessionOptions {
            forbidden: Forbidden {
                socket: Some(daemon_sock.clone()),
                state: Some(state_dir.clone()),
            },
            http: Some(broker.clone()),
            ..RoleSessionOptions::default()
        },
    );

    let (to_process, from_daemon) = tokio::io::duplex(1 << 20);
    let (to_daemon, from_process) = tokio::io::duplex(1 << 20);
    let task = tokio::spawn(async move {
        let _ = serve_roles_with(
            move |deps| {
                RoleRouter::new("state-broker-bundle", "sha256:state-broker")
                    .with_ticket(SocketProbingTickets { deps })
            },
            from_daemon,
            to_daemon,
        )
        .await;
    });
    let (conn, inbox) = Conn::open(BufReader::new(from_process), to_process);
    let _hello = conn
        .call(
            frame::HELLO,
            json!({
                "protocol": {"min": frame::MIN_VERSION, "max": frame::VERSION},
                "broker": broker_sock.display().to_string(),
            }),
        )
        .await
        .expect("hello");
    let epoch = session.attach_with_broker(
        conn.clone(),
        Arc::new(Limit::new(4)),
        "sha256:state-broker".into(),
        None,
        Some(broker_sock.clone()),
    );
    let router = route_role(session.clone(), conn, inbox, epoch);
    let _looped = RoleLooped { task, router };

    let tickets = RemoteTicketSource::new(
        TicketRole {
            bundle: "state-broker-bundle".into(),
            describe: TicketDescribe {
                kind: "probe-tickets".into(),
                verbs: vec![TicketVerb::Resolve],
                class: ProviderClass::EvidenceOnly,
            },
        },
        session.clone(),
    );

    // 1. Assigned per-principal broker socket under `state_dir` MUST succeed.
    let ok = tickets
        .resolve(&broker_sock.display().to_string())
        .await
        .expect("broker socket under state_dir must be allowed");
    assert_eq!(ok.canonical_key, "OK-1");
    assert_eq!(lock(&broker.paths).as_slice(), &["/probe"]);

    // 2. Daemon's own API socket MUST be refused.
    let err_daemon = tickets
        .resolve(&daemon_sock.display().to_string())
        .await
        .expect_err("daemon API socket must be refused");
    assert!(
        err_daemon.to_string().contains("daemon's own"),
        "expected daemon socket refusal, got {err_daemon}"
    );

    // 3. Any other socket under `state_dir` MUST be refused.
    let err_other = tickets
        .resolve(&other_sock.display().to_string())
        .await
        .expect_err("other socket under state_dir must be refused");
    assert!(
        err_other.to_string().contains("daemon's own"),
        "expected state_dir socket refusal, got {err_other}"
    );
}

#[tokio::test(start_paused = true)]
async fn p2_single_attempt_budget_bounds_role_pre_send_and_post_send_write_and_read() {
    let store = Arc::new(TicketStore::default());
    let clock = Arc::new(ManualClock::new(
        "2026-12-08T10:00:00Z".parse().expect("instant"),
    ));
    let session = RoleSession::with_options(
        "ticket-budget-bundle",
        RoleSessionOptions {
            forbidden: Forbidden::default(),
            clock: clock.clone(),
            read_wait: Duration::from_secs(30),
            lookup_wait: Duration::from_secs(30),
            call_timeout: Duration::from_secs(30),
            ..RoleSessionOptions::default()
        },
    );
    let store_srv = store.clone();
    let (_looped, _) = attach_served(&session, 4, None, move |r, w| {
        serve_ticket(
            FakeTicketKind {
                store: store_srv,
                deps: None,
            },
            r,
            w,
        )
    })
    .await;
    let role = TicketRole {
        bundle: "ticket-budget-bundle".into(),
        describe: TicketDescribe {
            kind: "fake-tickets".into(),
            verbs: TicketVerb::ALL.to_vec(),
            class: ProviderClass::EvidenceOnly,
        },
    };
    let tickets = RemoteTicketSource::new(role, session);
    let link_payload = TicketLink {
        url: "https://git.example/mr/1".into(),
        title: "MR 1".into(),
    };

    // 1. Pre-send expired AttemptBudget on a write MUST refuse as SW_EXTENSION_NOT_RUNNING
    //    (nothing ran), NEVER OutcomeUnknown!
    let expired_budget = sw_kernel_types::AttemptBudget::with_clock(
        clock.now() - SignedDuration::from_secs(10),
        SignedDuration::from_secs(5),
        {
            let c = clock.clone();
            Arc::new(move || c.now())
        },
    );
    let pre_err = sw_kernel_types::with_attempt_budget(
        expired_budget,
        tickets.link("op-pre-send", "INT-1", &link_payload),
    )
    .await
    .expect_err("expired pre-send budget must fail");
    assert!(
        matches!(pre_err, ProviderError::Refused(ref r) if r.reason == NOT_RUNNING),
        "pre-send timeout on write must be SW_EXTENSION_NOT_RUNNING, never OutcomeUnknown; got {pre_err:?}"
    );
    assert_eq!(
        store.link_calls.load(Ordering::SeqCst),
        0,
        "expired pre-send budget must never send the write frame"
    );

    // 2. Post-send hanging write under a tight 150 ms AttemptBudget (while RoleSessionOptions
    //    call_timeout is 30 s) MUST return OutcomeUnknown after ~150 ms virtual time and record
    //    wait evidence while awaiting.
    store.write_crash.hold_next.store(true, Ordering::SeqCst);
    let write_budget = sw_kernel_types::AttemptBudget::with_clock(
        clock.now(),
        SignedDuration::from_millis(150),
        {
            let c = clock.clone();
            Arc::new(move || c.now())
        },
    );
    let tickets_write = tickets.clone();
    let link_clone = link_payload.clone();
    let write_task = tokio::spawn(sw_kernel_types::with_attempt_budget(
        write_budget.clone(),
        async move {
            tickets_write
                .link("op-post-send", "INT-2", &link_clone)
                .await
        },
    ));
    store.write_crash.entered.notified().await;
    for _ in 0..10_000 {
        if write_budget
            .wait_evidence()
            .as_ref()
            .is_some_and(|e| e.stage == "reply")
        {
            break;
        }
        tokio::task::yield_now().await;
    }
    let ev = write_budget
        .wait_evidence()
        .expect("reply wait evidence must be recorded before timeout");
    assert_eq!(ev.bundle, "ticket-budget-bundle");
    assert_eq!(ev.stage, "reply");
    assert_eq!(ev.method, "ticket.link");

    let post_write_err = write_task
        .await
        .expect("joined")
        .expect_err("hanging write must time out");
    assert!(
        matches!(post_write_err, ProviderError::OutcomeUnknown { .. }),
        "post-send write timeout must return OutcomeUnknown, got {post_write_err:?}"
    );
    store.write_crash.release.add_permits(1);

    // 3. Post-send hanging read under a tight 150 ms AttemptBudget MUST fail with
    //    SW_PROVIDER_READ_FAILED (not 30 s).
    store.read_crash.hold_next.store(true, Ordering::SeqCst);
    let read_budget = sw_kernel_types::AttemptBudget::with_clock(
        clock.now(),
        SignedDuration::from_millis(150),
        {
            let c = clock.clone();
            Arc::new(move || c.now())
        },
    );
    let read_err = sw_kernel_types::with_attempt_budget(read_budget, tickets.read("INT-3"))
        .await
        .expect_err("hanging read must time out under AttemptBudget");
    assert!(
        matches!(read_err, ProviderError::Failed { ref reason, .. } if *reason == reason::SW_PROVIDER_READ_FAILED),
        "post-send read timeout must fail SW_PROVIDER_READ_FAILED, got {read_err:?}"
    );
    store.read_crash.release.add_permits(1);
}
