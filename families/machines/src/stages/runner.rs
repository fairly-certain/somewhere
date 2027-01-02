//! Dispatches the non-machine provisioning stages and their reconcile lookups over an
//! instance's verbs (`Executor`, `Inventory`, `Allocator`, `Lifecycle`) using [`GuestProfile`].

use serde_json::json;
use sw_compute::{Action, LookupContext, OperationContext, ProviderError, ProviderRefusal, reason};

use crate::provisioning::Verbs;
use crate::stages::base::run_base;
use crate::stages::companion::run_companion;
use crate::stages::credentials::run_credentials;
use crate::stages::database::run_database;
use crate::stages::profile::GuestProfile;
use crate::stages::repositories::{lookup_repositories, run_repositories};
use crate::stages::services::{lookup_provenance, run_build, run_services, run_stack};
use crate::stages::{LifecycleRequest, Stage, StageLookup, StageReport};

fn require_executor<'a>(
    verbs: &'a Verbs,
    stage: Stage,
    machine: &str,
) -> Result<&'a dyn sw_compute::Executor, ProviderError> {
    verbs.executor.as_deref().ok_or_else(|| {
        ProviderRefusal::new(
            reason::SW_PROVIDER_ACTION_UNSUPPORTED,
            format!("instance has no executor verb to run {stage} on {machine}"),
        )
        .action(Action::named(stage.capability()))
        .resource(machine)
        .constraint("executor: required")
        .into()
    })
}

/// Runs any non-`Machine` stage on `verbs` using `profile`.
pub(crate) async fn run_stage(
    verbs: &Verbs,
    profile: &GuestProfile,
    op: &OperationContext,
    request: &LifecycleRequest,
    stage: Stage,
) -> Result<StageReport, ProviderError> {
    match stage {
        Stage::Base => run_base(verbs, profile, op, request).await,
        Stage::Database => {
            let executor = require_executor(verbs, stage, &request.machine)?;
            run_database(executor, profile, op, request).await
        }
        Stage::Credentials => {
            let executor = require_executor(verbs, stage, &request.machine)?;
            run_credentials(executor, profile, op, request).await
        }
        Stage::Companion => {
            let executor = require_executor(verbs, stage, &request.machine)?;
            let resource = verbs.listed(&request.machine).await?;
            let arch = resource
                .as_ref()
                .map(|r| r.platform.arch.as_str())
                .unwrap_or_default();
            let mut report = run_companion(executor, profile, op, request, arch).await?;
            // A provider can report the seed this disk copied in its inventory metadata.
            // That origin follows the disk when a later provision reuses it.
            if let Some(resource) = resource
                && let (Some(source), Some(version)) = (
                    resource.metadata.get("sw.seed.source"),
                    resource.metadata.get("sw.seed.version"),
                )
            {
                report.result.insert("source".into(), json!(source));
                report.result.insert("snapshot".into(), json!(version));
            }
            Ok(report)
        }
        Stage::Repositories => {
            let executor = require_executor(verbs, stage, &request.machine)?;
            run_repositories(executor, profile, op, request).await
        }
        Stage::Build => {
            let executor = require_executor(verbs, stage, &request.machine)?;
            run_build(executor, profile, op, request).await
        }
        Stage::Stack => {
            let executor = require_executor(verbs, stage, &request.machine)?;
            run_stack(executor, profile, op, request).await
        }
        Stage::Services => {
            let executor = require_executor(verbs, stage, &request.machine)?;
            run_services(executor, profile, op, request).await
        }
        Stage::Machine => Err(ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message: "machine stage is dispatched by make_on_verbs".into(),
        }),
    }
}

/// Reconcile lookup for any non-`Machine` reconcilable stage on `verbs` using `profile`.
pub(crate) async fn lookup_stage(
    verbs: &Verbs,
    profile: &GuestProfile,
    at: &LookupContext,
    request: &LifecycleRequest,
    stage: Stage,
) -> Result<StageLookup, ProviderError> {
    let executor = require_executor(verbs, stage, &request.machine)?;
    let op = OperationContext::new(
        at.attempt,
        at.daemon.clone(),
        sw_kernel_types::CapabilityName::new(stage.capability()).expect("stage capability name"),
        None,
    );
    match stage {
        Stage::Repositories => lookup_repositories(executor, profile, &op, request).await,
        Stage::Services | Stage::Stack => {
            lookup_provenance(executor, profile, &op, request, stage).await
        }
        _ => Ok(StageLookup::Absent {
            read: format!("{stage} has no content lookup"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    use serde_json::json;
    use sw_compute::{
        Clock, CoverageScope, ExecChunk, ExecSession, Executor, Inventory, InventoryPage,
        InventoryQuery, Lifecycle, LifecycleAction, MachineState, ManualClock, PageCoverage,
        Platform, Resource, ResourceGeneration, ResourceId, RunReply, RunRequest,
        TransitionReceipt, TransitionRequest,
    };
    use sw_kernel_types::{
        CapabilityName, CoverageStatus, DaemonId, DaemonIdentity, Disposition, EffectFuture,
        OperationId, RestartCount,
    };

    use super::*;
    use crate::stages::LifecycleKind;
    use crate::stages::bundle;
    use crate::stages::profile::ProvisionFlow;
    use crate::stages::services::INHERITED_RECIPE;

    enum InheritedRecipe {
        Absent,
        Present(String),
        Unavailable,
    }

    struct FakeGuest {
        calls: Mutex<Vec<RunRequest>>,
        files: Mutex<BTreeMap<String, Vec<u8>>>,
        db_not_ready_left: Mutex<usize>,
        inherited_recipe: Mutex<InheritedRecipe>,
    }

    impl FakeGuest {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                calls: Mutex::new(Vec::new()),
                files: Mutex::new(BTreeMap::new()),
                db_not_ready_left: Mutex::new(1),
                inherited_recipe: Mutex::new(InheritedRecipe::Absent),
            })
        }
    }

    impl Inventory for FakeGuest {
        fn observe(
            &self,
            _query: InventoryQuery,
        ) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
            Box::pin(async move {
                Ok(InventoryPage {
                    resources: vec![Resource {
                        id: ResourceId("res_fake_int-42".into()),
                        name: "int-42".into(),
                        external_id: None,
                        generation: ResourceGeneration(1),
                        state: MachineState::Running,
                        platform: Platform {
                            os: "linux".into(),
                            arch: "amd64".into(),
                        },
                        memory_mib: Some(12288),
                        actions: LifecycleAction::both(),
                        idle_since: None,
                        provenance: None,
                        channel: None,
                        address: None,
                        metadata: BTreeMap::from([
                            ("sw.seed.source".into(), "base-seed".into()),
                            ("sw.seed.version".into(), "original-version".into()),
                        ]),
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

    impl Lifecycle for FakeGuest {
        fn transition<'a>(
            &'a self,
            _op: &'a OperationContext,
            _req: TransitionRequest,
        ) -> EffectFuture<'a, Result<TransitionReceipt, ProviderError>> {
            Box::pin(async move { unreachable!() })
        }

        fn reconcile<'a>(
            &'a self,
            _at: &'a LookupContext,
            _req: &'a TransitionRequest,
        ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
            Box::pin(async move { unreachable!() })
        }
    }

    impl Executor for FakeGuest {
        fn run<'a>(
            &'a self,
            _op: &'a OperationContext,
            request: RunRequest,
        ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
            self.calls.lock().unwrap().push(request.clone());
            let mut stdout = Vec::new();
            let mut status = 0;
            if request
                .argv
                .get(4)
                .is_some_and(|arg| arg == INHERITED_RECIPE)
            {
                match &*self.inherited_recipe.lock().unwrap() {
                    InheritedRecipe::Absent => status = 44,
                    InheritedRecipe::Present(digest) => {
                        stdout = format!("{digest}  -\n").into_bytes();
                    }
                    InheritedRecipe::Unavailable => {
                        return Box::pin(async {
                            Err(ProviderError::Failed {
                                reason: reason::SW_PROVIDER_TIMEOUT,
                                message: "guest transport timed out".into(),
                            })
                        });
                    }
                }
            } else if request.argv.first().map(String::as_str) == Some("sh")
                && request.argv.get(1).map(String::as_str) == Some("-c")
                && request.argv.get(2).is_some_and(|s| s.contains("check_pg"))
            {
                let mut left = self.db_not_ready_left.lock().unwrap();
                if *left > 0 {
                    *left -= 1;
                    stdout = br#"{"status":"not-ready"}"#.to_vec();
                } else {
                    stdout = br#"{"status":"ready"}"#.to_vec();
                }
            } else if request.argv.first().map(String::as_str) == Some("sh")
                && request.argv.get(2).is_some_and(|s| s.contains("mv -f"))
            {
                if let (Some(dest), Some(bytes)) = (request.argv.get(4), request.stdin.clone()) {
                    self.files.lock().unwrap().insert(dest.clone(), bytes);
                }
            } else if request.argv.first().map(String::as_str) == Some("sh")
                && request.argv.get(2).is_some_and(|s| s.contains("exit 44"))
                && let Some(dest) = request.argv.get(4)
            {
                if let Some(bytes) = self.files.lock().unwrap().get(dest).cloned() {
                    stdout = bytes;
                } else {
                    status = 44;
                }
            }
            Box::pin(async move {
                Ok(RunReply::Ran(ExecSession::replay([
                    ExecChunk::Stdout(stdout),
                    ExecChunk::Exit(status),
                ])))
            })
        }

        fn reconcile<'a>(
            &'a self,
            _at: &'a LookupContext,
            _request: &'a RunRequest,
        ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
            Box::pin(async move {
                Ok(Disposition::Unknown {
                    observation: sw_kernel_types::Observation {
                        provider: "fake".into(),
                        native: json!({}),
                    },
                })
            })
        }
    }

    fn test_op(clock: &ManualClock) -> OperationContext {
        OperationContext::new(
            sw_kernel_types::faults::attempt(
                OperationId::from_parts(clock.now(), 7),
                RestartCount::ZERO,
                1,
            ),
            DaemonIdentity::alone(DaemonId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1)),
            CapabilityName::new(Stage::Services.capability()).unwrap(),
            None,
        )
    }

    fn test_verbs(fake: &Arc<FakeGuest>) -> Verbs {
        Verbs {
            inventory: fake.clone(),
            allocator: None,
            lifecycle: fake.clone(),
            captures: None,
            channels: None,
            executor: Some(fake.clone()),
            profile: None,
        }
    }

    fn test_profile(home: PathBuf, clock: Arc<ManualClock>) -> GuestProfile {
        GuestProfile {
            flow: ProvisionFlow::SingleScript,
            backend_label: "firecracker".into(),
            guest_user: "dev".into(),
            env_file: home.join("missing.env"),
            home_dir: home,
            gitlab_ssh_base_url: None,
            host_alias: Some("172.31.240.1".into()),
            base_image: None,
            seeds_dir: None,
            sw_version: "1.0.0".into(),
            sw_commit: "abc1234".into(),
            base_refresh_program: None,
            config_path: None,
            process: None,
            clock,
            provision_env: BTreeMap::new(),
            url_domain: Some("somewhere.local".into()),
        }
    }

    fn test_request() -> LifecycleRequest {
        LifecycleRequest {
            operation: LifecycleKind::Provision,
            machine: "int-42".into(),
            branch: Some("INT-42".into()),
            from: None,
            seed: None,
            resource_profile: None,
            memory_mib: None,
            offline: false,
            no_credentials: false,
            no_agent_credentials: false,
            refresh_db: false,
            resume: false,
            repair: false,
            lease_until: None,
            ttl_seconds: None,
            ttl_mode: None,
            reap_action: None,
            metadata: BTreeMap::new(),
        }
    }

    #[tokio::test]
    async fn database_credentials_companion_services_and_provenance_lookup_work_over_verbs() {
        let dir = tempfile::tempdir().unwrap();
        let secrets = dir.path().join(".config/somewhere/secrets.env");
        std::fs::create_dir_all(secrets.parent().unwrap()).unwrap();
        std::fs::write(&secrets, b"GOOD_KEY=1\nBAD-KEY=secret\nexport OK_2=yes\n").unwrap();
        let clock = Arc::new(ManualClock::new("2026-11-21T10:00:00Z".parse().unwrap()));
        let fake = FakeGuest::new();
        let verbs = test_verbs(&fake);
        let profile = test_profile(dir.path().to_path_buf(), clock.clone());
        let req = test_request();
        let op = test_op(&clock);

        // 1. Database retries once on not-ready and succeeds on ready.
        let advancer = clock.clone();
        let db_fut = run_stage(&verbs, &profile, &op, &req, Stage::Database);
        let ticker = tokio::spawn(async move {
            for _ in 0..10 {
                tokio::task::yield_now().await;
                advancer.advance(jiff::SignedDuration::from_secs(2));
            }
        });
        let db = db_fut.await.unwrap();
        ticker.await.unwrap();
        assert!(db.ran);
        assert_eq!(db.result["database"], json!("ready"));

        // 2. Credentials sanitises non-shell keys and sends credentials=true.
        let creds = run_stage(&verbs, &profile, &op, &req, Stage::Credentials)
            .await
            .unwrap();
        assert_eq!(
            creds.result["credentials_pushed"],
            json!([".config/somewhere/secrets.env"])
        );
        let pushed_secrets = String::from_utf8(
            fake.files.lock().unwrap()["/home/dev/.config/somewhere/secrets.env"].clone(),
        )
        .unwrap();
        assert!(pushed_secrets.contains("GOOD_KEY=1"));
        assert!(pushed_secrets.contains("export OK_2=yes"));
        assert!(!pushed_secrets.contains("BAD-KEY"));
        assert!(fake.calls.lock().unwrap().iter().any(|c| c.credentials));

        // 3. Companion skips cleanly when host Forge is not versioned.
        let comp = run_stage(&verbs, &profile, &op, &req, Stage::Companion)
            .await
            .unwrap();
        assert!(
            comp.result["companion"]
                .as_str()
                .unwrap()
                .starts_with("skipped:")
        );
        assert_eq!(comp.result["source"], "base-seed");
        assert_eq!(comp.result["snapshot"], "original-version");

        // 4. Before services, lookup_stage returns Absent.
        let before = lookup_stage(&verbs, &profile, &op.lookup(), &req, Stage::Services)
            .await
            .unwrap();
        assert!(matches!(before, StageLookup::Absent { .. }), "{before:?}");

        // 5. Without an inherited recipe, Services pushes and uses the built-in bundle.
        let svc = run_stage(&verbs, &profile, &op, &req, Stage::Services)
            .await
            .unwrap();
        assert_eq!(svc.result["provisioned"], json!(true));
        assert_eq!(svc.result["provenance"], json!("recorded"));
        let prov_call = fake
            .calls
            .lock()
            .unwrap()
            .iter()
            .find(|c| c.argv.iter().any(|a| a.ends_with("provision.sh")))
            .cloned()
            .expect("provision.sh call");
        assert_eq!(prov_call.argv[2], "ticket");
        assert_eq!(prov_call.argv[3], "INT-42");
        assert_eq!(
            prov_call.argv[1],
            "/home/dev/.cache/somewhere/provision/guest/provision.sh"
        );
        assert_eq!(prov_call.env["SOMEWHERE_BRANCH"], "INT-42");
        assert_eq!(prov_call.env["SOMEWHERE_SOCKS_PROXY"], "172.31.240.1:1080");

        // 6. After services, lookup_stage reads provenance.json and returns InPlace.
        let after = lookup_stage(&verbs, &profile, &op.lookup(), &req, Stage::Services)
            .await
            .unwrap();
        assert!(matches!(after, StageLookup::InPlace { .. }), "{after:?}");
        let stamp_raw =
            fake.files.lock().unwrap()["/home/dev/.config/somewhere/provenance.json"].clone();
        let stamp_json: serde_json::Value = serde_json::from_slice(&stamp_raw).unwrap();
        assert_eq!(stamp_json["bundle_sha256"], json!(bundle::bundle_digest()));
    }

    #[tokio::test]
    async fn firecracker_services_use_and_reconcile_the_inherited_recipe() {
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(ManualClock::new(jiff::Timestamp::UNIX_EPOCH));
        let fake = FakeGuest::new();
        let verbs = test_verbs(&fake);
        let mut profile = test_profile(dir.path().to_path_buf(), clock.clone());
        profile.guest_user = "custom_guest".into();
        let mut req = test_request();
        req.repair = true;
        let op = test_op(&clock);
        let recipe_digest = "a".repeat(64);
        *fake.inherited_recipe.lock().unwrap() = InheritedRecipe::Present(recipe_digest.clone());

        run_stage(&verbs, &profile, &op, &req, Stage::Services)
            .await
            .unwrap();
        {
            let calls = fake.calls.lock().unwrap();
            assert!(calls.iter().any(|call| {
                call.argv
                    == [
                        "bash".to_owned(),
                        format!("{INHERITED_RECIPE}/provision.sh"),
                        "repair".into(),
                        "INT-42".into(),
                    ]
            }));
            assert!(
                calls
                    .iter()
                    .all(|call| { !call.argv.iter().any(|arg| arg.contains("tar -xf")) })
            );
        }
        {
            let files = fake.files.lock().unwrap();
            let stamp: serde_json::Value = serde_json::from_slice(
                &files["/home/custom_guest/.config/somewhere/provenance.json"],
            )
            .unwrap();
            assert_eq!(stamp["bundle_sha256"], json!(recipe_digest));
        }
        let found = lookup_stage(&verbs, &profile, &op.lookup(), &req, Stage::Services)
            .await
            .unwrap();
        assert!(matches!(found, StageLookup::InPlace { .. }));
        *fake.inherited_recipe.lock().unwrap() = InheritedRecipe::Present("b".repeat(64));
        let changed = lookup_stage(&verbs, &profile, &op.lookup(), &req, Stage::Services)
            .await
            .unwrap();
        assert!(matches!(changed, StageLookup::Absent { .. }));
    }

    #[tokio::test]
    async fn firecracker_services_skip_cleanly_when_no_credentials_set() {
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(ManualClock::new(jiff::Timestamp::UNIX_EPOCH));
        let fake = FakeGuest::new();
        let verbs = test_verbs(&fake);
        let profile = test_profile(dir.path().to_path_buf(), clock.clone());
        let mut req = test_request();
        req.no_credentials = true;
        let op = test_op(&clock);
        *fake.inherited_recipe.lock().unwrap() = InheritedRecipe::Present("a".repeat(64));

        let lookup = lookup_stage(&verbs, &profile, &op.lookup(), &req, Stage::Services)
            .await
            .unwrap();
        assert!(matches!(
            lookup,
            StageLookup::InPlace { ref report }
                if !report.ran && report.result["action"] == json!("created-without-credentials")
        ));

        let report = run_stage(&verbs, &profile, &op, &req, Stage::Services)
            .await
            .unwrap();
        assert!(!report.ran);
        assert_eq!(
            report.result["action"],
            json!("created-without-credentials")
        );
        assert!(
            fake.calls.lock().unwrap().is_empty(),
            "no guest provision.sh calls should run when no_credentials is true"
        );
    }

    #[tokio::test]
    async fn phased_seed_repositories_skip_gitlab_when_no_credentials_set() {
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(ManualClock::new(jiff::Timestamp::UNIX_EPOCH));
        let fake = FakeGuest::new();
        let verbs = test_verbs(&fake);
        let mut profile = test_profile(dir.path().to_path_buf(), clock.clone());
        profile.flow = ProvisionFlow::PhasedSeed;
        profile.backend_label = "apple".into();
        profile.gitlab_ssh_base_url = None;
        let mut req = test_request();
        req.no_credentials = true;
        let op = test_op(&clock);

        let report = run_stage(&verbs, &profile, &op, &req, Stage::Repositories)
            .await
            .unwrap();
        assert!(report.ran);
        assert_eq!(report.result["skipped"], json!("no_credentials"));
        {
            let calls = fake.calls.lock().unwrap();
            let prepare_call = calls
                .iter()
                .find(|c| {
                    c.argv.first().map(String::as_str) == Some("bash")
                        && c.argv
                            .get(1)
                            .is_some_and(|a| a.ends_with("/guest/provision-apple.sh"))
                })
                .expect("provision-apple.sh prepare call");
            assert_eq!(prepare_call.argv[2], "prepare");
            assert_eq!(prepare_call.argv[3], "INT-42");
            assert_eq!(
                prepare_call.env.get("SOMEWHERE_NO_CREDENTIALS").map(String::as_str),
                Some("1")
            );
            assert!(
                calls.iter().all(|c| {
                    !c.argv.iter().any(|a| {
                        a.contains("known_hosts.gitlab")
                            || a.contains("apple-repository.sh")
                            || a.contains("provision-steps.json")
                    })
                }),
                "unexpected GitLab or provision-steps call under no_credentials: {calls:?}"
            );
        }

        // Reconcile lookup stays Absent rather than probing repositories or assuming prepare ran.
        let lookup = lookup_stage(&verbs, &profile, &op.lookup(), &req, Stage::Repositories)
            .await
            .unwrap();
        assert!(
            matches!(lookup, StageLookup::Absent { .. }),
            "expected Absent lookup under no_credentials, got {lookup:?}"
        );

        // Without no_credentials, missing gitlab_ssh_base_url still fails with SW_PROVIDER_CONFIGURATION.
        req.no_credentials = false;
        let err = run_stage(&verbs, &profile, &op, &req, Stage::Repositories)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                ProviderError::Failed {
                    ref reason,
                    ref message,
                } if *reason == reason::SW_PROVIDER_CONFIGURATION
                    && message.contains("GitLab SSH base URL is not configured")
            ),
            "expected SW_PROVIDER_CONFIGURATION error, got {err:?}"
        );
    }

    #[tokio::test]
    async fn firecracker_services_propagate_inherited_recipe_transport_failure() {
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(ManualClock::new(jiff::Timestamp::UNIX_EPOCH));
        let fake = FakeGuest::new();
        let verbs = test_verbs(&fake);
        let profile = test_profile(dir.path().to_path_buf(), clock.clone());
        let req = test_request();
        let op = test_op(&clock);
        *fake.inherited_recipe.lock().unwrap() = InheritedRecipe::Unavailable;

        let result = run_stage(&verbs, &profile, &op, &req, Stage::Services).await;
        assert!(matches!(
            result,
            Err(ProviderError::Failed { reason, .. }) if reason == reason::SW_PROVIDER_TIMEOUT
        ));
        assert_eq!(fake.calls.lock().unwrap().len(), 1);
    }
}
