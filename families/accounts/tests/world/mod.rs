//! The fake world the accounts family's failures table and class laws run in: a scripted
//! process runner standing for 1Password, the AWS credentials file and gcloud, a fake
//! compute instance whose `Inventory` and `Executor` stand for the machines `aws.sync.v1`
//! reaches, a scripted web and an environment in memory, each answering as the case sets it,
//! and the family composed over them. Nothing here reaches a real store, cloud or guest.
#![allow(dead_code, reason = "each test binary uses part of the world")]

use std::collections::BTreeSet;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::{Value, json};
use sw_compute::{
    Allocation, Constraints, CoverageScope, Executor, Instance, InstanceId, Inventory,
    InventoryPage, InventoryQuery, Isolation, LookupContext, MachineState, ManualClock,
    OperationContext, PageCoverage, Persistence, PlacementTerms, Platform, ProcessError,
    ProcessOutput, ProcessRequest, ProcessRunner, ProviderError, ProviderKind, Resource,
    ResourceGeneration, ResourceId, RunOutput, RunReply, RunRequest, reason,
};
use sw_core::{Composer, Composition};
use sw_family_accounts::store::{self, StoreChoice};
use sw_family_accounts::values::Environment;
use sw_family_accounts::web::{Auth, Web, WebError, WebRequest, WebResponse};
use sw_family_accounts::{AwsSource, Family, Reach, Settings, register};
use sw_kernel::{
    AttemptNo, CoverageStatus, Disposition, EffectFuture, InteractionReply, Observation,
    ProviderClass, Secret,
};

/// How the fake compute instance's inventory and guest executor answer `aws.sync.v1`.
#[derive(Debug, Clone)]
pub(crate) enum Merge {
    /// One running machine (`int-9313`) that succeeds, one running machine (`int-1`) that
    /// fails, and one stopped machine (`int-2`).
    Mixed,
    /// Single running machine (`int-9313`) whose guest merge succeeds.
    Succeeds,
    /// Single running machine (`int-9313`) whose guest merge fails and echoes its stdin on
    /// stderr — proving `aws.sync.v1` never echoes guest stderr/stdin into receipts or errors.
    EchoesInput,
    /// Single running machine (`int-9313`) whose executor fails with a provider error.
    ProviderFails,
    /// Empty inventory (no machines).
    Empty,
}

/// How `gcloud auth print-access-token` answers.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Gcloud {
    NotInstalled,
    SignedOut,
    SignedIn,
}

/// The outside world, which each case sets before it runs.
#[derive(Debug)]
pub(crate) struct World {
    /// The profile's expiration; none means the credentials file has no such profile.
    pub(crate) expiration: Mutex<Option<String>>,
    pub(crate) gcloud: Mutex<Gcloud>,
    /// Whether 1Password takes a write.
    pub(crate) store_writes: Mutex<bool>,
    pub(crate) merge: Mutex<Merge>,
    /// The profile's keys.
    pub(crate) keys: Mutex<[&'static str; 3]>,
    /// Whether 1Password refuses a write with a first line that echoes the item.
    pub(crate) store_echoes: Mutex<bool>,
    /// Whether 1Password keeps what it is given and reads it back; off, it holds nothing.
    pub(crate) store_keeps: Mutex<bool>,
    pub(crate) item: Mutex<Option<Value>>,
    /// Whether the environment carries GitLab's token.
    pub(crate) environment_token: Mutex<bool>,
    /// What each merge into the guests was given, kept once: the sync's effect, which the
    /// class laws observe.
    pub(crate) merged: Mutex<BTreeSet<String>>,
    /// Simulated zsh startup files for `secrets.sync.v1`.
    pub(crate) shell_profiles: Mutex<std::collections::BTreeMap<String, String>>,
    /// Simulated `~/.config/somewhere/secrets.env` `(mode, contents)`.
    pub(crate) secrets_file: Mutex<Option<(u32, String)>>,
}

pub(crate) fn locked<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn output(status: i32, stdout: &str, stderr: &str) -> ProcessOutput {
    ProcessOutput {
        status,
        stdout: stdout.as_bytes().to_vec(),
        stderr: stderr.as_bytes().to_vec(),
        truncated: 0,
    }
}

#[derive(Debug)]
pub(crate) struct Runner(pub(crate) Arc<World>);

impl ProcessRunner for Runner {
    fn run(
        &self,
        request: ProcessRequest,
    ) -> EffectFuture<'_, Result<ProcessOutput, ProcessError>> {
        let world = &self.0;
        let program = request.program.display().to_string();
        let spawn = |program: &str| {
            Err(ProcessError::Spawn {
                program: program.to_owned(),
                message: "No such file or directory".into(),
            })
        };
        let answer = match (program.as_str(), request.args.first().map(String::as_str)) {
            ("python3", _) => match &*locked(&world.expiration) {
                Some(expiration) => {
                    let [id, key, token] = *locked(&world.keys);
                    Ok(output(
                        0,
                        &format!(
                            r#"{{"aws_access_key_id":"{id}","aws_secret_access_key":"{key}","aws_session_token":"{token}","expiration":"{expiration}"}}"#
                        ),
                        "",
                    ))
                }
                None => Ok(output(2, "", "")),
            },
            ("gh", _) => Ok(output(0, r#"{"login":"dev","name":"Dev User"}"#, "")),
            ("gcloud", _) => match *locked(&world.gcloud) {
                Gcloud::NotInstalled => spawn("gcloud"),
                Gcloud::SignedOut => Ok(output(1, "", "ERROR: no credentialed accounts")),
                Gcloud::SignedIn => Ok(output(0, "ya29.token", "")),
            },
            ("op", Some("item")) if request.args.get(1).map(String::as_str) == Some("get") => {
                match (*locked(&world.store_keeps), &*locked(&world.item)) {
                    (true, Some(item)) => Ok(output(0, &item.to_string(), "")),
                    _ => Ok(output(
                        1,
                        "",
                        "[ERROR] \"Forge gitlab\" isn't an item in the vault.",
                    )),
                }
            }
            ("op", Some("item")) => {
                let given = String::from_utf8_lossy(request.stdin.as_deref().unwrap_or_default())
                    .into_owned();
                if *locked(&world.store_echoes) {
                    Ok(output(1, "", &format!("[ERROR] invalid item {given}\n")))
                } else if *locked(&world.store_writes) {
                    if *locked(&world.store_keeps) {
                        *locked(&world.item) = serde_json::from_str(&given).ok();
                    }
                    Ok(output(0, "", ""))
                } else {
                    Ok(output(
                        1,
                        "",
                        "[ERROR] 2026/11/17 09:00:00 You are not currently signed in.\n",
                    ))
                }
            }
            (program, _) => spawn(program),
        };
        Box::pin(async move { answer })
    }
}

#[derive(Debug)]
struct FakeProvider(Arc<World>);

fn resource(name: &str, state: MachineState) -> Resource {
    Resource {
        id: ResourceId(format!("res_fake_{name}")),
        name: name.to_owned(),
        external_id: None,
        generation: ResourceGeneration(1),
        state,
        platform: Platform {
            os: "linux".into(),
            arch: "amd64".into(),
        },
        memory_mib: Some(4096),
        actions: BTreeSet::new(),
        idle_since: None,
        provenance: None,
        channel: None,
        address: None,
        metadata: Default::default(),
    }
}

impl Inventory for FakeProvider {
    fn observe(
        &self,
        query: InventoryQuery,
    ) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        let mode = locked(&self.0.merge).clone();
        let all = match mode {
            Merge::Empty => Vec::new(),
            Merge::Mixed => vec![
                resource("int-1", MachineState::Running),
                resource("int-2", MachineState::Stopped),
                resource("int-9313", MachineState::Running),
            ],
            Merge::Succeeds | Merge::EchoesInput | Merge::ProviderFails => {
                vec![resource("int-9313", MachineState::Running)]
            }
        };
        let resources = all
            .into_iter()
            .filter(|r| query.names.is_empty() || query.names.contains(&r.name))
            .collect();
        Box::pin(async move {
            Ok(InventoryPage {
                resources,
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

impl Executor for FakeProvider {
    fn run<'a>(
        &'a self,
        _op: &'a OperationContext,
        request: RunRequest,
    ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
        let given =
            String::from_utf8_lossy(request.stdin.as_deref().unwrap_or_default()).into_owned();
        locked(&self.0.merged).insert(format!("{} {given}", request.machine));
        let mode = locked(&self.0.merge).clone();
        let answer = match mode {
            Merge::ProviderFails => Err(ProviderError::Failed {
                reason: reason::SW_PROVIDER_READ_FAILED,
                message: "guest control unreachable".into(),
            }),
            Merge::EchoesInput => Ok(RunReply::Ran(
                RunOutput {
                    status: 1,
                    stdout: Vec::new(),
                    stderr: format!("cannot merge {given}\n").into_bytes(),
                    truncated: false,
                }
                .into(),
            )),
            Merge::Mixed if request.machine == "int-1" => Ok(RunReply::Ran(
                RunOutput {
                    status: 1,
                    stdout: Vec::new(),
                    stderr: b"python3 failed\n".to_vec(),
                    truncated: false,
                }
                .into(),
            )),
            _ => Ok(RunReply::Ran(
                RunOutput {
                    status: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    truncated: false,
                }
                .into(),
            )),
        };
        Box::pin(async move { answer })
    }

    fn reconcile<'a>(
        &'a self,
        _at: &'a LookupContext,
        request: &'a RunRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        let observation = Observation {
            provider: "local".into(),
            native: json!({"machine": request.machine}),
        };
        Box::pin(async move { Ok(Disposition::Unknown { observation }) })
    }
}

#[derive(Debug)]
pub(crate) struct Services;

impl Web for Services {
    fn send(&self, request: WebRequest) -> EffectFuture<'_, Result<WebResponse, WebError>> {
        let planted = match &request.auth {
            Auth::Header { value, .. } if value.contains("planted") => Some(value.clone()),
            _ => None,
        };
        let answer = if let Some(token) = planted {
            // A wrong answer the service echoes back.
            Ok(WebResponse {
                status: 401,
                body: format!(r#"{{"message":"401 Unauthorized: {token}"}}"#).into_bytes(),
            })
        } else if request.url.starts_with("https://gitlab.example.com/") {
            Ok(WebResponse {
                status: 200,
                body: br#"{"username":"dev","name":"Example User"}"#.to_vec(),
            })
        } else if request.url.starts_with("https://sts.") {
            Ok(WebResponse {
                status: 200,
                body: b"<GetCallerIdentityResponse/>".to_vec(),
            })
        } else {
            Err(WebError::Unreachable {
                host: request.host(),
                message: "no route".into(),
            })
        };
        Box::pin(async move { answer })
    }
}

#[derive(Debug)]
pub(crate) struct Env(pub(crate) Arc<World>);

impl Environment for Env {
    fn var(&self, name: &str) -> Option<String> {
        match name {
            "GITLAB_URL" => Some("https://gitlab.example.com".into()),
            "GITLAB_ACCESS_TOKEN" if *locked(&self.0.environment_token) => {
                Some("glpat-from-environment".into())
            }
            _ => None,
        }
    }

    fn dotenv(&self, _name: &str) -> Option<String> {
        None
    }

    fn secrets_path(&self) -> String {
        "/home/dev/.config/somewhere/secrets.env".into()
    }

    fn read_shell_profile(&self, name: &str) -> Result<Option<String>, String> {
        Ok(locked(&self.0.shell_profiles).get(name).cloned())
    }

    fn read_secrets_file(&self) -> Result<Option<(u32, String)>, String> {
        Ok(locked(&self.0.secrets_file).clone())
    }

    fn write_secrets_file(&self, contents: &str) -> Result<(), String> {
        *locked(&self.0.secrets_file) = Some((0o600, contents.to_owned()));
        Ok(())
    }
}

/// The family over `world`: with the session profile or none, the configured Google account
/// or none, and a provider instance with guest execution or none.
pub(crate) fn composition(
    world: &Arc<World>,
    profile: Option<&str>,
    gcloud_account: Option<&str>,
    with_provider: bool,
) -> Composition {
    let runner: Arc<dyn ProcessRunner> = Arc::new(Runner(world.clone()));
    let reach = Reach {
        store: store::open(
            &StoreChoice::OnePassword {
                vault: "Failures".into(),
            },
            runner.clone(),
        ),
        environment: Arc::new(Env(world.clone())),
        web: Arc::new(Services),
        runner,
        clock: Arc::new(ManualClock::new(
            "2026-11-17T09:00:00Z".parse().expect("an instant"),
        )),
        aws: AwsSource {
            profile: profile.map(str::to_owned),
            region: "eu-west-1".into(),
            ssh: None,
            file: "~/.aws/credentials".into(),
            login_command: vec!["true".into()],
        },
        gcloud_account: gcloud_account.map(str::to_owned),
        contract_version: 8,
    };
    let mut composer = Composer::new();
    if with_provider {
        let provider = Arc::new(FakeProvider(world.clone()));
        let instance = Instance {
            id: InstanceId::new("local").expect("id"),
            kind: ProviderKind::new("fake").expect("kind"),
            class: ProviderClass::EvidenceOnly,
            capabilities: Vec::new(),
            constraints: Constraints {
                architectures: vec!["amd64".into()],
                isolation: Isolation::Vm,
                persistence: Persistence::Persistent,
                max_memory_mib: None,
                allocation: Allocation::Allocate,
                hosts: vec!["linux/amd64".into()],
                channel: false,
            },
            configuration: None,
            placement: PlacementTerms::default(),
            host: None,
            ready: None,
            inventory: Some(provider.clone()),
            lifecycle: None,
            allocator: None,
            executor: Some(provider),
            workspace_fs: None,
            file_transfer: None,
            guest_cas: None,
            captures: None,
            economics: None,
            host_pressure: None,
            preview: None,
            faults: None,
        };
        composer.instance(instance);
    }
    register(
        &mut composer,
        Settings {
            observe_accounts_at_start: false,
            follow_aws_session: false,
        },
        Family { reach },
    )
    .expect("the family registers");
    composer.compose(1).expect("the composition")
}

/// A reply to the attempt the handler last raised.
pub(crate) fn reply(answered: bool, code: Option<&str>) -> InteractionReply {
    InteractionReply {
        attempt: AttemptNo::new(NonZeroU32::MIN),
        request: Some("raised".into()),
        answered,
        code: code.map(|c| Secret::new(c.into())),
    }
}
