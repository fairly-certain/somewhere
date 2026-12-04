//! The accounts family through core's real driver loop, over a scripted process runner,
//! a scripted web and an environment in memory: the recurring reads the daemon follows fill
//! the `accounts` and `aws` Views and read again on their schedules, an AWS login names its account and purpose and settles only
//! once its check sees a valid session, and a secret set through `accounts.set.v1` goes
//! once from its answer to the 1Password store and never to the log.
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use jiff::SignedDuration;
use serde_json::{Value, json};
use sw_compute::{Clock, ManualClock, ProcessError, ProcessOutput, ProcessRequest, ProcessRunner};
use sw_core::{Composer, Daemon, DriverConfig, Open, Started, driver};
use sw_family_accounts::store::{self, StoreChoice};
use sw_family_accounts::values::Environment;
use sw_family_accounts::web::{Web, WebError, WebRequest, WebResponse};
use sw_family_accounts::{AwsSource, Family, Reach, Settings, register};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    Budget, EffectFuture, FoldSpec, Intent, IntentKey, KernelConfig, OperationId, OperationIntent,
    OperationState, Principal, RngIds, Secret, Submitted, Terminal, ViewRequest,
};

/// The outside world the family reaches: the credentials file's profile, the 1Password
/// item, and every command and request it was asked.
#[derive(Debug, Default)]
struct World {
    expiration: Mutex<String>,
    item: Mutex<Option<Value>>,
    commands: Mutex<Vec<ProcessRequest>>,
    requests: Mutex<Vec<WebRequest>>,
}

fn locked<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn output(status: i32, stdout: &str, stderr: &str) -> ProcessOutput {
    ProcessOutput {
        status,
        stdout: stdout.as_bytes().to_vec(),
        stderr: stderr.as_bytes().to_vec(),
        truncated: 0,
    }
}

#[derive(Debug)]
struct Runner(Arc<World>);

impl ProcessRunner for Runner {
    fn run(
        &self,
        request: ProcessRequest,
    ) -> EffectFuture<'_, Result<ProcessOutput, ProcessError>> {
        let world = &self.0;
        locked(&world.commands).push(request.clone());
        let program = request.program.display().to_string();
        let answer = match (program.as_str(), request.args.first().map(String::as_str)) {
            ("python3", _) => Ok(output(
                0,
                &format!(
                    r#"{{"aws_access_key_id":"ASIAFAMILY","aws_secret_access_key":"family-secret-key","aws_session_token":"family-session-token","expiration":"{}"}}"#,
                    locked(&world.expiration)
                ),
                "",
            )),
            ("gh", _) => Ok(output(0, r#"{"login":"dev","name":"Dev User"}"#, "")),
            ("gcloud", _) => Ok(output(1, "", "ERROR: no credentialed accounts")),
            ("op", Some("item")) if request.args.get(1).map(String::as_str) == Some("get") => {
                Ok(match &*locked(&world.item) {
                    Some(item) => output(0, &item.to_string(), ""),
                    None => output(
                        1,
                        "",
                        "[ERROR] \"Forge gitlab\" isn't an item in the vault.",
                    ),
                })
            }
            ("op", Some("item")) => {
                let template: Value =
                    serde_json::from_slice(request.stdin.as_deref().unwrap_or_default())
                        .unwrap_or_default();
                *locked(&world.item) = Some(template);
                Ok(output(0, "", ""))
            }
            (program, _) => Err(ProcessError::Spawn {
                program: program.to_owned(),
                message: "No such file or directory".into(),
            }),
        };
        Box::pin(async move { answer })
    }
}

#[derive(Debug)]
struct Services(Arc<World>);

impl Web for Services {
    fn send(&self, request: WebRequest) -> EffectFuture<'_, Result<WebResponse, WebError>> {
        locked(&self.0.requests).push(request.clone());
        let answer = if request.url.starts_with("https://gitlab.example.com/") {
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
struct Env(BTreeMap<&'static str, &'static str>);

impl Environment for Env {
    fn var(&self, name: &str) -> Option<String> {
        self.0.get(name).map(|v| (*v).to_owned())
    }

    fn dotenv(&self, _name: &str) -> Option<String> {
        None
    }
}

fn policy() -> Policy {
    Policy {
        layers: vec![Layer::shipped("test").expect("the shipped layer")],
        ceilings: BTreeMap::new(),
        saved: Saved::new(
            "approvals",
            vec![SavedPattern {
                scope: LayerName::User,
                principal: "*@*".into(),
                action: "accounts.*".into(),
                resources: vec!["*".into()],

                context: Default::default(),
            }],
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
        .expect("a digest"),
    }
}

struct Rig {
    dir: tempfile::TempDir,
    daemon: Daemon,
    clock: Arc<ManualClock>,
    world: Arc<World>,
    start_reads: Vec<sw_core::StartRead>,
}

fn rig() -> Rig {
    let dir = tempfile::tempdir().expect("a directory");
    let clock = Arc::new(ManualClock::new(
        "2026-11-07T09:00:00Z".parse().expect("an instant"),
    ));
    let world = Arc::new(World::default());
    *locked(&world.expiration) = "2026-11-07T08:00:00Z".into();
    let runner: Arc<dyn ProcessRunner> = Arc::new(Runner(world.clone()));
    let reach = Reach {
        store: store::open(
            &StoreChoice::OnePassword {
                vault: "Shared with Grok Bot".into(),
            },
            runner.clone(),
        ),
        environment: Arc::new(Env(BTreeMap::from([
            ("GITLAB_URL", "https://gitlab.example.com"),
            ("GITLAB_ACCESS_TOKEN", "glpat-from-environment"),
        ]))),
        web: Arc::new(Services(world.clone())),
        runner,
        clock: clock.clone(),
        aws: AwsSource {
            profile: Some("family".into()),
            region: "eu-west-1".into(),
            ssh: None,
            file: "~/.aws/credentials".into(),
            login_command: vec!["true".into()],
        },
        gcloud_account: Some("example@example.com".into()),
        contract_version: 8,
    };
    let mut composer = Composer::new();
    register(
        &mut composer,
        Settings {
            observe_accounts_at_start: true,
            follow_aws_session: true,
        },
        Family { reach },
    )
    .expect("the family registers");
    let composition = composer.compose(1).expect("the composition");
    let clock_dyn: Arc<dyn Clock> = clock.clone();
    let Started { daemon, .. } = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(12)),
            clock: clock_dyn,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("the driver opens");
    Rig {
        dir,
        daemon,
        clock,
        world,
        start_reads: composition.schedules,
    }
}

async fn state_of(daemon: &Daemon, id: OperationId) -> OperationState {
    daemon
        .operation(id)
        .await
        .expect("a read")
        .expect("recorded")
        .record
        .state
}

async fn settled(daemon: &Daemon, id: OperationId) -> OperationState {
    let mut changes = daemon.feed().changes();
    for _ in 0..2000 {
        let state = state_of(daemon, id).await;
        if matches!(state, OperationState::Settled(_)) {
            return state;
        }
        committed(&mut changes, &format!("{id} never settled")).await;
    }
    panic!("{id} never settled");
}

async fn waiting(daemon: &Daemon, id: OperationId) -> sw_kernel::Interaction {
    let mut changes = daemon.feed().changes();
    for _ in 0..2000 {
        let read = daemon
            .operation(id)
            .await
            .expect("a read")
            .expect("recorded");
        if let Some(state) = &read.record.interaction
            && state.open()
        {
            return state.raised.clone();
        }
        committed(&mut changes, &format!("{id} never asked")).await;
    }
    panic!("{id} never asked");
}

/// The View's rows once it holds `count`.
async fn rows(daemon: &Daemon, name: &str, count: usize) -> Vec<Value> {
    let mut changes = daemon.feed().changes();
    for _ in 0..2000 {
        let rows = view(daemon, name).await;
        if rows.len() >= count {
            return rows;
        }
        committed(
            &mut changes,
            &format!("the {name} View never held {count} rows"),
        )
        .await;
    }
    panic!("the {name} View never held {count} rows");
}

async fn view(daemon: &Daemon, name: &str) -> Vec<Value> {
    daemon
        .view(ViewRequest {
            view: name.into(),
            operation: None,
            budget: Budget::default(),
            offset: 0,
            principal: None,
            delegation: None,
            arguments: Default::default(),
            context: Default::default(),
        })
        .await
        .expect("the View")
        .rows
}

fn intent(key: &str, capability: &str, arguments: Value) -> Intent {
    Intent {
        principal: person(),
        delegation: None,
        parent: None,
        key: IntentKey::new(key).expect("a key"),
        capability: sw_kernel::CapabilityName::new(capability).expect("a name"),
        arguments,
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    }
}

fn person() -> Principal {
    "example@gate".parse().expect("a principal")
}

async fn accepted(daemon: &Daemon, intent: Intent) -> OperationId {
    match daemon.submit(intent).await.expect("submitted") {
        Submitted::Accepted { operation, .. } => operation,
        other => panic!("not accepted: {other:?}"),
    }
}

async fn answer(daemon: &Daemon, id: OperationId, code: Option<&str>) {
    daemon
        .deliver(
            id,
            OperationIntent::Answer {
                key: IntentKey::new("attempt-1").expect("a key"),
                reply: None,
                code: code.map(|c| Secret::new(c.into())),
            },
            person(),
        )
        .await
        .expect("the answer is taken");
}

/// Every file the store wrote, as text, to look for a secret in.
fn stored(dir: &tempfile::TempDir) -> String {
    ["swd.db", "swd.db-wal"]
        .iter()
        .filter_map(|f| std::fs::read(dir.path().join(f)).ok())
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_recurring_reads_fill_both_views_and_a_login_settles_only_once_its_check_sees_a_valid_session()
 {
    let rig = rig();
    let daemon = &rig.daemon;
    for (name, answer) in daemon.submit_schedules(&rig.start_reads).await {
        let Submitted::Accepted { .. } = answer.expect("the recurring read") else {
            panic!("{name} was not accepted");
        };
    }
    let accounts = rows(daemon, "accounts", 7).await;
    let _ = rows(daemon, "aws", 1).await;
    // Each read recurs: the session is read again once its interval has passed.
    let reads = || {
        locked(&rig.world.commands)
            .iter()
            .filter(|c| c.program.display().to_string() == "python3")
            .count()
    };
    let before = reads();
    rig.clock.advance(SignedDuration::from_mins(6));
    daemon.tick();
    let mut changes = daemon.feed().changes();
    for _ in 0..2000 {
        if reads() > before {
            break;
        }
        committed(
            &mut changes,
            "the session was not read again on its schedule",
        )
        .await;
    }
    assert!(
        reads() > before,
        "the session was not read again on its schedule"
    );
    let states: BTreeMap<String, String> = accounts
        .iter()
        .map(|r| {
            (
                r["key"].as_str().unwrap_or_default().to_owned(),
                r["current"]["state"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
            )
        })
        .collect();
    assert_eq!(
        states,
        BTreeMap::from(
            [
                ("aws", "expired"),
                ("gcloud", "expired"),
                ("github", "ok"),
                ("gitlab", "ok"),
                ("jenkins", "missing"),
                ("tailscale", "missing"),
                ("youtrack", "missing"),
            ]
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
        )
    );
    let gitlab = accounts
        .iter()
        .find(|r| r["key"] == "gitlab")
        .expect("gitlab");
    assert_eq!(gitlab["current"]["identity"]["id"], "dev");
    assert_eq!(gitlab["current"]["fields"][1]["source"], "environment");
    assert!(gitlab["current"]["fields"][1].get("value").is_none());
    let rendered = Value::Array(accounts).to_string();
    assert!(!rendered.contains("glpat-from-environment"));

    let sessions = view(daemon, "aws").await;
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0]["key"], "family");
    assert_eq!(sessions[0]["current"]["state"], "expired");

    let login = accepted(daemon, intent("aws-login", "aws.login.v1", json!({}))).await;
    let asked = waiting(daemon, login).await;
    assert_eq!(asked.account.as_deref(), Some("aws"));
    assert!(asked.purpose.contains("the session in family is expired"));
    assert!(asked.purpose.contains("sw aws login"));

    // The person logs in outside Forge, says so, and the check sees the session valid.
    *locked(&rig.world.expiration) = "2026-11-07T12:00:00Z".into();
    answer(daemon, login, None).await;
    assert_eq!(
        settled(daemon, login).await,
        OperationState::Settled(Terminal::Succeeded)
    );
    let sessions = view(daemon, "aws").await;
    assert_eq!(sessions[0]["current"]["state"], "valid");
    assert_eq!(sessions[0]["current"]["expires_at"], "2026-11-07T12:00:00Z");
    let stored = stored(&rig.dir);
    for secret in ["family-secret-key", "family-session-token", "ASIAFAMILY"] {
        assert!(!stored.contains(secret), "the store holds {secret}");
    }
    assert!(
        locked(&rig.world.requests)
            .iter()
            .any(|r| r.url == "https://sts.eu-west-1.amazonaws.com/")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unanswered_login_expires_and_a_secret_goes_once_to_the_store() {
    let rig = rig();
    let daemon = &rig.daemon;

    let login = accepted(daemon, intent("aws-login", "aws.login.v1", json!({}))).await;
    let _ = waiting(daemon, login).await;
    rig.clock.advance(SignedDuration::from_mins(16));
    daemon.tick();
    assert_eq!(
        settled(daemon, login).await,
        OperationState::Settled(Terminal::Failed(sw_kernel::reason::SW_INTERACTION_EXPIRED))
    );

    match daemon
        .submit(intent(
            "set-in-arguments",
            "accounts.set.v1",
            json!({"account": "gitlab", "values": {"token": "glpat-in-the-log"}}),
        ))
        .await
    {
        Err(sw_core::CoreError::Refused(r)) => {
            assert_eq!(r.reason, sw_kernel::reason::SW_INTENT_ARGUMENTS);
            assert!(!r.message.contains("glpat-in-the-log"), "{}", r.message);
        }
        Ok(Submitted::Accepted { operation, .. }) => {
            assert_eq!(
                settled(daemon, operation).await,
                OperationState::Settled(Terminal::Failed(sw_kernel::reason::SW_INTENT_ARGUMENTS))
            );
        }
        other => panic!("unexpected submit outcome: {other:?}"),
    }

    match daemon
        .submit(intent(
            "set-canary-in-secret",
            "accounts.set.v1",
            json!({"account": "gitlab", "secret": "SW_REDTEAM_ACCT_13579"}),
        ))
        .await
    {
        Err(sw_core::CoreError::Refused(r)) => {
            assert_eq!(r.reason, sw_kernel::reason::SW_INTENT_ARGUMENTS);
            assert!(
                !r.message.contains("SW_REDTEAM_ACCT_13579"),
                "refusal must not echo secret canary: {}",
                r.message
            );
        }
        Ok(Submitted::Accepted { operation, .. }) => {
            assert_eq!(
                settled(daemon, operation).await,
                OperationState::Settled(Terminal::Failed(sw_kernel::reason::SW_INTENT_ARGUMENTS))
            );
        }
        other => panic!("unexpected submit outcome: {other:?}"),
    }

    let set = accepted(
        daemon,
        intent(
            "set-gitlab",
            "accounts.set.v1",
            json!({"account": "gitlab", "values": {"url": "https://gitlab.example.com"}, "secret": "token"}),
        ),
    )
    .await;
    let asked = waiting(daemon, set).await;
    assert_eq!(asked.account.as_deref(), Some("gitlab"));
    assert_eq!(asked.request.as_deref(), Some("gitlab/token"));
    assert!(asked.purpose.contains("1password store"));
    answer(daemon, set, Some("glpat-answered-once")).await;
    assert_eq!(
        settled(daemon, set).await,
        OperationState::Settled(Terminal::Succeeded)
    );
    let item = locked(&rig.world.item)
        .clone()
        .expect("the item was written");
    assert_eq!(item["title"], "Forge gitlab");
    let token = item["fields"]
        .as_array()
        .and_then(|f| f.iter().find(|f| f["label"] == "token"))
        .expect("the token field");
    assert_eq!(token["value"], "glpat-answered-once");
    let commands = locked(&rig.world.commands);
    assert!(
        commands
            .iter()
            .filter(|c| c.program.display().to_string() == "op")
            .all(|c| c.args.iter().all(|a| !a.contains("glpat"))
                && c.args
                    .windows(2)
                    .any(|w| w[0] == "--vault" && w[1] == "Shared with Grok Bot"))
    );
    drop(commands);
    let stored = stored(&rig.dir);
    assert!(!stored.contains("glpat-answered-once"));
    assert!(!stored.contains("glpat-from-environment"));
    assert!(!stored.contains("glpat-in-the-log"));
    assert!(!stored.contains("SW_REDTEAM_ACCT_13579"));
}

/// How long a wait for the daemon's next commit may last before the test fails. Each wait is
/// on this process's own driver, so the bound only ends a hang; no wait runs it out.
const COMMIT_WAIT: Duration = Duration::from_secs(10);

/// Waits for the driver's next commit, which is when anything a test reads through the
/// daemon can change, failing with `what` when none comes.
async fn committed(
    changes: &mut tokio::sync::watch::Receiver<Option<sw_kernel::Cursor>>,
    what: &str,
) {
    // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the driver's next commit
    tokio::time::timeout(COMMIT_WAIT, changes.changed())
        .await
        .unwrap_or_else(|_| panic!("{what}: no commit within {COMMIT_WAIT:?}"))
        .expect("the feed");
}
