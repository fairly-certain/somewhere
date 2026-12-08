//! `gitlab.mirror.refresh.v1` (base-construction-rethink.md, options A and B; Phase P3 of
//! `provisioning-on-verbs.md`): the host keeps a bare Git mirror of every repository in the
//! provisioning manifest, which base construction bundles from and guests fetch from on the
//! Forge bridge. The daemon follows the refresh as a recurring read, every 15 minutes unless
//! `machines.mirror_refresh` says otherwise, and a person or agent can ask for one early.
//!
//! The refresh runs `git` directly through `swd`'s [`ProcessRunner`] up to six
//! repositories at a time — no shell-out to the Go CLI. It clones absent mirrors and fetches
//! existing ones with `--prune`, records each repository's state (`absent`, `cloning`,
//! `current`, `stale`, or `failed`), default head, branch heads, and fetch timestamps durably
//! under `~/.local/share/somewhere/mirror-records/`, folds one row per repository into
//! the `mirrors` View keyed by manifest path, and names the repositories that moved or failed.

pub mod serve;
mod store;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use futures_util::future::join_all;
use jiff::SignedDuration;
use serde_json::{Map, Value, json};
use sw_compute::{Clock, ProcessRunner};
use sw_core::{Composer, DaemonSlot, StartRead};
use sw_kernel::describe::Describe;
use sw_kernel::{
    Budget, CapabilityDecl, CapabilityName, Code, Effect, EffectCall, EffectError, EffectFuture,
    Execute, FoldSpec, Rate, Reason, Receipt, Recurrence, SchemaDoc, SourceBudget, ViewDecl,
    ViewRequest,
};
use tokio::sync::{Mutex, Semaphore};

use self::store::{
    Entry, MANIFEST, Outcome, State, Store, count_changed_refs, parse_manifest,
    resolve_gitlab_ssh_base,
};
use crate::SwdError;

/// The capability, its View, its adapter and the source its schedule spends.
pub const CAPABILITY: &str = "gitlab.mirror.refresh.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): swd's own verb name, which it registers; forge-names is generated from its declaration
pub const VIEW: &str = "mirrors";
pub const ADAPTER: &str = "gitlab-mirrors";

/// How often the daemon refreshes the mirrors when the configuration says nothing.
pub const DEFAULT_INTERVAL: SignedDuration = SignedDuration::from_mins(15);

/// How long one refresh may run: the first clone of all 54 repositories took under
/// three minutes on the Linux host; an incremental fetch takes seconds.
const TIMEOUT: SignedDuration = SignedDuration::from_mins(60);
const DEFAULT_PARALLEL: usize = 6;

/// The reasons the capability fails with.
pub mod reason {
    use sw_kernel::Reason;

    /// The refresh ran but answered nothing Forge can read.
    pub const SW_MIRROR_REFRESH_FAILED: Reason = Reason::new("SW_MIRROR_REFRESH_FAILED");
    /// The mirror configuration is invalid or unavailable.
    pub const SW_MIRROR_UNAVAILABLE: Reason = Reason::new("SW_MIRROR_UNAVAILABLE");
}

const NO_ARGUMENTS: &str = r#"{"type":"object","additionalProperties":false}"#;
const OUTPUT: &str = r#"{"type":"object","properties":{"source":{"type":"string"},"repositories":{"type":"array"},"moved":{"type":"array"},"failed":{"type":"array"}}}"#;

/// What the composition root decides.
#[derive(Debug, Clone, Default)]
pub struct Settings {
    /// Host home directory containing `.local/share/somewhere/mirrors{,-records}`.
    pub home: PathBuf,
    /// Active workspace context name (`None` or `"default"` keeps default settings).
    pub context: Option<String>,
    /// Context integrations override (`contexts.<name>.integrations`).
    pub integrations: Option<sw_config::ContextIntegrationsConfig>,
    /// GitLab SSH base URL from `config.toml` (`gitlab.ssh_base_url`), or default when empty.
    pub gitlab_ssh_base: String,
    /// The schedule, or none when `machines.mirror_refresh` is 0.
    pub interval: Option<SignedDuration>,
    /// Whether the daemon follows the recurring refresh. The harness never does, so a
    /// gate never reaches GitLab.
    pub follow: bool,
}

fn vpn_blocking_state(rows: &[Value]) -> Option<String> {
    let mut blocked: Option<String> = None;
    for row in rows {
        let mode = row
            .get("placement")
            .and_then(|p| p.get("mode"))
            .and_then(Value::as_str);
        if mode == Some("none") {
            return None;
        }
        if let Some(profile) = row.get("profile") {
            let enabled = profile
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            if !enabled {
                continue;
            }
            let state = profile.get("state").and_then(Value::as_str);
            match state {
                Some("connected" | "off") => return None,
                Some(
                    s @ ("needs_code"
                    | "needs-code"
                    | "authentication_failed"
                    | "authentication-failed"
                    | "auth-failed"
                    | "manual_renewal_required"
                    | "manual-renewal-required"
                    | "disconnected"
                    | "reconnecting"
                    | "connecting"
                    | "authenticating"),
                ) if blocked.is_none() => {
                    blocked = Some(s.to_owned());
                }
                _ => {}
            }
        }
    }
    blocked
}

fn failed(reason: Reason, message: String) -> EffectError {
    EffectError {
        code: Code::Failed,
        reason,
        message,
        chain: Vec::new(),
        retryable: true,
    }
}

struct Refresh {
    store: Store,
    context: Option<String>,
    entries: Vec<Entry>,
    parallel: usize,
    serial: Arc<Mutex<()>>,
    slot: Option<DaemonSlot>,
}

impl Refresh {
    fn new(
        runner: Arc<dyn ProcessRunner>,
        clock: Arc<dyn Clock>,
        settings: &Settings,
    ) -> Result<Self, String> {
        let entries = parse_manifest(MANIFEST)?;
        let forge_dir = settings.home.join(".local").join("share").join("somewhere");
        let base = resolve_gitlab_ssh_base(
            settings.context.as_deref(),
            &settings.gitlab_ssh_base,
            settings.integrations.as_ref(),
        );
        Ok(Self {
            store: Store {
                runner,
                clock,
                root: forge_dir.join("mirrors"),
                records: forge_dir.join("mirror-records"),
                base,
            },
            context: settings.context.clone(),
            entries,
            parallel: DEFAULT_PARALLEL,
            serial: Arc::new(Mutex::new(())),
            slot: None,
        })
    }

    fn with_slot(mut self, slot: DaemonSlot) -> Self {
        self.slot = Some(slot);
        self
    }

    async fn vpn_unavailable_state(&self) -> Option<String> {
        let daemon = self.slot.as_ref()?.get()?;
        let page = daemon
            .view(ViewRequest {
                view: "vpn".into(),
                budget: Budget::default(),
                ..ViewRequest::default()
            })
            .await
            .ok()?;
        let rows: Vec<Value> = page
            .rows
            .into_iter()
            .filter_map(|row| row.get("current").cloned())
            .collect();
        vpn_blocking_state(&rows)
    }

    async fn refresh_one(&self, entry: &Entry) -> Outcome {
        let started = self.store.clock.now();
        let mut record = self.store.read_record(entry);
        let previous = record.state;
        let before_heads = record.heads.clone();
        let before_head = record.head.clone();

        let err = self.store.fetch_one(entry, &mut record).await.err();
        record.attempted_at = Some(self.store.clock.now().to_string());
        let mut error_text = String::new();
        if let Some(e) = &err {
            record.state = State::Failed;
            record.error = e.clone();
            error_text = e.clone();
        }
        if let Err(write_err) = self.store.write_record(entry, &record)
            && error_text.is_empty()
        {
            error_text = write_err;
        }
        let (changed_refs, moved) = if err.is_none() {
            let changed = count_changed_refs(&before_heads, &record.heads);
            (changed, changed > 0 || before_head != record.head)
        } else {
            (0, false)
        };
        let seconds = self
            .store
            .clock
            .now()
            .duration_since(started)
            .as_secs_f64()
            .max(0.0);
        Outcome {
            path: entry.path.clone(),
            gitlab_path: entry.gitlab_path.clone(),
            previous,
            state: record.state,
            default_branch: record.default_branch,
            head: record.head,
            moved,
            changed_refs,
            fetched_at: record.fetched_at,
            seconds,
            error: error_text,
        }
    }

    async fn run_all(&self) -> Result<Receipt, EffectError> {
        if self.store.base.is_none() {
            return Err(failed(
                reason::SW_MIRROR_UNAVAILABLE,
                format!(
                    "no gitlab.ssh_base_url or context integrations.gitlab_ssh_base_url configured for context {:?}",
                    self.context.as_deref().unwrap_or("default")
                ),
            ));
        }
        if let Some(state) = self.vpn_unavailable_state().await {
            return Err(failed(
                reason::SW_MIRROR_REFRESH_FAILED,
                format!("work VPN is {state}; skipping mirror refresh until connected"),
            ));
        }
        let _guard = self.serial.lock().await;
        std::fs::create_dir_all(&self.store.root)
            .map_err(|e| failed(reason::SW_MIRROR_REFRESH_FAILED, e.to_string()))?;
        std::fs::create_dir_all(&self.store.records)
            .map_err(|e| failed(reason::SW_MIRROR_REFRESH_FAILED, e.to_string()))?;

        let started = self.store.clock.now();
        let permits = Arc::new(Semaphore::new(self.parallel.max(1)));
        let futures = self.entries.iter().map(|entry| {
            let permits = Arc::clone(&permits);
            async move {
                let _permit = permits.acquire_owned().await;
                self.refresh_one(entry).await
            }
        });
        let outcomes = join_all(futures).await;
        let seconds = self
            .store
            .clock
            .now()
            .duration_since(started)
            .as_secs_f64()
            .max(0.0);

        let mut moved = Vec::new();
        let mut failed_paths = Vec::new();
        let mut rows = Vec::with_capacity(outcomes.len());
        for outcome in outcomes {
            if outcome.moved {
                moved.push(outcome.path.clone());
            }
            if outcome.state == State::Failed {
                failed_paths.push(outcome.path.clone());
            }
            let value = serde_json::to_value(&outcome)
                .map_err(|e| failed(reason::SW_MIRROR_REFRESH_FAILED, e.to_string()))?;
            if let Value::Object(map) = value {
                rows.push(map);
            }
        }
        Ok(build_receipt(rows, moved, failed_paths, seconds))
    }
}

/// The receipt for a refresh: the rows, the moved and failed paths, and one sentence.
fn build_receipt(
    repositories: Vec<Map<String, Value>>,
    moved: Vec<String>,
    failed_paths: Vec<String>,
    seconds: f64,
) -> Receipt {
    let total = repositories.len();
    let mut summary = format!(
        "Refreshed {total} mirrors in {seconds:.0} s: {} moved, {} failed.",
        moved.len(),
        failed_paths.len()
    );
    if !moved.is_empty() && moved.len() <= 8 {
        summary.push_str(&format!(" Moved: {}.", moved.join(", ")));
    }
    let mut output = Map::new();
    output.insert("source".into(), json!(ADAPTER));
    output.insert("repositories".into(), json!(repositories));
    output.insert("moved".into(), json!(moved));
    output.insert("failed".into(), json!(failed_paths));
    Receipt {
        provider: ADAPTER.into(),
        native: json!({"moved": moved.len(), "failed": failed_paths.len(), "seconds": seconds}),
        output,
        summary,
        resource_generation: None,
    }
}

impl Execute for Refresh {
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move { self.run_all().await })
    }
}

fn describe() -> Describe {
    Describe {
        summary: "Fetch the host's Git mirrors of every manifest repository from GitLab, cloning any that are absent, and name the repositories whose branches moved.".into(),
        use_when: Some(
            "A base refresh or a guest needs commits pushed since the last scheduled refresh; the daemon also runs it every 15 minutes. Read sw://views/mirrors for each mirror's state.".into(),
        ),
        avoid_when: Some(
            "A ticket branch pushed seconds ago: guests fetch it from GitLab directly when the mirror lacks it.".into(),
        ),
        prerequisites: vec![sw_kernel::describe::Prerequisite {
            name: "GitLab is reachable over SSH from this host (work VPN connected if required)"
                .into(),
            detail: None,
        }],
        example: Some(json!({})),
        arguments: BTreeMap::new(),
        cli: None,
    }
}

/// Registers the capability, its View and, when `settings` says so, the recurring refresh
/// the daemon follows as itself.
pub fn register(
    composer: &mut Composer,
    runner: Arc<dyn ProcessRunner>,
    clock: Arc<dyn Clock>,
    settings: Settings,
) -> Result<(), SwdError> {
    let bad =
        |e: &dyn std::fmt::Display| SwdError::Failed(format!("the mirror refresh capability: {e}"));
    let name = CapabilityName::new(CAPABILITY).map_err(|e| bad(&e))?;
    let home = settings.home.clone();
    let refresh = Refresh::new(runner.clone(), clock, &settings)
        .map_err(|e| bad(&e))?
        .with_slot(composer.daemon());
    composer.adapter(ADAPTER);
    serve::register(composer, runner, home)?;
    let mut decl = CapabilityDecl::new(
        name.clone(),
        SchemaDoc::parse(NO_ARGUMENTS).map_err(|e| bad(&e))?,
        SchemaDoc::parse(OUTPUT).map_err(|e| bad(&e))?,
        Effect::RepeatableRead(Arc::new(refresh)),
        ADAPTER,
    );
    decl.timeout = TIMEOUT;
    decl.describe = describe();
    decl.publishes = vec![VIEW.into(), "operation".into()];
    let interval = settings.interval.unwrap_or(DEFAULT_INTERVAL);
    let decl = decl.recurring(Recurrence {
        interval,
        jitter: SignedDuration::from_secs(60),
        while_failing: None,
        source: Arc::new(|_| Ok(ADAPTER.to_owned())),
        // Twice the schedule's rate, so an early refresh or two never waits.
        budget: SourceBudget {
            capacity: 4,
            refill: Rate {
                tokens_per_hour: 2.0 * 3600.0 / interval.as_secs_f64().max(60.0),
            },
        },
    });
    composer.capability(decl);
    // A View row is stale after two missed refreshes, unavailable after six.
    let seconds = |n: i64| u64::try_from(n * interval.as_secs()).ok();
    composer.fold(ViewDecl::new(
        FoldSpec {
            view: VIEW.into(),
            key: "/path".into(),
            replace: true,
            stale_seconds: seconds(2),
            unavailable_seconds: seconds(6),
        },
        name.clone(),
        "/repositories",
    ));
    if settings.follow && settings.interval.is_some() {
        composer.follow(StartRead {
            name: ADAPTER.into(),
            capability: name,
            arguments: json!({}),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use sw_compute::{ManualClock, ProcessError, ProcessOutput, ProcessRequest};

    use super::*;

    #[derive(Debug)]
    struct RecordedGit {
        heads: std::sync::Mutex<BTreeMap<String, String>>,
        fail_repo: Option<String>,
    }

    impl ProcessRunner for RecordedGit {
        fn run(
            &self,
            request: ProcessRequest,
        ) -> EffectFuture<'_, Result<ProcessOutput, ProcessError>> {
            assert_eq!(request.program, PathBuf::from("git"));
            let dir = request
                .args
                .windows(2)
                .find(|w| w[0] == "-C")
                .map(|w| w[1].clone())
                .unwrap_or_default();
            let sub = request
                .args
                .iter()
                .enumerate()
                .find(|(i, a)| {
                    *a != "-C"
                        && *a != "-c"
                        && (*i == 0 || (request.args[i - 1] != "-C" && request.args[i - 1] != "-c"))
                })
                .map(|(_, a)| a.as_str())
                .unwrap_or("");
            let answer = match sub {
                "init" => {
                    let target = request.args.last().unwrap();
                    std::fs::create_dir_all(target).unwrap();
                    std::fs::write(Path::new(target).join("HEAD"), "ref: refs/heads/master\n")
                        .unwrap();
                    Ok(ProcessOutput {
                        status: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        truncated: 0,
                    })
                }
                "ls-remote" => {
                    if self
                        .fail_repo
                        .as_deref()
                        .is_some_and(|bad| dir.contains(bad))
                    {
                        Ok(ProcessOutput {
                            status: 128,
                            stdout: Vec::new(),
                            stderr: b"fatal: Could not read from remote repository.\n".to_vec(),
                            truncated: 0,
                        })
                    } else {
                        Ok(ProcessOutput {
                            status: 0,
                            stdout: b"ref: refs/heads/master\tHEAD\nabc123\tHEAD\n".to_vec(),
                            stderr: Vec::new(),
                            truncated: 0,
                        })
                    }
                }
                "rev-parse" => {
                    let heads = self.heads.lock().unwrap();
                    let sha = heads
                        .get("master")
                        .cloned()
                        .unwrap_or_else(|| "1111111".into());
                    Ok(ProcessOutput {
                        status: 0,
                        stdout: format!("{sha}\n").into_bytes(),
                        stderr: Vec::new(),
                        truncated: 0,
                    })
                }
                "for-each-ref" => {
                    let heads = self.heads.lock().unwrap();
                    let body = heads
                        .iter()
                        .map(|(k, v)| format!("{v} {k}"))
                        .collect::<Vec<_>>()
                        .join("\n");
                    Ok(ProcessOutput {
                        status: 0,
                        stdout: body.into_bytes(),
                        stderr: Vec::new(),
                        truncated: 0,
                    })
                }
                _ => Ok(ProcessOutput {
                    status: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    truncated: 0,
                }),
            };
            Box::pin(async move { answer })
        }
    }

    #[test]
    fn embedded_manifest_parses_cleanly_and_sample_manifest_parses_entries() {
        let _ = parse_manifest(MANIFEST).expect("embedded manifest template");
        let sample = "# comment\nservices/billing-api acme/services/billing-api billing-api\nfrontends/web acme/frontends/web web\n";
        let entries = parse_manifest(sample).expect("sample manifest");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].path, "services/billing-api");
        assert_eq!(entries[0].gitlab_path, "acme/services/billing-api");
    }

    #[tokio::test]
    async fn refresh_runs_git_directly_tracks_moved_and_reports_partial_failures() {
        let home = tempfile::tempdir().unwrap();
        let clock = Arc::new(ManualClock::new("2026-11-20T12:00:00Z".parse().unwrap()));
        let git = Arc::new(RecordedGit {
            heads: std::sync::Mutex::new(BTreeMap::from([("master".into(), "aaa111".into())])),
            fail_repo: Some("acme/frontends/web".into()),
        });
        let refresh = Refresh {
            store: Store {
                runner: git.clone(),
                clock: clock.clone(),
                root: home.path().join("mirrors"),
                records: home.path().join("records"),
                base: Some("ssh://git@git.example.test:2222".into()),
            },
            context: None,
            entries: vec![
                Entry {
                    path: "services/billing-api".into(),
                    gitlab_path: "acme/services/billing-api".into(),
                },
                Entry {
                    path: "frontends/web".into(),
                    gitlab_path: "acme/frontends/web".into(),
                },
            ],
            parallel: 2,
            serial: Arc::new(Mutex::new(())),
            slot: None,
        };

        let first = refresh.run_all().await.expect("first refresh");
        assert_eq!(first.output["moved"], json!(["services/billing-api"]));
        assert_eq!(first.output["failed"], json!(["frontends/web"]));
        assert!(first.summary.contains("1 moved, 1 failed"));

        // Second refresh with unchanged HEAD reports nothing moved.
        let second = refresh.run_all().await.expect("second refresh");
        assert_eq!(second.output["moved"], json!([]));
        assert_eq!(second.output["failed"], json!(["frontends/web"]));

        // Third refresh after branch advances reports moved again.
        git.heads
            .lock()
            .unwrap()
            .insert("master".into(), "bbb222".into());
        let third = refresh.run_all().await.expect("third refresh");
        assert_eq!(third.output["moved"], json!(["services/billing-api"]));
    }

    #[tokio::test]
    async fn unconfigured_context_requires_explicit_mirror_base_and_honors_override() {
        let home = tempfile::tempdir().unwrap();
        let clock = Arc::new(ManualClock::new("2026-11-20T12:00:00Z".parse().unwrap()));
        let git = Arc::new(RecordedGit {
            heads: std::sync::Mutex::new(BTreeMap::new()),
            fail_repo: None,
        });

        let unconfigured = Refresh::new(
            git.clone(),
            clock.clone(),
            &Settings {
                home: home.path().to_path_buf(),
                context: Some("personal".into()),
                integrations: None,
                gitlab_ssh_base: String::new(),
                interval: None,
                follow: false,
            },
        )
        .expect("refresh constructs");
        assert_eq!(unconfigured.store.base, None);
        let err = unconfigured.run_all().await.unwrap_err();
        assert_eq!(err.reason, reason::SW_MIRROR_UNAVAILABLE);

        let configured = Refresh::new(
            git,
            clock,
            &Settings {
                home: home.path().to_path_buf(),
                context: Some("personal".into()),
                integrations: Some(sw_config::ContextIntegrationsConfig {
                    gitlab_ssh_base_url: Some("ssh://git@git.example.test:2222/".into()),
                    ..Default::default()
                }),
                gitlab_ssh_base: String::new(),
                interval: None,
                follow: false,
            },
        )
        .expect("refresh with override");
        assert_eq!(
            configured.store.base.as_deref(),
            Some("ssh://git@git.example.test:2222")
        );

        assert_eq!(resolve_gitlab_ssh_base(None, "", None), None);
    }

    #[test]
    fn vpn_blocking_state_skips_while_waiting_for_mfa_and_allows_connected_or_off() {
        assert_eq!(vpn_blocking_state(&[]), None);
        assert_eq!(
            vpn_blocking_state(&[json!({"kind": "placement", "placement": {"mode": "none"}})]),
            None
        );
        assert_eq!(
            vpn_blocking_state(&[json!({
                "kind": "profile:work",
                "profile": {"id": "work", "enabled": true, "state": "connected"}
            })]),
            None
        );
        assert_eq!(
            vpn_blocking_state(&[json!({
                "kind": "profile:work",
                "profile": {"id": "work", "enabled": true, "state": "off"}
            })]),
            None
        );
        assert_eq!(
            vpn_blocking_state(&[json!({
                "kind": "profile:work",
                "profile": {"id": "work", "enabled": true, "state": "needs-code"}
            })]),
            Some("needs-code".into())
        );
        assert_eq!(
            vpn_blocking_state(&[json!({
                "kind": "profile:work",
                "profile": {"id": "work", "enabled": true, "state": "needs_code"}
            })]),
            Some("needs_code".into())
        );
        assert_eq!(
            vpn_blocking_state(&[json!({
                "kind": "profile:work",
                "profile": {"id": "work", "enabled": true, "state": "authentication_failed"}
            })]),
            Some("authentication_failed".into())
        );
        assert_eq!(
            vpn_blocking_state(&[json!({
                "kind": "profile:work",
                "profile": {"id": "work", "enabled": true, "state": "disconnected"}
            })]),
            Some("disconnected".into())
        );
        assert_eq!(
            vpn_blocking_state(&[
                json!({
                    "kind": "profile:disabled",
                    "profile": {"id": "disabled", "enabled": false, "state": "disconnected"}
                }),
                json!({
                    "kind": "profile:work",
                    "profile": {"id": "work", "enabled": true, "state": "connected"}
                })
            ]),
            None
        );
    }
}
