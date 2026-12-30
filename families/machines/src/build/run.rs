//! `build.run.v1` and `test.run.v1`: a run's progress as a typestate, the inputs it binds and
//! whether they held still, and the two verbs.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sw_compute::{GuestPath, RunOutput, RunRequest};
use sw_kernel_types::{EffectCall, EffectError, Receipt};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, IdempotentWrite, Plain, Verb};

use super::scripts::BUILD_RUN_SCRIPT;
use super::shape::{output_json, shape, told};
use super::{
    BUILD_RECORDS_SCRIPT, RUN_TIMEOUT, SW_MACHINE_NOT_RUNNING, TAIL_LINES, TEST_SCRIPT,
    TEST_TIMEOUT, component, records_of,
};
use crate::guest::{self, Reply};
use crate::handlers::{Instances, refused};
use crate::target::Target;
use crate::verb::{Failure, Out, described, of_receipt};

/// One repository's inputs: its revision and a digest of every changed path git lists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Inputs {
    pub repository: String,
    pub revision: String,
    pub dirty: String,
    pub dirty_paths: usize,
}

/// Whether a run's inputs held still while it ran.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "stability", rename_all = "snake_case")]
pub enum Stability {
    /// They read the same when the run ended, which does not exclude a change that came
    /// and went.
    Unchanged,
    /// They changed outside Forge while it ran: what changed.
    Changed { what: String },
    /// They were not read: why.
    Unread { why: String },
}

impl Stability {
    fn of(before: &Result<Inputs, String>, after: &Result<Inputs, String>) -> Self {
        match (before, after) {
            (Err(why), _) | (_, Err(why)) => Stability::Unread { why: why.clone() },
            (Ok(b), Ok(a)) => {
                let mut what = Vec::new();
                if a.revision != b.revision {
                    what.push("revision");
                }
                if a.dirty != b.dirty {
                    what.push("changed paths");
                }
                if what.is_empty() {
                    Stability::Unchanged
                } else {
                    Stability::Changed {
                        what: format!("{} {}", b.repository, what.join(" and ")),
                    }
                }
            }
        }
    }

    pub(super) fn summary(&self) -> String {
        match self {
            Stability::Unchanged => "inputs unchanged".into(),
            Stability::Changed { what } => format!("inputs changed during the run ({what})"),
            Stability::Unread { why } => format!("inputs not read ({why})"),
        }
    }
}

/// What a run runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Job {
    Build {
        component: String,
        offline: bool,
        only: bool,
    },
    Test {
        script: String,
        args: Vec<String>,
    },
}

impl Job {
    fn command(
        &self,
        machine: &str,
        repository: Option<&GuestPath>,
    ) -> Result<RunRequest, EffectError> {
        Ok(match self {
            Job::Build {
                component,
                offline,
                only,
            } => {
                let mut argv = vec![
                    "sh".to_owned(),
                    "-c".into(),
                    BUILD_RUN_SCRIPT.into(),
                    "sw-build-run".into(),
                    component.clone(),
                ];
                if *offline {
                    argv.push("--offline".into());
                }
                if *only {
                    argv.push("--only".into());
                }
                RunRequest::home(machine, argv, RUN_TIMEOUT)
            }
            Job::Test { script, args } => {
                let repository = repository.cloned().ok_or_else(|| {
                    refused(
                        crate::reason::SW_MACHINE_NAME_INVALID,
                        "a test names its repository".into(),
                    )
                })?;
                let mut argv = vec![
                    "sh".to_owned(),
                    "-c".into(),
                    TEST_SCRIPT.into(),
                    "sw-test".into(),
                    script.clone(),
                ];
                if !args.is_empty() {
                    argv.push("--".into());
                    argv.extend(args.iter().cloned());
                }
                guest::in_stack(RunRequest::home(machine, argv, TEST_TIMEOUT), &repository)
                    .map_err(|e| refused(crate::reason::SW_MACHINE_NAME_INVALID, e.to_string()))?
            }
        })
    }

    fn name(&self) -> String {
        match self {
            Job::Build { component, .. } => format!("the build of {component}"),
            Job::Test { script, .. } => format!("the {script} script"),
        }
    }
}

/// A run that resolved its machine and job.
pub(crate) struct Resolved;

/// A run that read its inputs.
pub(crate) struct Captured {
    before: Result<Inputs, String>,
}

/// A run whose command ended.
pub(crate) struct Ran {
    before: Result<Inputs, String>,
    output: RunOutput,
}

/// A run that read its inputs again and its records: the only state with a receipt.
pub(crate) struct Recorded {
    before: Result<Inputs, String>,
    stability: Stability,
    output: RunOutput,
    records: Vec<Value>,
}

/// One run in progress.
pub(crate) struct Run<S> {
    target: Target,
    job: Job,
    repository: Option<GuestPath>,
    state: S,
}

/// `git` in `repository` of the running `target`, answered.
async fn git(target: &Target, repository: &GuestPath, args: &[&str]) -> Result<Vec<u8>, String> {
    let mut argv = vec!["git".to_owned()];
    argv.extend(args.iter().map(|a| (*a).to_owned()));
    let command = guest::in_stack(
        RunRequest::home(&target.name, argv, guest::READ_TIMEOUT),
        repository,
    )
    .map_err(|e| e.to_string())?;
    match target.guest.run(command).await {
        Ok(Reply::Ran(output)) if output.succeeded() => Ok(output.stdout),
        Ok(Reply::Ran(output)) => Err(format!(
            "git {} exited {}: {}",
            args.join(" "),
            output.status,
            output.last_error_line()
        )),
        Ok(Reply::NotRunning(state)) => Err(format!("{} is {state}", target.qualified)),
        Err(e) => Err(e.to_string()),
    }
}

async fn inputs(target: &Target, repository: Option<&GuestPath>) -> Result<Inputs, String> {
    let repository = repository.ok_or_else(|| "no repository was named".to_owned())?;
    let revision = git(target, repository, &["rev-parse", "HEAD"]).await?;
    let status = git(
        target,
        repository,
        &[
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
            "--no-renames",
        ],
    )
    .await?;
    let dirty_paths = status.split(|b| *b == 0).filter(|r| r.len() > 3).count();
    let dirty = sw_digest::digest::<sw_digest::Payload>(
        &json!(String::from_utf8_lossy(&status)).to_string(),
    )
    .map_err(|e| e.to_string())?;
    Ok(Inputs {
        repository: repository.to_string(),
        revision: String::from_utf8_lossy(&revision).trim().to_owned(),
        dirty: dirty.to_string(),
        dirty_paths,
    })
}

impl Run<Resolved> {
    pub(crate) fn new(target: Target, job: Job, repository: Option<GuestPath>) -> Self {
        Self {
            target,
            job,
            repository,
            state: Resolved,
        }
    }

    /// Reads the inputs the run will build or test.
    async fn capture(self) -> Run<Captured> {
        let before = inputs(&self.target, self.repository.as_ref()).await;
        Run {
            target: self.target,
            job: self.job,
            repository: self.repository,
            state: Captured { before },
        }
    }
}

impl Run<Captured> {
    /// Runs the job; a machine at rest or a guest that could not be asked ends the run here.
    async fn run(self) -> Result<Run<Ran>, EffectError> {
        let command = self
            .job
            .command(&self.target.name, self.repository.as_ref())?;
        let output = match self.target.guest.run(command).await? {
            Reply::Ran(output) => output,
            Reply::NotRunning(state) => {
                let bare = &self.target.name;
                return Err(refused(
                    SW_MACHINE_NOT_RUNNING,
                    format!(
                        "{} is {state}, and {} needs it running; a run starts nothing: start it with machine.start.v1 (sw fleet wake {bare}), then run again",
                        self.target.qualified,
                        self.job.name()
                    ),
                ));
            }
        };
        Ok(Run {
            target: self.target,
            job: self.job,
            repository: self.repository,
            state: Ran {
                before: self.state.before,
                output,
            },
        })
    }
}

impl Run<Ran> {
    /// Reads the inputs again and, for a build, the records it left.
    async fn record(self) -> Run<Recorded> {
        let after = inputs(&self.target, self.repository.as_ref()).await;
        let stability = Stability::of(&self.state.before, &after);
        let records = match &self.job {
            Job::Build { .. } => {
                let command = RunRequest::home(
                    &self.target.name,
                    [
                        "sh",
                        "-c",
                        BUILD_RECORDS_SCRIPT,
                        "sw-build-records",
                        "--tail",
                        TAIL_LINES,
                    ],
                    guest::READ_TIMEOUT,
                );
                match self.target.guest.run(command).await {
                    Ok(Reply::Ran(output)) if output.succeeded() => {
                        serde_json::from_slice::<Value>(&output.stdout)
                            .map(|d| records_of(&d))
                            .unwrap_or_default()
                    }
                    _ => Vec::new(),
                }
            }
            Job::Test { .. } => Vec::new(),
        };
        Run {
            target: self.target,
            job: self.job,
            repository: self.repository,
            state: Recorded {
                before: self.state.before,
                stability,
                output: self.state.output,
                records,
            },
        }
    }
}

impl Run<Recorded> {
    /// The run's receipt: what ran, how it ended, its inputs and their stability, and the
    /// records it left as findings.
    fn receipt(self, strip_ansi: bool, omit_stderr_on_success: bool) -> Receipt {
        let Recorded {
            before,
            stability,
            output,
            records,
        } = self.state;
        let passed = output.succeeded();
        let shaped = shape(&output, strip_ansi, omit_stderr_on_success);
        let what = self.job.name();
        let (findings, summary) = told(
            &what,
            &self.target.qualified,
            &output,
            &shaped,
            &records,
            &stability,
        );
        let mut out = Map::new();
        out.insert("machine".into(), json!(self.target.qualified));
        out.insert("instance".into(), json!(self.target.instance));
        match &self.job {
            Job::Build { component, .. } => out.insert("component".into(), json!(component)),
            Job::Test { script, .. } => out.insert("script".into(), json!(script)),
        };
        out.insert("exit_code".into(), json!(output.status));
        out.insert("passed".into(), json!(passed));
        out.insert("inputs".into(), json!(before.ok()));
        out.insert("input_stability".into(), json!(stability));
        out.insert("findings".into(), json!(findings));
        out.insert("output".into(), output_json(&output, &shaped));
        Receipt {
            provider: format!("guest:{}", self.target.qualified),
            native: json!({"exit_code": output.status}),
            output: out,
            summary: guest::clip(&summary),
            resource_generation: None,
        }
    }
}

/// The default of `strip_ansi` and `omit_stderr_on_success`: on unless an explicit `false`
/// turns it off.
fn default_true() -> bool {
    true
}

/// The runs' arguments, which both decode.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RunArguments {
    machine: crate::row::MachineRef,
    #[serde(default)]
    instance: Option<crate::row::WireInstanceId>,
    #[serde(default)]
    repository: Option<GuestPath>,
    #[serde(default)]
    component: Option<String>,
    #[serde(default)]
    offline: bool,
    #[serde(default)]
    only: bool,
    #[serde(default)]
    script: Option<String>,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default = "default_true")]
    strip_ansi: bool,
    #[serde(default = "default_true")]
    omit_stderr_on_success: bool,
}

/// `build.run.v1`'s input: the runs' arguments, with the members its schema names.
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(transparent)]
pub(crate) struct BuildArguments(#[schemars(with = "BuildShape")] RunArguments);

/// `test.run.v1`'s input: the runs' arguments, with the members its schema names.
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(transparent)]
pub(crate) struct TestArguments(#[schemars(with = "TestShape")] RunArguments);

/// The members `build.run.v1`'s schema names.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
pub(crate) struct BuildShape {
    #[schemars(with = "String")]
    pub(crate) machine: crate::row::MachineRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(crate) instance: Option<crate::row::WireInstanceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(crate) repository: Option<String>,
    pub(crate) component: String,
    #[serde(default)]
    pub(crate) offline: bool,
    #[serde(default)]
    pub(crate) only: bool,
    #[serde(default = "default_true")]
    pub(crate) strip_ansi: bool,
    #[serde(default = "default_true")]
    pub(crate) omit_stderr_on_success: bool,
}

/// The members `test.run.v1`'s schema names.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
pub(crate) struct TestShape {
    #[schemars(with = "String")]
    pub(crate) machine: crate::row::MachineRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(crate) instance: Option<crate::row::WireInstanceId>,
    pub(crate) repository: String,
    pub(crate) script: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(schema_with = "sw_verb::schema::array")]
    pub(crate) args: Vec<String>,
    #[serde(default = "default_true")]
    pub(crate) strip_ansi: bool,
    #[serde(default = "default_true")]
    pub(crate) omit_stderr_on_success: bool,
}

/// A run's output: the machine, how it exited, whether it passed, its inputs, whether they
/// held still, and its findings.
#[derive(Debug, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
#[expect(dead_code, reason = "only its schema is read")]
pub(crate) struct RunOutcome {
    #[schemars(schema_with = "sw_verb::schema::string")]
    machine: Value,
    #[schemars(schema_with = "sw_verb::schema::integer")]
    exit_code: Value,
    #[schemars(schema_with = "crate::verb::boolean")]
    passed: Value,
    #[schemars(schema_with = "sw_verb::schema::object")]
    inputs: Value,
    #[schemars(schema_with = "sw_verb::schema::object")]
    input_stability: Value,
    #[schemars(schema_with = "sw_verb::schema::array")]
    findings: Value,
}

/// `build.run.v1` and `test.run.v1`.
pub(crate) struct Runs {
    pub(crate) instances: Arc<Instances>,
    pub(crate) test: bool,
}

impl Runs {
    async fn run(
        &self,
        asked: RunArguments,
        call: &EffectCall<'_>,
    ) -> Result<Receipt, EffectError> {
        let job = if self.test {
            let script = asked.script.unwrap_or_default();
            if script.is_empty() || script.starts_with('-') || script.contains(char::is_whitespace)
            {
                return Err(refused(
                    crate::reason::SW_MACHINE_NAME_INVALID,
                    "a test names the package.json script it runs, such as test".into(),
                ));
            }
            if asked.repository.is_none() {
                return Err(refused(
                    crate::reason::SW_MACHINE_NAME_INVALID,
                    "a test names its repository under the stack, such as frontend".into(),
                ));
            }
            Job::Test {
                script,
                args: asked.args,
            }
        } else {
            Job::Build {
                component: component(asked.component.as_deref().unwrap_or_default())?,
                offline: asked.offline,
                only: asked.only,
            }
        };
        let op = sw_compute::OperationContext::of(call, None);
        let target = Target::resolve(
            &self.instances,
            &op,
            &asked.machine,
            asked.instance.as_deref(),
            call.context,
            call.delegation.is_some(),
        )
        .await?;
        let strip_ansi = asked.strip_ansi;
        let omit_stderr_on_success = asked.omit_stderr_on_success;
        let run = Run::new(target, job, asked.repository)
            .capture()
            .await
            .run()
            .await?;
        Ok(run
            .record()
            .await
            .receipt(strip_ansi, omit_stderr_on_success))
    }
}

/// `build.run.v1`.
pub(crate) struct Build(pub(crate) Runs);

/// `test.run.v1`.
pub(crate) struct Test(pub(crate) Runs);

impl Verb for Build {
    const NAME: &'static str = "build.run.v1";
    type Input = BuildArguments;
    type Output = Out<RunOutcome>;
    type Class = IdempotentWrite;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        described(crate::describe::of(Self::NAME))
    }

    async fn run(
        &self,
        asked: BuildArguments,
        call: EffectCall<'_>,
    ) -> Result<sw_verb::Ran<Out<RunOutcome>>, Failure> {
        of_receipt(self.0.run(asked.0, &call).await?, Out::new)
    }
}

impl Verb for Test {
    const NAME: &'static str = "test.run.v1";
    type Input = TestArguments;
    type Output = Out<RunOutcome>;
    type Class = IdempotentWrite;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        described(crate::describe::of(Self::NAME))
    }

    async fn run(
        &self,
        asked: TestArguments,
        call: EffectCall<'_>,
    ) -> Result<sw_verb::Ran<Out<RunOutcome>>, Failure> {
        of_receipt(self.0.run(asked.0, &call).await?, Out::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each run's shape names only members the shared arguments read: a full instance of it
    /// decodes through its wrapper.
    #[test]
    fn each_runs_shape_decodes_through_its_wrapper() {
        let build = BuildShape {
            machine: "fc/int-1".parse().expect("ref"),
            instance: Some("fc".parse().expect("id")),
            repository: Some("frontend".into()),
            component: "web".into(),
            offline: true,
            only: true,
            strip_ansi: false,
            omit_stderr_on_success: true,
        };
        let value = serde_json::to_value(&build).expect("a value");
        let run: BuildArguments = serde_json::from_value(value).expect("decodes");
        assert_eq!(run.0.component.as_deref(), Some("web"));
        assert!(!run.0.strip_ansi && run.0.omit_stderr_on_success);
        let test = TestShape {
            machine: "fc/int-1".parse().expect("ref"),
            instance: Some("fc".parse().expect("id")),
            repository: "frontend".into(),
            script: "test".into(),
            args: vec!["--run".into()],
            strip_ansi: false,
            omit_stderr_on_success: true,
        };
        let value = serde_json::to_value(&test).expect("a value");
        let run: TestArguments = serde_json::from_value(value).expect("decodes");
        assert_eq!(run.0.args, ["--run"]);
        assert!(!run.0.strip_ansi && run.0.omit_stderr_on_success);
    }

    /// An absent argument behaves exactly like the explicit default, and an explicit `false`
    /// turns each flag off.
    #[test]
    fn strip_ansi_and_omit_stderr_default_true() {
        let absent: RunArguments = serde_json::from_value(json!({
            "machine": "fc/int-1", "component": "api"
        }))
        .expect("absent decodes");
        let explicit: RunArguments = serde_json::from_value(json!({
            "machine": "fc/int-1", "component": "api",
            "strip_ansi": true, "omit_stderr_on_success": true
        }))
        .expect("explicit decodes");
        assert!(absent.strip_ansi && absent.omit_stderr_on_success);
        assert_eq!(absent.strip_ansi, explicit.strip_ansi);
        assert_eq!(
            absent.omit_stderr_on_success,
            explicit.omit_stderr_on_success
        );
        let off: RunArguments = serde_json::from_value(json!({
            "machine": "fc/int-1", "component": "api",
            "strip_ansi": false, "omit_stderr_on_success": false
        }))
        .expect("off decodes");
        assert!(!off.strip_ansi && !off.omit_stderr_on_success);
    }
}
