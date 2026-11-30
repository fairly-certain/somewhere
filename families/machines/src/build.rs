//! Builds and tests in a running guest: each capability runs an org-neutral POSIX `sh`
//! probe/executor through the instance's guest path, which never starts a machine and has
//! no dependency on any org-specific companion binary.
//!
//! - **`build.plan.v1`**, a repeatable read of the plan a build of one component would run:
//!   detected build system, argument vector, working directory and missing tools, with
//!   nothing run, written or locked.
//! - **`build.records.observe.v1`**, a repeatable read of the newest record of every build
//!   recorded in `~/.local/state/somewhere/builds.jsonl`, each with its failure kind and the
//!   end of its log.
//! - **`build.run.v1`**, an idempotent write that runs the build, appends its record to
//!   `~/.local/state/somewhere/builds.jsonl`, and binds its outcome: the records it left as
//!   findings, and, when a repository is named, the checkout's revision and changed paths
//!   before and after, so a reader knows whether the inputs held still.
//! - **`test.run.v1`**, an idempotent write that runs one `package.json` script in a
//!   repository through the package manager its lock file names, with the same inputs.
//!
//! Each read keeps its whole document as evidence and folds into the `build-plan` and
//! `build-record` Views; each run keeps its records and output as evidence.
//!
//! **A run's progress** is a typestate: a `Run<Resolved>` captures its inputs into
//! `Run<Captured>`, runs into `Run<Ran>`, and reads its inputs again and its records into
//! `Run<Recorded>`, the only state that writes a receipt, so no receipt names a
//! build that did not run. Whether the inputs held still is [`Stability`].

use std::sync::Arc;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sw_compute::RunRequest;
use sw_kernel_types::{CoverageStatus, EffectCall, EffectError, Receipt};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, Plain, Ran, RepeatableRead, Verb};

use crate::facts::{Frame, GuestRead};
use crate::guest::{self, Reached};
use crate::handlers::{Instances, refused};
use crate::target::Target;
use crate::verb::{Failure, Out, described, of_receipt};

mod run;
mod scripts;

pub(crate) use run::{Build, Runs, Test};
pub use run::{Inputs, Stability};

/// The capabilities and their Views.
pub const PLAN: &str = <Plan as sw_verb::Verb>::NAME;
pub const RECORDS: &str = <Records as sw_verb::Verb>::NAME;
pub const RUN: &str = <run::Build as sw_verb::Verb>::NAME;
pub const TEST: &str = <run::Test as sw_verb::Verb>::NAME;
pub const PLAN_VIEW: &str = "build-plan";
pub const RECORD_VIEW: &str = "build-record";

/// The plan document's schema.
pub const PLAN_SCHEMA: &str = "sw.build-plan/1";

/// How many log lines a records read keeps per build.
const TAIL_LINES: &str = "80";

/// How long a build or a test may run.
pub const RUN_TIMEOUT: SignedDuration = SignedDuration::from_mins(60);
pub const TEST_TIMEOUT: SignedDuration = SignedDuration::from_mins(30);

/// The reasons a run names.
pub use crate::reason::{SW_MACHINE_NOT_RUNNING, SW_STACK_COMPONENT_INVALID};

/// The script `test.run.v1` runs a `package.json` script through: the package manager the
/// repository's lock file names, the script's name and its arguments as `$@`.
const TEST_SCRIPT: &str = r#"if [ -f pnpm-lock.yaml ]; then pm=pnpm; elif [ -f yarn.lock ]; then pm=yarn; else pm=npm; fi
printf 'sw-test: %s run %s\n' "$pm" "$1" >&2
exec "$pm" run "$@""#;

/// Self-contained POSIX `sh` build-plan probe run as
/// `sh -c BUILD_PLAN_SCRIPT sw-build-plan --plan <component> [--offline] [--only]`.
pub(crate) const BUILD_PLAN_SCRIPT: &str = r#"set -eu
comp=""
offline=false
only=false
while [ $# -gt 0 ]; do
  case "$1" in
    --plan) comp="${2:-}"; shift 2 ;;
    --offline) offline=true; shift ;;
    --only) only=true; shift ;;
    *) shift ;;
  esac
done
json_escape() {
  printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/	/\\t/g' | tr '\n\r' '  '
}
find_dir() {
  for root in "$HOME/workspace" "$HOME/projects" "$HOME/stack"; do
    [ -d "$root" ] || continue
    for cand in "$root/$comp" "$root/services/$comp" "$root/backends/$comp" "$root/frontends/$comp" "$root/apps/$comp" "$root/packages/$comp" "$root/libs/$comp"; do
      if [ -d "$cand" ]; then
        printf '%s' "$cand"
        return 0
      fi
    done
  done
  return 1
}
dir=$(find_dir || true)
if [ -z "$dir" ]; then
  printf 'SW_STACK_COMPONENT_INVALID: component %s was not found under $HOME/workspace, $HOME/projects, or $HOME/stack\n' "$comp" >&2
  exit 1
fi
kind="generic"
tool=""
cmd_json=""
reason=""
if [ -f "$dir/Cargo.toml" ]; then
  kind="rust"; tool="cargo"; reason="detected Cargo.toml"
  if [ "$offline" = "true" ]; then cmd_json='["cargo","build","--offline"]'; else cmd_json='["cargo","build"]'; fi
elif [ -f "$dir/go.mod" ]; then
  kind="go"; tool="go"; reason="detected go.mod"; cmd_json='["go","build","./..."]'
elif [ -f "$dir/package.json" ]; then
  kind="node"; reason="detected package.json"
  if [ -f "$dir/pnpm-lock.yaml" ]; then tool="pnpm"; elif [ -f "$dir/yarn.lock" ]; then tool="yarn"; else tool="npm"; fi
  cmd_json="[\"$tool\",\"run\",\"build\"]"
elif [ -x "$dir/gradlew" ]; then
  kind="gradle"; tool="java"; reason="detected gradlew"
  if [ "$offline" = "true" ]; then cmd_json='["./gradlew","--no-daemon","build","--offline"]'; else cmd_json='["./gradlew","--no-daemon","build"]'; fi
elif [ -f "$dir/pom.xml" ]; then
  kind="maven"; tool="mvn"; reason="detected pom.xml"
  if [ "$offline" = "true" ]; then cmd_json='["mvn","-o","compile"]'; else cmd_json='["mvn","compile"]'; fi
elif [ -f "$dir/Makefile" ] || [ -f "$dir/GNUmakefile" ]; then
  kind="make"; tool="make"; reason="detected Makefile"; cmd_json='["make","build"]'
elif [ -f "$dir/pyproject.toml" ]; then
  kind="python"; tool="python3"; reason="detected pyproject.toml"; cmd_json='["python3","-m","build"]'
else
  printf 'SW_STACK_COMPONENT_INVALID: no supported build file found in %s\n' "$dir" >&2
  exit 1
fi
missing_json=""
if [ -n "$tool" ] && ! command -v "$tool" >/dev/null 2>&1; then
  missing_json="[\"$(json_escape "$comp: $tool is not installed on PATH")\"]"
fi
esc_comp=$(json_escape "$comp")
esc_dir=$(json_escape "$dir")
esc_kind=$(json_escape "$kind")
esc_reason=$(json_escape "$reason")
printf '{"schema":"sw.build-plan/1","target":"%s","offline":%s,"only":%s,"steps":[{"component":"%s","kind":"%s","dir":"%s","command":%s,"reason":"%s"}],"missing":[%s],"limits":{}}\n' \
  "$esc_comp" "$offline" "$only" "$esc_comp" "$esc_kind" "$esc_dir" "$cmd_json" "$esc_reason" "$missing_json"
"#;

/// Self-contained POSIX `sh` build-records reader run as
/// `sh -c BUILD_RECORDS_SCRIPT sw-build-records --tail <lines>`.
pub(crate) const BUILD_RECORDS_SCRIPT: &str = r#"set -eu
tail_lines=80
while [ $# -gt 0 ]; do
  case "$1" in
    --tail) tail_lines="${2:-80}"; shift 2 ;;
    *) shift ;;
  esac
done
file="$HOME/.local/state/somewhere/builds.jsonl"
if [ ! -s "$file" ]; then
  printf '{"schema":"sw.build-records/1","records":[]}\n'
  exit 0
fi
if command -v python3 >/dev/null 2>&1; then
  exec python3 - "$file" "$tail_lines" <<'PY'
import json, os, sys
path, tail_n = sys.argv[1], max(1, int(sys.argv[2]))
latest = {}
order = []
with open(path, "r", encoding="utf-8", errors="replace") as f:
    for raw in f:
        raw = raw.strip()
        if not raw:
            continue
        try:
            rec = json.loads(raw)
        except Exception:
            continue
        if not isinstance(rec, dict):
            continue
        name = str(rec.get("name") or "build")
        if name not in latest:
            order.append(name)
        latest[name] = rec
records = []
for name in order:
    rec = latest[name]
    log_path = rec.get("log")
    if not rec.get("log_tail") and isinstance(log_path, str) and os.path.isfile(log_path):
        with open(log_path, "r", encoding="utf-8", errors="replace") as lf:
            lines = lf.read().splitlines()
        rec["log_tail"] = lines[-tail_n:]
    elif isinstance(rec.get("log_tail"), list):
        rec["log_tail"] = rec["log_tail"][-tail_n:]
    records.append(rec)
print(json.dumps({"schema": "sw.build-records/1", "records": records}, separators=(",", ":")))
PY
fi
records=""
sep=""
while IFS= read -r line; do
  [ -n "$line" ] || continue
  records="${records}${sep}${line}"
  sep=","
done < "$file"
printf '{"schema":"sw.build-records/1","records":[%s]}\n' "$records"
"#;

/// A component name: a word the guest workspace knows, never a path or an option.
fn component(text: &str) -> Result<String, EffectError> {
    let fits = !text.is_empty()
        && text.len() <= 64
        && !text.starts_with('-')
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b));
    if fits {
        Ok(text.to_owned())
    } else {
        Err(refused(
            SW_STACK_COMPONENT_INVALID,
            format!(
                "{text:?} is not a component: name a component such as api, web, a service or a library"
            ),
        ))
    }
}

/// The reads' arguments, which both decode.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReadArguments {
    machine: String,
    #[serde(default)]
    component: Option<String>,
    #[serde(default)]
    offline: bool,
    #[serde(default)]
    only: bool,
    #[serde(default)]
    instance: Option<String>,
}

/// `build.plan.v1`'s input: the reads' arguments, with the members its schema names.
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(transparent)]
pub(crate) struct PlanArguments(#[schemars(with = "PlanShape")] ReadArguments);

/// `build.records.observe.v1`'s input: the reads' arguments, with the members its schema
/// names.
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(transparent)]
pub(crate) struct RecordsArguments(#[schemars(with = "RecordsShape")] ReadArguments);

/// The members `build.plan.v1`'s schema names.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
pub(crate) struct PlanShape {
    pub(crate) machine: String,
    pub(crate) component: String,
    #[serde(default)]
    pub(crate) offline: bool,
    #[serde(default)]
    pub(crate) only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(crate) instance: Option<String>,
}

/// The members `build.records.observe.v1`'s schema names.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct RecordsShape {
    pub(crate) machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(crate) instance: Option<String>,
}

/// Which read a handler answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Read {
    Plan,
    Records,
}

/// `build.plan.v1` and `build.records.observe.v1`.
pub(crate) struct Reads {
    pub(crate) instances: Arc<Instances>,
    pub(crate) read: Read,
}

fn records_of(document: &Value) -> Vec<Value> {
    document
        .get("records")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

impl Reads {
    async fn read(
        &self,
        asked: ReadArguments,
        call: &EffectCall<'_>,
    ) -> Result<Receipt, EffectError> {
        let op = sw_compute::OperationContext::of(call, None);
        let target = Target::resolve(
            &self.instances,
            &op,
            &asked.machine,
            asked.instance.as_deref(),
        )
        .await?;
        let (capability, argv, component) = match self.read {
            Read::Plan => {
                let named = component(asked.component.as_deref().unwrap_or_default())?;
                let mut argv = vec![
                    "sh".to_owned(),
                    "-c".into(),
                    BUILD_PLAN_SCRIPT.into(),
                    "sw-build-plan".into(),
                    "--plan".into(),
                    named.clone(),
                ];
                if asked.offline {
                    argv.push("--offline".into());
                }
                if asked.only {
                    argv.push("--only".into());
                }
                (PLAN, argv, Some(named))
            }
            Read::Records => (
                RECORDS,
                vec![
                    "sh".to_owned(),
                    "-c".into(),
                    BUILD_RECORDS_SCRIPT.into(),
                    "sw-build-records".into(),
                    "--tail".into(),
                    TAIL_LINES.into(),
                ],
                None,
            ),
        };
        let mut reached = guest::ask_direct(
            &target.guest,
            RunRequest::home(&target.name, argv, guest::READ_TIMEOUT),
        )
        .await;
        let mut document = Value::Null;
        match &reached {
            Reached::Answered(output) => {
                match (self.read, serde_json::from_slice::<Value>(&output.stdout)) {
                    (Read::Plan, Ok(plan))
                        if plan.get("schema").and_then(Value::as_str) == Some(PLAN_SCHEMA) =>
                    {
                        document = plan
                    }
                    (Read::Records, Ok(records))
                        if records.get("records").is_some_and(Value::is_array) =>
                    {
                        document = records
                    }
                    _ => {
                        reached = Reached::Unsupported(format!(
                            "The guest's answer to {capability} is not a document this daemon reads."
                        ))
                    }
                }
            }
            Reached::Failed(output)
                if self.read == Read::Plan
                    && String::from_utf8_lossy(&output.stderr)
                        .contains("SW_STACK_COMPONENT_INVALID") =>
            {
                return Err(refused(
                    SW_STACK_COMPONENT_INVALID,
                    format!(
                        "{} is not a component {} builds: read its plan with a component its workspace names, such as api or web",
                        component.as_deref().unwrap_or_default(),
                        target.qualified
                    ),
                ));
            }
            _ => {}
        }
        let detail = reached.detail(&target.qualified, capability);
        let state = reached.state().to_owned();
        let subject = target.qualified.clone();
        let frame = Frame {
            subject: &subject,
            machine: &target.qualified,
            state: &state,
            external_id: target.resource.external_id.as_deref(),
        };
        let source = format!("guest:{}", target.qualified);
        let mut rows = vec![frame.coverage(
            capability,
            source.clone(),
            reached.status(),
            detail.as_deref(),
        )];
        let row = |field: String,
                   meaning: &str,
                   value: Value,
                   selector: String,
                   detail: Option<&str>| {
            frame.row(&field, json!({"meaning": meaning, "source": source, "value": value, "status": CoverageStatus::Checked, "selector": selector, "detail": detail}))
        };
        match self.read {
            Read::Plan if !document.is_null() => {
                rows.push(row(
                    "plan.missing".into(),
                    "planned",
                    document.get("missing").cloned().unwrap_or(json!([])),
                    "/plan/missing".into(),
                    None,
                ));
                rows.push(row(
                    "plan.limits".into(),
                    "planned",
                    document.get("limits").cloned().unwrap_or(Value::Null),
                    "/plan/limits".into(),
                    None,
                ));
                for (i, step) in document
                    .get("steps")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .enumerate()
                {
                    let name = step
                        .get("component")
                        .and_then(Value::as_str)
                        .unwrap_or("step");
                    rows.push(row(
                        format!("steps.{i}.{name}"),
                        "planned",
                        step.clone(),
                        format!("/plan/steps/{i}"),
                        step.get("reason").and_then(Value::as_str),
                    ));
                }
            }
            Read::Records => {
                for (i, record) in records_of(&document).iter().enumerate() {
                    let name = record
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("build");
                    let mut value = record.clone();
                    if let Some(members) = value.as_object_mut() {
                        members.remove("log_tail");
                        members.remove("log");
                    }
                    let failed = record
                        .get("failure")
                        .and_then(Value::as_str)
                        .filter(|f| !f.is_empty());
                    let detail = failed.map(|f| format!("{name} failed: {f}. Read the end of its log through the evidence View at the selector /records/{i}/log_tail of this read."));
                    rows.push(row(
                        format!("builds.{name}"),
                        "last_build",
                        value,
                        format!("/records/{i}"),
                        detail.as_deref(),
                    ));
                }
            }
            Read::Plan => {}
        }
        let what = match self.read {
            Read::Plan => format!(
                "the build plan of {}",
                component.as_deref().unwrap_or_default()
            ),
            Read::Records => "the build records".to_owned(),
        };
        let summary = detail
            .clone()
            .unwrap_or_else(|| format!("Read {what} of {}.", target.qualified));
        // The read record leads the document as it does Go's.
        let kind = match self.read {
            Read::Plan => "build-plan",
            Read::Records => "build-record",
        };
        let mut output = Map::new();
        output.insert(
            "read".into(),
            json!({
                "kind": kind,
                "source": source,
                "machine": target.qualified,
                "component": component,
                "state": state,
                "status": reached.status(),
                "detail": detail,
            }),
        );
        output.insert("instance".into(), json!(target.instance));
        output.insert("rows".into(), Value::Array(rows));
        match self.read {
            Read::Plan => output.insert("plan".into(), document),
            Read::Records => output.insert("records".into(), json!(records_of(&document))),
        };
        Ok(Receipt {
            provider: source,
            native: json!({"instance": target.instance, "status": reached.status()}),
            output,
            summary,
            resource_generation: None,
        })
    }
}

/// `build.plan.v1`.
pub(crate) struct Plan(pub(crate) Reads);

/// `build.records.observe.v1`.
pub(crate) struct Records(pub(crate) Reads);

impl Verb for Plan {
    const NAME: &'static str = "build.plan.v1";
    type Input = PlanArguments;
    type Output = Out<GuestRead>;
    type Class = RepeatableRead;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        described(crate::describe::of(Self::NAME))
    }

    async fn run(
        &self,
        asked: PlanArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<Out<GuestRead>>, Failure> {
        of_receipt(self.0.read(asked.0, &call).await?, Out::new)
    }
}

impl Verb for Records {
    const NAME: &'static str = "build.records.observe.v1";
    type Input = RecordsArguments;
    type Output = Out<GuestRead>;
    type Class = RepeatableRead;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        described(crate::describe::of(Self::NAME))
    }

    async fn run(
        &self,
        asked: RecordsArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<Out<GuestRead>>, Failure> {
        of_receipt(self.0.read(asked.0, &call).await?, Out::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each read's shape names only members the shared arguments read: a full instance of
    /// it decodes through its wrapper.
    #[test]
    fn each_reads_shape_decodes_through_its_wrapper() {
        let plan = PlanShape {
            machine: "fc/int-1".into(),
            component: "api".into(),
            offline: true,
            only: true,
            instance: Some("fc".into()),
        };
        let value = serde_json::to_value(&plan).expect("a value");
        let read: PlanArguments = serde_json::from_value(value).expect("decodes");
        assert_eq!(read.0.component.as_deref(), Some("api"));
        assert!(read.0.offline && read.0.only);
        let records = RecordsShape {
            machine: "fc/int-1".into(),
            instance: Some("fc".into()),
        };
        let value = serde_json::to_value(&records).expect("a value");
        let read: RecordsArguments = serde_json::from_value(value).expect("decodes");
        assert_eq!(read.0.instance.as_deref(), Some("fc"));
    }

    #[test]
    fn posix_build_plan_and_records_scripts_work_without_forge() {
        let home = tempfile::tempdir().expect("tempdir");
        let api_dir = home.path().join("workspace").join("api");
        std::fs::create_dir_all(&api_dir).expect("mkdir api");
        std::fs::write(api_dir.join("Cargo.toml"), "[package]\nname=\"api\"\n").expect("cargo");

        #[allow(clippy::disallowed_methods, reason = "unit test runs POSIX sh probe")]
        let plan_out = std::process::Command::new("sh")
            .args(["-c", BUILD_PLAN_SCRIPT, "sw-build-plan", "--plan", "api"])
            .env("HOME", home.path())
            .output()
            .expect("run plan script");
        assert!(
            plan_out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&plan_out.stderr)
        );
        let plan: Value = serde_json::from_slice(&plan_out.stdout).expect("plan json");
        assert_eq!(plan["schema"], json!(PLAN_SCHEMA));
        assert_eq!(plan["target"], json!("api"));
        assert_eq!(plan["steps"][0]["kind"], json!("rust"));

        let state_dir = home.path().join(".local/state/somewhere");
        std::fs::create_dir_all(&state_dir).expect("mkdir state");
        std::fs::write(
            state_dir.join("builds.jsonl"),
            "{\"name\":\"api\",\"class\":\"rust\",\"exit_code\":0,\"failure\":\"\",\"log_tail\":[\"ok\"]}\n",
        )
        .expect("write builds.jsonl");

        #[allow(clippy::disallowed_methods, reason = "unit test runs POSIX sh probe")]
        let rec_out = std::process::Command::new("sh")
            .args([
                "-c",
                BUILD_RECORDS_SCRIPT,
                "sw-build-records",
                "--tail",
                "80",
            ])
            .env("HOME", home.path())
            .output()
            .expect("run records script");
        assert!(
            rec_out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&rec_out.stderr)
        );
        let rec: Value = serde_json::from_slice(&rec_out.stdout).expect("records json");
        assert_eq!(rec["records"][0]["name"], json!("api"));
        assert_eq!(rec["records"][0]["exit_code"], json!(0));
    }
}
