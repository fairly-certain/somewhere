//! `exec.warm`: one command or ordered steps run by the guest user's warm worker, with its
//! cached toolchain `PATH`, no login shell and bounded output.

use std::collections::BTreeMap;

use super::{Method, Problem, Wire, each};
use crate::json::Value;
use crate::jsonw::{DecodeError, Members, ObjectWriter, array};

pub const DEFAULT_TIMEOUT_MS: u64 = 120_000;
pub const DEFAULT_MAX_OUTPUT_BYTES: u64 = 64 << 10;
pub const MAX_OUTPUT_BYTES_CAP: u64 = 1 << 20;
pub const MAX_STEPS: usize = 32;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Step {
    pub argv: Vec<String>,
    /// Added over the request's environment.
    pub env: BTreeMap<String, String>,
    /// Overrides the request's per-step timeout.
    pub timeout_ms: Option<u64>,
    /// A subdirectory of the request's root to run in.
    pub directory: Option<String>,
}

/// On the wire, a lone `argv` is shorthand for one step.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecRequest {
    /// The working directory: home-relative or absolute (`directory` is accepted as an alias).
    pub root: String,
    pub steps: Vec<Step>,
    /// Defaults to true: stop at the first step that fails.
    pub stop_on_error: Option<bool>,
    pub env: BTreeMap<String, String>,
    /// Per-step timeout; defaults to [`DEFAULT_TIMEOUT_MS`].
    pub timeout_ms: Option<u64>,
    /// Per stream and step; defaults to [`DEFAULT_MAX_OUTPUT_BYTES`].
    pub max_output_bytes: Option<u64>,
}

/// One step's outcome. `exit_code` is 128 plus the signal for a killed step and -1 for a step
/// that did not start (`error` says why).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StepResult {
    pub argv: Vec<String>,
    pub exit_code: i64,
    pub timed_out: bool,
    pub duration_ms: u64,
    pub stdout: String,
    pub stderr: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub error: Option<Problem>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecResponse {
    pub steps: Vec<StepResult>,
    /// Every step ran and exited 0.
    pub ok: bool,
    pub duration_ms: u64,
}

impl Method for ExecRequest {
    const NAME: &'static str = "exec.warm";
    type Reply = ExecResponse;
}

impl Step {
    fn encode(&self) -> Vec<u8> {
        let mut o = ObjectWriter::new();
        o.strs("argv", &self.argv);
        if !self.env.is_empty() {
            o.map("env", &self.env);
        }
        o.opt_u64("timeout_ms", self.timeout_ms)
            .opt_str("directory", self.directory.as_deref())
            .finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "exec.warm step")?;
        let step = Self {
            argv: m.strs("argv")?.unwrap_or_default(),
            env: m.map("env")?,
            timeout_ms: m.u64("timeout_ms")?,
            directory: m.str("directory")?,
        };
        m.deny_unknown()?;
        Ok(step)
    }
}

impl Wire for ExecRequest {
    fn encode(&self) -> Vec<u8> {
        let mut o = ObjectWriter::new();
        o.str("root", &self.root)
            .raw("steps", &array(&self.steps, Step::encode));
        if let Some(stop) = self.stop_on_error {
            o.bool("stop_on_error", stop);
        }
        if !self.env.is_empty() {
            o.map("env", &self.env);
        }
        o.opt_u64("timeout_ms", self.timeout_ms)
            .opt_u64("max_output_bytes", self.max_output_bytes)
            .finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "exec.warm")?;
        let root = match (m.str("root")?, m.str("directory")?) {
            (Some(_), Some(_)) => {
                return Err(DecodeError(
                    "give exec.warm.root or directory, not both".into(),
                ));
            }
            (root, directory) => root.or(directory).unwrap_or_default(),
        };
        let argv = m.strs("argv")?;
        let mut steps = each(m.array("steps")?, Step::decode)?;
        match argv {
            Some(_) if !steps.is_empty() => {
                return Err(DecodeError("give exec.warm.argv or steps, not both".into()));
            }
            Some(argv) => steps.push(Step {
                argv,
                ..Step::default()
            }),
            None => {}
        }
        let request = Self {
            root,
            steps,
            stop_on_error: m.bool("stop_on_error")?,
            env: m.map("env")?,
            timeout_ms: m.u64("timeout_ms")?,
            max_output_bytes: m.u64("max_output_bytes")?,
        };
        m.deny_unknown()?;
        if request.steps.is_empty() || request.steps.len() > MAX_STEPS {
            return Err(DecodeError(format!(
                "exec.warm needs 1 to {MAX_STEPS} steps"
            )));
        }
        if request
            .steps
            .iter()
            .any(|s| s.argv.first().is_none_or(String::is_empty))
        {
            return Err(DecodeError("exec.warm: every step needs an argv".into()));
        }
        Ok(request)
    }
}

impl StepResult {
    /// The step as it is encoded in a response, so a guest can budget a reply.
    pub fn encode(&self) -> Vec<u8> {
        let mut o = ObjectWriter::new();
        o.strs("argv", &self.argv)
            .i64("exit_code", self.exit_code)
            .bool("timed_out", self.timed_out)
            .u64("duration_ms", self.duration_ms)
            .str("stdout", &self.stdout)
            .str("stderr", &self.stderr)
            .bool("stdout_truncated", self.stdout_truncated)
            .bool("stderr_truncated", self.stderr_truncated);
        Problem::put(&mut o, "error", &self.error);
        o.finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "exec.warm step result")?;
        Ok(Self {
            argv: m.strs("argv")?.unwrap_or_default(),
            exit_code: m.i64("exit_code")?.unwrap_or(-1),
            timed_out: m.flag("timed_out")?,
            duration_ms: m.u64("duration_ms")?.unwrap_or(0),
            stdout: m.string("stdout")?,
            stderr: m.string("stderr")?,
            stdout_truncated: m.flag("stdout_truncated")?,
            stderr_truncated: m.flag("stderr_truncated")?,
            error: Problem::take(&mut m, "error")?,
        })
    }
}

impl Wire for ExecResponse {
    fn encode(&self) -> Vec<u8> {
        ObjectWriter::new()
            .raw("steps", &array(&self.steps, StepResult::encode))
            .bool("ok", self.ok)
            .u64("duration_ms", self.duration_ms)
            .finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "exec.warm response")?;
        Ok(Self {
            steps: each(m.array("steps")?, StepResult::decode)?,
            ok: m.flag("ok")?,
            duration_ms: m.u64("duration_ms")?.unwrap_or(0),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::round_trip;

    #[test]
    fn requests_and_responses_round_trip() {
        round_trip(&ExecRequest {
            root: "stack/app".into(),
            steps: vec![
                Step {
                    argv: vec!["make".into(), "lint".into()],
                    env: BTreeMap::from([("CI".into(), "1".into())]),
                    timeout_ms: Some(5),
                    directory: Some("sub".into()),
                },
                Step {
                    argv: vec!["git".into(), "status".into()],
                    ..Step::default()
                },
            ],
            stop_on_error: Some(false),
            env: BTreeMap::from([("A".into(), "b".into())]),
            timeout_ms: Some(1000),
            max_output_bytes: Some(10),
        });
        round_trip(&ExecResponse {
            steps: vec![StepResult {
                argv: vec!["true".into()],
                exit_code: 0,
                duration_ms: 3,
                stdout: "ok\n".into(),
                ..StepResult::default()
            }],
            ok: true,
            duration_ms: 4,
        });
    }

    #[test]
    fn argv_is_shorthand_for_one_step() {
        let request =
            ExecRequest::from_json(br#"{"directory":"x","argv":["git","status"]}"#).unwrap();
        assert_eq!(request.root, "x");
        assert_eq!(request.steps[0].argv, ["git", "status"]);
        assert!(ExecRequest::from_json(br#"{"argv":["a"],"steps":[{"argv":["b"]}]}"#).is_err());
        assert!(ExecRequest::from_json(br#"{"root":"x"}"#).is_err());
        assert!(ExecRequest::from_json(br#"{"argv":[""]}"#).is_err());
    }
}
