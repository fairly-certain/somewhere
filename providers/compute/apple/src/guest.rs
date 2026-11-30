//! Verb 5, run a command, in a running Apple guest (rust-r2.md, commit 16): `container exec`
//! against the machine's one runtime helper, which reaches the guest that runs and cannot
//! boot one, so a read that races a stop fails rather than starting the machine again. A
//! machine that is not listed running answers that it is not running, and nothing is run; a
//! running machine with no runtime helper, or more than one, is refused rather than guessed
//! at. Standard input is passed via `container exec -i`. The tools keep no record of the
//! commands a guest ran, so the lookup answers unknown (F147).

use std::sync::Arc;

use serde_json::json;
use sw_compute::{
    Executor, InstanceId, LookupContext, MachineState, OperationContext, ProviderError,
    ProviderRefusal, RunOutput, RunReply, RunRequest, reason,
};
use sw_kernel_types::{Disposition, EffectFuture, Observation};

use crate::tools::{GuestExec, ToolError, Tools};

/// The Apple instance's guest path: its tools and the user guest commands run as.
pub(crate) struct AppleGuest {
    pub(crate) id: InstanceId,
    pub(crate) tools: Tools,
    /// The guest user; commands run as the image's default user when none is configured.
    pub(crate) user: Option<String>,
}

impl std::fmt::Debug for AppleGuest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppleGuest")
            .field("id", &self.id)
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

fn unread(error: &ToolError) -> ProviderError {
    ProviderError::Failed {
        reason: if matches!(
            error,
            ToolError::Deadline { .. } | ToolError::Unanswered { .. }
        ) {
            reason::SW_PROVIDER_TIMEOUT
        } else {
            reason::SW_PROVIDER_READ_FAILED
        },
        message: error.to_string(),
    }
}

impl AppleGuest {
    /// The working directory and environment of `request` in the machine `name`.
    fn place(&self, name: &str, request: &RunRequest) -> (String, Vec<(String, String)>) {
        let home = self
            .user
            .as_deref()
            .map_or_else(|| "/root".to_owned(), |u| format!("/home/{u}"));
        let dir = request.dir.under(&home);
        let mut env = vec![
            (
                "PATH".to_owned(),
                format!("{home}/.local/bin:/usr/local/bin:/usr/bin:/bin"),
            ),
            ("SOMEWHERE_MACHINE".to_owned(), name.to_owned()),
        ];
        if let Some((project, number)) = name.split_once('-')
            && !project.is_empty()
            && project.bytes().all(|b| b.is_ascii_alphabetic())
            && !number.is_empty()
            && number.bytes().all(|b| b.is_ascii_digit())
        {
            env.push((
                "SOMEWHERE_TICKET".to_owned(),
                format!("{}-{number}", project.to_ascii_uppercase()),
            ));
        }
        for (key, value) in &request.env {
            if let Some((_, existing)) = env.iter_mut().find(|(k, _)| k == key) {
                *existing = value.clone();
            } else {
                env.push((key.clone(), value.clone()));
            }
        }
        (dir, env)
    }

    async fn reply(&self, request: RunRequest) -> Result<RunReply, ProviderError> {
        let name = request.machine.as_str();
        if request.terminal.is_some() {
            return Err(ProviderRefusal::new(
                reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                format!(
                    "the {} instance's tools allocate no interactive terminal yet",
                    self.id
                ),
            )
            .action(request.action())
            .resource(name)
            .constraint("exec: no terminal")
            .into());
        }
        let listed = self.tools.list(None).await.map_err(|e| unread(&e))?;
        let Some(machine) = listed.into_iter().find(|m| m.id == name) else {
            return Err(ProviderRefusal::new(
                reason::SW_PROVIDER_TARGET_ABSENT,
                format!("{} lists no machine {name}", self.id),
            )
            .resource(name)
            .into());
        };
        let state = machine.state();
        if state != MachineState::Running {
            return Ok(RunReply::NotRunning { state });
        }
        let helpers = self
            .tools
            .runtime_helpers(name, None)
            .await
            .map_err(|e| unread(&e))?;
        let [(_, helper)] = helpers.as_slice() else {
            return Err(ProviderRefusal::new(
                reason::SW_PROVIDER_FAILED,
                format!(
                    "{name} runs with {} runtime helpers, not one, so no command is sent to a guest picked at random; stop and start it with sw fleet sleep and wake",
                    helpers.len()
                ),
            )
            .resource(name)
            .into());
        };
        let (dir, env) = self.place(name, &request);
        let output = self
            .tools
            .exec(GuestExec {
                helper,
                user: self.user.as_deref(),
                dir: &dir,
                env: &env,
                argv: &request.argv,
                stdin: request.stdin,
                timeout: request.timeout,
            })
            .await
            .map_err(|e| unread(&e))?;
        Ok(RunReply::Ran(
            RunOutput {
                status: output.status,
                stdout: output.stdout,
                stderr: output.stderr,
                truncated: output.truncated > 0,
            }
            .into(),
        ))
    }
}

impl Executor for AppleGuest {
    fn run<'a>(
        &'a self,
        _op: &'a OperationContext,
        request: RunRequest,
    ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
        Box::pin(self.reply(request))
    }

    fn reconcile<'a>(
        &'a self,
        _at: &'a LookupContext,
        request: &'a RunRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        let observation = Observation {
            provider: self.id.to_string(),
            native: json!({
                "machine": request.machine,
                "run": "the container tools keep no record of the commands a guest ran",
            }),
        };
        Box::pin(async move { Ok(Disposition::Unknown { observation }) })
    }
}

/// The executor of an instance over `tools`.
pub(crate) fn executor(id: InstanceId, tools: Tools, user: Option<String>) -> Arc<dyn Executor> {
    Arc::new(AppleGuest { id, tools, user })
}
