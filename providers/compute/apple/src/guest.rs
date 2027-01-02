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

fn is_helper_failure(output: &sw_compute::ProcessOutput) -> bool {
    if !(0..=255).contains(&output.status) {
        return true;
    }
    if output.status == 0 {
        return false;
    }
    // Apple's `container exec` prints host-side diagnostics on stderr when the runtime helper
    // vanishes or the VM stops; ordinary guest exit codes (1..=255) keep the cached helper valid.
    let stderr = String::from_utf8_lossy(&output.stderr);
    stderr.lines().any(|line| {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        lower.starts_with("cannot exec: container is not running")
            || trimmed.strip_prefix("Error:").is_some_and(|rest| {
                let msg = rest.trim_start().to_ascii_lowercase();
                msg.contains("notfound")
                    || msg.contains("no such container")
                    || msg.contains("container is not running")
                    || msg.contains("cannot exec")
                    || msg.contains("invalidstate")
                    || msg.contains("connection refused")
                    || msg.contains("failed to connect")
                    || msg.contains("broken pipe")
                    || msg.contains("does not exist")
            })
    })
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
        let helper = if let Some(cached) = self.tools.cached_helper(name) {
            cached
        } else {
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
            let gen_before = self.tools.lifecycle_gen(name);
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
            self.tools
                .cache_helper_if_gen(name, helper.clone(), gen_before);
            helper.clone()
        };
        let (dir, env) = self.place(name, &request);
        let output = match self
            .tools
            .exec(GuestExec {
                helper: &helper,
                user: self.user.as_deref(),
                dir: &dir,
                env: &env,
                argv: &request.argv,
                stdin: request.stdin,
                timeout: request.timeout,
            })
            .await
        {
            Ok(out) => {
                if is_helper_failure(&out) {
                    self.tools.invalidate_helper(name);
                }
                out
            }
            Err(e) => {
                self.tools.invalidate_helper(name);
                return Err(unread(&e));
            }
        };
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use sw_compute::{Clock, ProcessError, ProcessOutput, ProcessRequest, ProcessRunner};

    #[derive(Debug)]
    struct FakeClock(Mutex<jiff::Timestamp>);
    impl Clock for FakeClock {
        fn now(&self) -> jiff::Timestamp {
            *self.0.lock().unwrap()
        }
        fn sleep<'a>(
            &'a self,
            _span: jiff::SignedDuration,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
            Box::pin(async {})
        }
    }

    struct CountingRunner {
        calls: Mutex<Vec<Vec<String>>>,
        fail_exec: Mutex<bool>,
        exec_status: Mutex<i32>,
        exec_stderr: Mutex<Vec<u8>>,
        list_status: Mutex<String>,
        on_ps: Mutex<Option<Box<dyn Fn() + Send>>>,
    }
    impl std::fmt::Debug for CountingRunner {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("CountingRunner").finish_non_exhaustive()
        }
    }
    impl ProcessRunner for CountingRunner {
        fn run(
            &self,
            request: ProcessRequest,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<ProcessOutput, ProcessError>> + Send + '_>,
        > {
            Box::pin(async move {
                let mut cmd = vec![request.program.to_string_lossy().into_owned()];
                cmd.extend(request.args.iter().cloned());
                self.calls.lock().unwrap().push(cmd);
                if request.args.starts_with(&["machine".into(), "ls".into()]) {
                    let status = self.list_status.lock().unwrap().clone();
                    return Ok(ProcessOutput {
                        status: 0,
                        stdout: format!(r#"[{{"id":"vm-1","status":"{status}"}}]"#).into_bytes(),
                        stderr: Vec::new(),
                        truncated: 0,
                    });
                }
                if request.program.to_string_lossy() == "/bin/ps" {
                    if let Some(hook) = self.on_ps.lock().unwrap().take() {
                        hook();
                    }
                    return Ok(ProcessOutput {
                        status: 0,
                        stdout: b"42 /x/container-runtime-linux start --uuid vm-1-abcdef\n"
                            .to_vec(),
                        stderr: Vec::new(),
                        truncated: 0,
                    });
                }
                if *self.fail_exec.lock().unwrap() {
                    return Err(ProcessError::Timeout {
                        program: request.program.to_string_lossy().into_owned(),
                        timeout: request.timeout,
                    });
                }
                Ok(ProcessOutput {
                    status: *self.exec_status.lock().unwrap(),
                    stdout: b"ok\n".to_vec(),
                    stderr: self.exec_stderr.lock().unwrap().clone(),
                    truncated: 0,
                })
            })
        }
    }

    fn block_on<F: std::future::Future>(fut: F) -> F::Output {
        let mut fut = std::pin::pin!(fut);
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        loop {
            if let std::task::Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
                return out;
            }
        }
    }

    #[test]
    fn caches_helper_within_ttl_and_invalidates_on_expiry_error_and_lifecycle() {
        let runner = Arc::new(CountingRunner {
            calls: Mutex::new(Vec::new()),
            fail_exec: Mutex::new(false),
            exec_status: Mutex::new(0),
            exec_stderr: Mutex::new(b"plain exit\n".to_vec()),
            list_status: Mutex::new("running".into()),
            on_ps: Mutex::new(None),
        });
        let clock = Arc::new(FakeClock(Mutex::new(jiff::Timestamp::UNIX_EPOCH)));
        let tools = Tools::new(
            runner.clone(),
            clock.clone(),
            std::path::PathBuf::from("/usr/local/bin/container"),
        );
        let guest = AppleGuest {
            id: InstanceId::new("apple-mac").unwrap(),
            tools: tools.clone(),
            user: Some("dev".into()),
        };
        let req = RunRequest::home("vm-1", ["true"], jiff::SignedDuration::from_secs(5));

        // 1st call: ls + ps + exec (3 commands).
        let _ = block_on(guest.reply(req.clone())).unwrap();
        assert_eq!(runner.calls.lock().unwrap().len(), 3);

        // 2nd call within TTL: exec only (4 commands total).
        *clock.0.lock().unwrap() = jiff::Timestamp::UNIX_EPOCH
            .checked_add(jiff::SignedDuration::from_secs(5))
            .unwrap();
        let _ = block_on(guest.reply(req.clone())).unwrap();
        assert_eq!(runner.calls.lock().unwrap().len(), 4);

        // 3rd call past TTL: ls + ps + exec again (7 commands total).
        *clock.0.lock().unwrap() = jiff::Timestamp::UNIX_EPOCH
            .checked_add(jiff::SignedDuration::from_secs(11))
            .unwrap();
        let _ = block_on(guest.reply(req.clone())).unwrap();
        assert_eq!(runner.calls.lock().unwrap().len(), 7);

        // Lifecycle stop invalidates cache -> next call re-resolves.
        let _ = block_on(tools.stop("vm-1", None));
        let _ = block_on(guest.reply(req.clone())).unwrap();
        assert_eq!(runner.calls.lock().unwrap().len(), 11);

        // Exec error invalidates cache -> next call re-resolves without replaying.
        *runner.fail_exec.lock().unwrap() = true;
        assert!(block_on(guest.reply(req.clone())).is_err());
        *runner.fail_exec.lock().unwrap() = false;
        let _ = block_on(guest.reply(req.clone())).unwrap();
        assert_eq!(runner.calls.lock().unwrap().len(), 15);

        // Normal non-zero guest exits (e.g. 1, 127) keep the cached helper valid.
        *runner.exec_status.lock().unwrap() = 1;
        *runner.exec_stderr.lock().unwrap() = b"plain exit\n".to_vec();
        let reply = block_on(guest.reply(req.clone())).unwrap();
        assert!(matches!(reply, RunReply::Ran(_)));
        assert_eq!(runner.calls.lock().unwrap().len(), 16);
        assert!(
            tools.cached_helper("vm-1").is_some(),
            "normal non-zero guest exit 1 must not invalidate HelperCache"
        );

        *runner.exec_status.lock().unwrap() = 127;
        *runner.exec_stderr.lock().unwrap() = b"sh: /usr/local/bin/somewhere: not found\n".to_vec();
        let reply = block_on(guest.reply(req.clone())).unwrap();
        assert!(matches!(reply, RunReply::Ran(_)));
        assert_eq!(runner.calls.lock().unwrap().len(), 17);
        assert!(
            tools.cached_helper("vm-1").is_some(),
            "guest exit 127 must not invalidate HelperCache"
        );

        // Host-side container exec helper-missing errors DO invalidate HelperCache.
        *runner.exec_status.lock().unwrap() = 1;
        *runner.exec_stderr.lock().unwrap() = b"Error: notFound: \"no such container\"\n".to_vec();
        let reply = block_on(guest.reply(req.clone())).unwrap();
        assert!(matches!(reply, RunReply::Ran(_)));
        assert_eq!(runner.calls.lock().unwrap().len(), 18);
        assert!(
            tools.cached_helper("vm-1").is_none(),
            "host container notFound error must invalidate HelperCache"
        );

        // Re-populate then verify abnormal signal/negative exit invalidates HelperCache.
        *runner.exec_status.lock().unwrap() = 0;
        *runner.exec_stderr.lock().unwrap() = Vec::new();
        let _ = block_on(guest.reply(req.clone())).unwrap();
        assert_eq!(runner.calls.lock().unwrap().len(), 21);
        assert!(tools.cached_helper("vm-1").is_some());

        *runner.exec_status.lock().unwrap() = -1;
        let _ = block_on(guest.reply(req.clone())).unwrap();
        assert_eq!(runner.calls.lock().unwrap().len(), 22);
        assert!(
            tools.cached_helper("vm-1").is_none(),
            "abnormal exit status outside 0..=255 must invalidate HelperCache"
        );

        // Discovery racing with stop() must not populate the cache.
        *runner.exec_status.lock().unwrap() = 0;
        let tools_race = tools.clone();
        *runner.on_ps.lock().unwrap() = Some(Box::new(move || {
            tools_race.invalidate_helper("vm-1");
        }));
        let _ = block_on(guest.reply(req)).unwrap();
        assert!(
            tools.cached_helper("vm-1").is_none(),
            "stale discovery racing with stop/invalidation must not repopulate cache"
        );

        // list() observing machine not running bumps generation and blocks stale insert.
        let gen_before = tools.lifecycle_gen("vm-1");
        *runner.list_status.lock().unwrap() = "stopped".into();
        let _ = block_on(tools.list(None)).unwrap();
        assert!(!tools.cache_helper_if_gen("vm-1", "vm-1-abcdef".into(), gen_before));
        assert!(tools.cached_helper("vm-1").is_none());
    }
}
