//! The Apple LaunchAgent `dev.fairlycertain.somewhere.apple-proxy`, which ran `forged --serve-apple-proxy`
//! on the old ports 18080 and 30080. `forged` serves the web proxy itself now
//! (machine-web-proxy-plan.md, contract item 10), so the agent is only removed.
//!
//! The plist goes first and `launchctl bootout` last: when the agent itself runs this, the
//! bootout stops this very process, and a plist still on disk would bring it back at login.

use std::io::Write as _;
use std::path::PathBuf;
use std::sync::Arc;

use jiff::SignedDuration;
use sw_compute::{ProcessRequest, ProcessRunner};
use sw_kernel_types::{Code, EffectError, Reason};

const LABEL: &str = "dev.fairlycertain.somewhere.apple-proxy";
const REASON_UNINSTALL_FAILED: Reason = Reason::new("SW_APPLE_PROXY_UNINSTALL_FAILED");

fn failed(message: String) -> EffectError {
    EffectError {
        code: Code::Failed,
        reason: REASON_UNINSTALL_FAILED,
        message,
        chain: Vec::new(),
        retryable: false,
    }
}

/// The old agent under one home.
#[derive(Clone)]
pub(super) struct Agent {
    runner: Arc<dyn ProcessRunner>,
    home: PathBuf,
}

impl std::fmt::Debug for Agent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Agent")
            .field("home", &self.home)
            .finish_non_exhaustive()
    }
}

impl Agent {
    pub(super) fn new(runner: Arc<dyn ProcessRunner>, home: PathBuf) -> Self {
        Self { runner, home }
    }

    fn plist(&self) -> PathBuf {
        self.home
            .join("Library")
            .join("LaunchAgents")
            .join(format!("{LABEL}.plist"))
    }

    async fn run(
        &self,
        program: &str,
        args: Vec<String>,
    ) -> Result<(i32, String, String), EffectError> {
        let out = self
            .runner
            .run(ProcessRequest {
                program: PathBuf::from(program),
                args,
                stdin: None,
                timeout: SignedDuration::from_secs(20),
                output_cap: 1 << 16,
            })
            .await
            .map_err(|e| failed(format!("{program}: {e}")))?;
        Ok((
            out.status,
            String::from_utf8_lossy(&out.stdout).trim().to_owned(),
            String::from_utf8_lossy(&out.stderr).trim().to_owned(),
        ))
    }

    /// Removes the plist; answers whether there was one.
    fn remove_plist(&self) -> Result<bool, EffectError> {
        let path = self.plist();
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(failed(format!(
                "cannot remove the old Apple web proxy LaunchAgent {}: {e}",
                path.display()
            ))),
        }
    }

    /// Stops the agent when launchd has it loaded; answers whether it was. When the agent
    /// runs this, the bootout stops this process.
    async fn bootout(&self) -> Result<bool, EffectError> {
        let (_, uid, _) = self.run("id", vec!["-u".into()]).await?;
        let target = format!("gui/{uid}/{LABEL}");
        let (loaded, _, _) = self
            .run("launchctl", vec!["print".into(), target.clone()])
            .await?;
        if loaded != 0 {
            return Ok(false);
        }
        let (status, _, stderr) = self
            .run("launchctl", vec!["bootout".into(), target])
            .await?;
        if status != 0 {
            return Err(failed(format!(
                "cannot stop the old Apple web proxy: {stderr}"
            )));
        }
        Ok(true)
    }

    /// Removes the plist, then stops the agent; answers whether there was either.
    pub(super) async fn remove(&self) -> Result<bool, EffectError> {
        let existed = self.remove_plist()?;
        let loaded = self.bootout().await?;
        Ok(existed || loaded)
    }

    /// The agent's own exit: the plist first, the bootout last. A failure is written to
    /// standard error and never fails the exit, so launchd's KeepAlive has no failure to
    /// restart.
    pub(super) async fn retire(&self) {
        let steps = [
            self.remove_plist().map(|_| ()),
            self.bootout().await.map(|_| ()),
        ];
        for error in steps.into_iter().filter_map(Result::err) {
            let _ = writeln!(std::io::stderr().lock(), "swd: {}", error.message);
        }
    }
}

/// `swd --serve-apple-proxy`: the old agent started this build. It removes the agent,
/// which stops this process, since `swd` serves the web proxy itself. It always exits
/// cleanly.
pub fn retire(runner: Arc<dyn ProcessRunner>) {
    if !cfg!(target_os = "macos") {
        return;
    }
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        let _ = writeln!(std::io::stderr().lock(), "swd: HOME is not set");
        return;
    };
    let agent = Agent::new(runner, home);
    match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime.block_on(agent.retire()),
        Err(e) => {
            let _ = writeln!(std::io::stderr().lock(), "swd: runtime: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use sw_compute::{ProcessError, ProcessOutput};
    use sw_kernel_types::EffectFuture;

    use super::*;

    /// Answers id and launchctl as a Mac with the agent loaded does, and records each
    /// command with whether the plist was still on disk when it ran.
    #[derive(Debug)]
    struct Launchd {
        plist: PathBuf,
        calls: Mutex<Vec<(String, bool)>>,
        fail_id: bool,
    }

    impl ProcessRunner for Launchd {
        fn run(
            &self,
            request: ProcessRequest,
        ) -> EffectFuture<'_, Result<ProcessOutput, ProcessError>> {
            let line = format!("{} {}", request.program.display(), request.args.join(" "));
            self.calls
                .lock()
                .unwrap()
                .push((line.clone(), self.plist.exists()));
            let answer = if self.fail_id && line.starts_with("id") {
                Err(ProcessError::Spawn {
                    program: "id".into(),
                    message: "not found".into(),
                })
            } else {
                Ok(ProcessOutput {
                    status: 0,
                    stdout: if line.starts_with("id") {
                        b"501\n".to_vec()
                    } else {
                        Vec::new()
                    },
                    stderr: Vec::new(),
                    truncated: 0,
                })
            };
            Box::pin(async move { answer })
        }
    }

    fn mac(fail_id: bool) -> (tempfile::TempDir, Arc<Launchd>, Agent) {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join("Library").join("LaunchAgents");
        std::fs::create_dir_all(&dir).unwrap();
        let plist = dir.join(format!("{LABEL}.plist"));
        sw_store::durable::replace(&plist, b"<plist/>").unwrap();
        let launchd = Arc::new(Launchd {
            plist,
            calls: Mutex::new(Vec::new()),
            fail_id,
        });
        let agent = Agent::new(launchd.clone(), home.path().to_path_buf());
        (home, launchd, agent)
    }

    #[tokio::test]
    async fn the_plist_is_gone_before_the_bootout_that_stops_this_process() {
        let (_home, launchd, agent) = mac(false);
        agent.retire().await;
        let calls = launchd.calls.lock().unwrap().clone();
        let last = calls.last().unwrap();
        assert_eq!(last.0, format!("launchctl bootout gui/501/{LABEL}"));
        assert!(
            calls.iter().all(|(_, plist)| !plist),
            "every command ran after the plist was removed: {calls:?}"
        );
        assert!(!launchd.plist.exists());
    }

    #[tokio::test]
    async fn a_failing_command_still_removes_the_plist_and_never_panics() {
        let (_home, launchd, agent) = mac(true);
        agent.retire().await;
        assert!(!launchd.plist.exists());
        let (_home, launchd, agent) = mac(true);
        assert!(agent.remove().await.is_err());
        assert!(!launchd.plist.exists());
    }
}
