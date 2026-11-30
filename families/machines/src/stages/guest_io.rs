//! Guest I/O helpers over [`Executor::run`]: command execution, atomic file pushes (with
//! optional credential-control routing), reading files, and streaming the provisioning bundle.

use std::collections::BTreeMap;

use jiff::SignedDuration;
use sw_compute::{
    Action, Executor, OperationContext, ProviderError, ProviderRefusal, RunOutput, RunReply,
    RunRequest, reason,
};

use crate::stages::bundle;

/// Maximum captured output per stage command (4 MiB).
pub(crate) const STAGE_OUTPUT_CAP: usize = 4 << 20;

/// Runs one command inside `machine` through `executor` and collects its output.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_raw(
    executor: &dyn Executor,
    op: &OperationContext,
    machine: &str,
    argv: Vec<String>,
    env: BTreeMap<String, String>,
    stdin: Option<Vec<u8>>,
    credentials: bool,
    timeout: SignedDuration,
) -> Result<RunOutput, ProviderError> {
    let mut req = RunRequest::home(machine, argv, timeout);
    if !env.is_empty() {
        req = req.with_env(env);
    }
    if let Some(bytes) = stdin {
        req = req.with_stdin(bytes);
    }
    if credentials {
        req = req.with_credentials();
    }
    match executor.run(op, req).await? {
        RunReply::Ran(session) => session.output().await,
        RunReply::NotRunning { state } => Err(ProviderRefusal::new(
            reason::SW_PROVIDER_ACTION_UNSUPPORTED,
            format!("{machine} is {state}, not running"),
        )
        .action(Action::EXEC)
        .resource(machine)
        .constraint("machine state: running")
        .into()),
    }
}

/// Runs one command and returns a `ProviderError::Failed` when exit status is non-zero.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_checked(
    executor: &dyn Executor,
    op: &OperationContext,
    machine: &str,
    argv: Vec<String>,
    env: BTreeMap<String, String>,
    stdin: Option<Vec<u8>>,
    credentials: bool,
    timeout: SignedDuration,
    context: &str,
) -> Result<RunOutput, ProviderError> {
    let out = run_raw(
        executor,
        op,
        machine,
        argv,
        env,
        stdin,
        credentials,
        timeout,
    )
    .await?;
    if out.status != 0 {
        let tail = last_output_lines(&out.stdout, &out.stderr, 30);
        let detail = if tail.is_empty() {
            format!("{context}: exited {}", out.status)
        } else {
            format!("{context}: exited {}:\n{tail}", out.status)
        };
        return Err(ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message: detail,
        });
    }
    Ok(out)
}

/// Atomically writes `bytes` to `remote_path` inside `machine` with octal mode `mode`
/// (e.g. `0o600`, `0o644`, `0o755`). When `credentials` is true, the request carries
/// `RunRequest::credentials = true` so the provider routes it over its credential channel.
pub(crate) async fn push_file(
    executor: &dyn Executor,
    op: &OperationContext,
    machine: &str,
    remote_path: &str,
    mode: u32,
    bytes: Vec<u8>,
    credentials: bool,
) -> Result<(), ProviderError> {
    let mode_str = format!("{mode:04o}");
    let script = r#"set -eu
dest="$1"
mode="$2"
mkdir -p "$(dirname "$dest")"
umask 077
tmp="${dest}.forge-tmp.$$"
cat > "$tmp"
chmod "$mode" "$tmp"
mv -f "$tmp" "$dest""#;
    let argv = vec![
        "sh".to_owned(),
        "-c".to_owned(),
        script.to_owned(),
        "_".to_owned(),
        remote_path.to_owned(),
        mode_str,
    ];
    run_checked(
        executor,
        op,
        machine,
        argv,
        BTreeMap::new(),
        Some(bytes),
        credentials,
        SignedDuration::from_mins(5),
        &format!("push {remote_path} into {machine}"),
    )
    .await?;
    Ok(())
}

/// Pushes the entire embedded provisioning bundle into `bundle_dir` in one `tar -xf -` call.
pub(crate) async fn push_bundle(
    executor: &dyn Executor,
    op: &OperationContext,
    machine: &str,
    bundle_dir: &str,
) -> Result<(), ProviderError> {
    let tar = bundle::pack_tar();
    let script = r#"set -eu
dest="$1"
rm -rf "$dest"
mkdir -p "$dest"
tar -xf - -C "$dest""#;
    let argv = vec![
        "sh".to_owned(),
        "-c".to_owned(),
        script.to_owned(),
        "_".to_owned(),
        bundle_dir.to_owned(),
    ];
    run_checked(
        executor,
        op,
        machine,
        argv,
        BTreeMap::new(),
        Some(tar),
        false,
        SignedDuration::from_mins(5),
        &format!("push provisioning bundle into {machine}"),
    )
    .await?;
    Ok(())
}

/// Reads `remote_path` from `machine`, returning `Ok(None)` when the file does not exist.
pub(crate) async fn read_file(
    executor: &dyn Executor,
    op: &OperationContext,
    machine: &str,
    remote_path: &str,
) -> Result<Option<Vec<u8>>, ProviderError> {
    let script = r#"if [ -f "$1" ]; then cat "$1"; else exit 44; fi"#;
    let argv = vec![
        "sh".to_owned(),
        "-c".to_owned(),
        script.to_owned(),
        "_".to_owned(),
        remote_path.to_owned(),
    ];
    let out = run_raw(
        executor,
        op,
        machine,
        argv,
        BTreeMap::new(),
        None,
        false,
        SignedDuration::from_secs(30),
    )
    .await?;
    match out.status {
        0 => Ok(Some(out.stdout)),
        44 => Ok(None),
        code => Err(ProviderError::Failed {
            reason: reason::SW_PROVIDER_READ_FAILED,
            message: format!("read {remote_path} in {machine} exited {code}"),
        }),
    }
}

/// Returns whether `test <flag> <path>` succeeds inside `machine`.
pub(crate) async fn guest_test(
    executor: &dyn Executor,
    op: &OperationContext,
    machine: &str,
    flag: &str,
    remote_path: &str,
) -> Result<bool, ProviderError> {
    let out = run_raw(
        executor,
        op,
        machine,
        vec!["test".to_owned(), flag.to_owned(), remote_path.to_owned()],
        BTreeMap::new(),
        None,
        false,
        SignedDuration::from_secs(30),
    )
    .await?;
    match out.status {
        0 => Ok(true),
        1 if out.stderr.is_empty() => Ok(false),
        code => Err(ProviderError::Failed {
            reason: reason::SW_PROVIDER_READ_FAILED,
            message: format!("test {flag} {remote_path} in {machine} exited {code}"),
        }),
    }
}

/// Returns up to `max_lines` trailing lines of combined stdout/stderr.
pub(crate) fn last_output_lines(stdout: &[u8], stderr: &[u8], max_lines: usize) -> String {
    let mut lines: Vec<&str> = Vec::new();
    let out_s = String::from_utf8_lossy(stdout);
    let err_s = String::from_utf8_lossy(stderr);
    for text in [out_s.as_ref(), err_s.as_ref()] {
        for line in text.lines() {
            if !line.trim().is_empty() {
                lines.push(line);
            }
        }
    }
    let start = lines.len().saturating_sub(max_lines);
    lines[start..].join("\n")
}
