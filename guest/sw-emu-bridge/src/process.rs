//! The bridge owns its long-running children. Short simulator commands
//! must also finish if CoreSimulator or the input driver stops responding.
use std::io::{self, Read};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::Duration;

#[expect(
    clippy::disallowed_methods,
    reason = "home(process): bridge-owned adb, scrcpy, simulator and encoder processes"
)]
pub(crate) fn command(name: &str) -> Command {
    let mut cmd = Command::new(name);
    cmd.stdin(Stdio::null());
    cmd
}

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(8);

fn wait(child: &mut Child, timeout: Duration) -> io::Result<ExitStatus> {
    let ticks = (timeout.as_millis() / 10).max(1);
    for _ in 0..ticks {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        thread::park_timeout(Duration::from_millis(10));
    }
    let _ = child.kill();
    let _ = child.wait();
    Err(io::ErrorKind::TimedOut.into())
}

// No output pipe for commands whose descendants might outlive them and
// keep the reader alive, particularly during control-fence cleanup.
pub(crate) fn status(cmd: &mut Command) -> io::Result<ExitStatus> {
    status_timeout(cmd, DEFAULT_TIMEOUT)
}

pub(crate) fn status_timeout(cmd: &mut Command, timeout: Duration) -> io::Result<ExitStatus> {
    wait(
        &mut cmd.stdout(Stdio::null()).stderr(Stdio::null()).spawn()?,
        timeout,
    )
}

pub(crate) fn output(cmd: &mut Command) -> io::Result<Vec<u8>> {
    let mut child = cmd.stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?;
    let pipe = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing stdout pipe"))?;
    thread::scope(|scope| {
        let reader = scope.spawn(move || {
            let mut data = Vec::new();
            pipe.take(16 * 1024 * 1024).read_to_end(&mut data)?;
            Ok(data)
        });
        if !wait(&mut child, DEFAULT_TIMEOUT)?.success() {
            return Err(io::Error::other("simulator command failed"));
        }
        reader
            .join()
            .map_err(|_| io::Error::other("output reader panicked"))?
    })
}
