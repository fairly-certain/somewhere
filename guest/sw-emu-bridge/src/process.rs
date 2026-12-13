//! The bridge owns its long-running children. Short simulator commands
//! must also finish if CoreSimulator or the input driver stops responding.
use std::io::{self, Read};
use std::process::{Command, Stdio};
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

pub(crate) fn output(cmd: &mut Command) -> io::Result<Vec<u8>> {
    let mut child = cmd.stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?;
    let pipe = child.stdout.take().expect("piped");
    thread::scope(|scope| {
        let reader = scope.spawn(move || {
            let mut data = Vec::new();
            pipe.take(16 * 1024 * 1024).read_to_end(&mut data)?;
            Ok(data)
        });
        for _ in 0..800 {
            if let Some(status) = child.try_wait()? {
                if !status.success() {
                    return Err(io::Error::other("simulator command failed"));
                }
                return reader.join().expect("output reader");
            }
            thread::park_timeout(Duration::from_millis(10));
        }
        let _ = child.kill();
        let _ = child.wait();
        Err(io::ErrorKind::TimedOut.into())
    })
}
