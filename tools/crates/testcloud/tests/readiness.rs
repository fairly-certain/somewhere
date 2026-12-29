//! Integration test verifying `sw-testcloud` prints readiness before shutdown.

use std::io::{BufRead, BufReader};
use std::process::Stdio;
use std::time::Duration;

use sw_tools_core::process::{CommandSpec, build_command, kill_group};

#[test]
fn emits_serving_line_before_shutdown() {
    let dir = tempfile::tempdir().expect("tempdir");
    let spec = CommandSpec::new(env!("CARGO_BIN_EXE_sw-testcloud"))
        .args(["--dir", dir.path().to_str().expect("utf8 path")]);
    let mut cmd = build_command(&spec);
    cmd.stdout(Stdio::null()).stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn sw-testcloud");
    let stderr = child.stderr.take().expect("stderr pipe");
    let mut reader = BufReader::new(stderr);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read readiness line");

    assert!(
        child.try_wait().expect("try_wait").is_none(),
        "sw-testcloud exited before readiness check completed"
    );
    assert!(
        line.starts_with("sw-testcloud: serving https://"),
        "unexpected readiness line: {line:?}"
    );
    assert!(dir.path().join("address").exists());

    let _ = kill_group(&mut child, Duration::from_secs(1));
}
