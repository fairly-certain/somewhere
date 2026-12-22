//! Runnable stand-ins for the programs the agent starts, for its tests.
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

/// Writes `script` to `program`, ready to run. `cp` does the writing: tests share a process,
/// so a file this one had open could be inherited by another test's child, forked at that
/// moment, and running it would fail with "Text file busy".
pub(crate) fn write(program: &Path, script: &str) {
    let source = program.with_extension("source");
    #[expect(
        clippy::disallowed_methods,
        reason = "test fixture under the temporary directory"
    )]
    std::fs::write(&source, script).unwrap();
    std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut copy = Command::new("cp");
    copy.args(["-p", "-f"]).args([source.as_path(), program]);
    assert!(copy.status().unwrap().success());
    std::fs::remove_file(&source).unwrap();
}
