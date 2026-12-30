//! Process-wide fork/exec guard shared by `swd` and its extracted in-process host crates.
//!
//! A child forked before its `exec` briefly inherits open file descriptors, which can keep
//! a dropped listening socket answering in concurrent tests (`listen::tests`). Holding
//! [`FORKS`] across `Command::spawn` / `Command::output` under tests serialises forks
//! against listener teardown across crate boundaries.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

#[cfg(any(test, feature = "test-forks"))]
use std::sync::{Mutex, PoisonError};

/// Process-wide fork mutex active under `test` or `feature = "test-forks"`.
#[cfg(any(test, feature = "test-forks"))]
pub static FORKS: Mutex<()> = Mutex::new(());

/// Spawns `command` while holding [`FORKS`] under test builds.
pub fn spawn_tokio(
    command: &mut tokio::process::Command,
) -> std::io::Result<tokio::process::Child> {
    #[cfg(any(test, feature = "test-forks"))]
    let _forks = FORKS.lock().unwrap_or_else(PoisonError::into_inner);
    command.spawn()
}

/// Runs `command` synchronously while holding [`FORKS`] under test builds.
pub fn output_std(command: &mut std::process::Command) -> std::io::Result<std::process::Output> {
    #[cfg(any(test, feature = "test-forks"))]
    let _forks = FORKS.lock().unwrap_or_else(PoisonError::into_inner);
    command.output()
}
