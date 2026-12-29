//! Runtime-free shared foundation for `sw-machined`.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests use host clock, temp files, and subprocesses directly"
    )
)]

pub mod client;
pub mod error;
pub mod fs;
pub mod host;
pub mod process;
pub mod protocol;
pub mod security;
pub mod wire;

pub use client::{Client, RequestTrace, TraceHook};
pub use error::{ApiError, CoreError, CoreResult, RuntimeError, parse_runtime_error};
pub use process::{CommandOutput, CommandRunner, CommandSpec, ExecRunner};
pub use protocol::{
    ADMIN_GROUP, DEFAULT_SOCKET, DEFAULT_STATE_DIR, MAX_MESSAGE_SIZE, PROTOCOL_HEADER,
    PROTOCOL_VERSION, REGISTRY_SCHEMA, RELEASE_CAPABILITIES, Status, release_status,
};
