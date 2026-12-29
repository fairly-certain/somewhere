//! Shared core for the Rust `somewhere` / `sw` multicall CLI.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

pub mod assets;
pub mod config;
pub mod context;
pub mod daemon;
pub mod error;
pub mod fs;
pub mod names_gen;
pub mod output;
pub mod process;
pub mod registry;
pub mod role;
pub mod shorthand;
pub mod skills_gen;
pub mod table;
pub mod usage;
pub mod version;

pub use crate::error::{
    CliError, EXIT_ERR, EXIT_INTERACTION_REQUIRED, EXIT_OK, EXIT_OPERATION_CANCELLED,
};
pub use crate::output::Format;
pub use crate::role::Role;
pub use crate::version::VersionInfo;
