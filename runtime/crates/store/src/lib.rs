//! Runtime-free schema-72 SQLite registry store for `sw-machined`.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests use host clock, temp files, and subprocesses directly"
    )
)]

pub mod artifacts;
pub mod base;
pub mod base_verify;
pub mod captures;
pub mod cleanup;
pub mod db;
pub mod error;
pub mod generations;
pub mod lifecycle;
pub mod machines;
pub mod network;
pub mod observations;
pub mod public_base;
pub mod retirement_guards;
pub mod storage;

pub use db::{READER_POOL_SIZE, REGISTRY_SCHEMA_SQL, REGISTRY_SCHEMA_VERSION, RegistryStore};
pub use error::{StoreError, StoreResult, is_hex_id, is_sha256_hex};
pub use generations::{DiskGenerationMemberRow, GenerationCloneMemberRow};
pub use lifecycle::{
    LAUNCH_HISTORY_PAGE_ITEMS, LaunchBindings, LaunchHistoryCursor, decode_launch_history_cursor,
    encode_launch_history_cursor,
};
pub use machines::{MAX_VSOCK_CID, MachineInputs, derive_machine_mac};
pub use observations::MachineObservationRows;
pub use public_base::PublicBaseBuildFileRow;
pub use retirement_guards::{
    GenerationConsumer, check_generation_retirement_references, generation_consumers,
    install_generation_retirement_guards,
};
pub use storage::LayoutMemberRow;
