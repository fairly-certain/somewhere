//! Release updater, rollback, SSHSIG verification, component receipts, and dev push/reset commands.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

pub mod anti_rollback;
pub mod commands;
pub mod commands_internal;
pub mod components;
pub mod daemon_gate;
pub mod https;
pub mod https_fetch;
pub mod layout;
pub mod layout_stage;
pub mod links;
pub mod links_trust;
pub mod manifest;
pub mod manifest_binary;
mod manifest_bundles;
pub mod manifest_verify;
pub mod release_bundle;
mod release_bundle_hello;
pub mod sshsig;
pub mod suite_catalog;
pub mod suite_catalog_ops;
pub mod transaction;
pub mod transaction_local;
pub mod transaction_ops;
pub mod transaction_rollback;
pub mod transaction_types;
pub mod trust_roots;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_astra;
#[cfg(test)]
mod tests_astra_tx;
#[cfg(test)]
mod tests_flow;

pub use anti_rollback::{
    REASON_ROLLBACK_BLOCKED, RollbackOptions, check_anti_rollback, check_anti_rollback_floor,
    check_legacy_rollback_floor,
};
pub use commands::{
    dev_push_command, dev_reset_command, rollback_command, run_dev_push, run_dev_reset,
    run_rollback, run_update, update_command,
};
pub use commands_internal::{internal_updater_commands, run_internal_updater};
pub use components::{
    ComponentReceipt, ComponentVersionRow, LocalVersionsReport, component_receipts_dir,
    remove_component_receipt, scan_local_versions, scan_local_versions_with_options,
    write_component_receipt,
};
pub use daemon_gate::{
    DEFAULT_GIVE_WAY_WAIT_MS, DEFAULT_HEALTH_GATE_POLL_MS, DaemonRunning, check_idle,
    daemon_healthy, probe_daemon, reconcile_and_give_way, staged_daemon_build,
    wait_for_daemon_health,
};
pub use https::{
    DEFAULT_GITHUB_API, DEFAULT_REPOSITORY, HttpsReleaseSource, Release, UpdateStatus,
};
pub use layout::{
    DEV_OVERRIDE_FILENAME, DevOverride, PENDING_PRIVILEGED_FILENAME, PRIVILEGED_FINALIZE_HINT,
    PendingPrivileged, PendingPrivilegedComponent, RealClock, STAGED_FILENAME, STATE_CURRENT,
    StagedRelease, UPDATE_STATE_FILENAME, UpdateState, UpdateStateError, UpdaterClock,
    UpgradeEvidence, UpgradeReceipt, append_upgrade_evidence, append_upgrade_receipt, bin_path,
    clear_dev_override, current_link, install_root, now_rfc3339, previous_link, read_dev_override,
    read_staged, read_update_state, releases_dir, write_dev_override, write_staged,
    write_update_state,
};
pub use links::{
    ActivateRequest, ActivatedLinks, LinkSnapshot, activate_release, atomic_symlink,
    is_managed_bin_link, is_managed_swd_link, preflight_links, restore_snapshot,
    shadowed_sw_on_path, sw_alias_target_name, version_from_target,
};
pub use manifest::{
    BundleReleaseEntry, CHANNEL_BETA, CHANNEL_CANARY, CHANNEL_LOCAL, CHANNEL_STABLE, ClientRelease,
    ComponentRelease, ComponentSpec, DEV_RELEASE_NAMESPACE, MANIFEST_FILENAME,
    MANIFEST_SCHEMA_VERSION, MANIFEST_SIGNATURE_FILENAME, PLATFORMS, PlatformRelease,
    PromoteOptions, ProtocolRanges, RELEASE_NAMESPACE, RUST_BINARIES, ReleaseManifest,
    VersionRange, WriteManifestOptions, canonicalize_manifest, default_protocols,
    encode_release_manifest, host_components, is_rust_binary, parse_release_manifest,
    supported_host,
};
pub use manifest_verify::{
    archive_component_digest_and_size, component_archive_name, extract_component,
    file_sha256_and_size, promote_release_manifest, sha256_bytes_hex, verify_architecture,
    verify_file_digest, verify_release_binary, verify_release_component,
    verify_release_guest_agent, verify_release_manifest, write_release_manifest,
};
pub use release_bundle::prepare_docker_bundle;
pub use sshsig::{
    ParsedSshSig, generate_ed25519_key, key_fingerprint_sha256, load_or_create_dev_signing_key,
    parse_sshsig, parse_sshsig_any_namespace, sign_sshsig, validate_dev_signer_fingerprint,
};
pub use suite_catalog::{
    PromoteSuiteCatalogOptions, SUITE_CATALOG_NAMESPACE, SUITE_CATALOG_SCHEMA_VERSION,
    SuiteCatalog, SuiteCompatibility, SuiteComponentRelease, VerifiedSuiteCatalog,
    WriteSuiteCatalogOptions, canonicalize_suite_catalog, default_suite_compatibility,
    parse_suite_catalog, promote_suite_catalog, suite_catalog_filename,
    suite_catalog_signature_filename, verify_suite_catalog, write_suite_catalog,
};
pub use transaction::{
    DEFAULT_DRAIN_POLL_MS, DEFAULT_DRAIN_TIMEOUT_MS, DEFAULT_HEALTH_GATE_TIMEOUT_MS,
    DISK_PREFLIGHT_MARGIN_BYTES, InstallOptions, UpdateResult, UpdaterOptions, check_update,
    install_with_options,
};
pub use transaction_local::{install_local, install_staged};
pub use transaction_rollback::{finalize_privileged, rollback};
pub use transaction_types::{
    DaemonLifecycleFn, GiveWayDaemonFn, ProbeDaemonFn, ReconcileSupervisorFn,
};
pub use trust_roots::{
    AllowedSigner, RotationPolicy, TrustRootSigner, TrustRootsConfig, VerifiedManifest,
    VerifyManifestOptions, default_operator_signers_path, embedded_trust_roots,
    parse_allowed_signers, verify_signed_manifest,
};
