//! Embedded CLI assets (default config, host scripts, provisioning/runtime/skills trees).

include!(concat!(env!("OUT_DIR"), "/embedded_assets.rs"));

/// Embedded default configuration YAML (`default-config.yaml`).
pub const DEFAULT_CONFIG_YAML: &str = include_str!("../../cli/pkg/assets/default-config.yaml");

/// Embedded Linux host prerequisites script.
pub const HOST_PREREQUISITES_LINUX_SH: &[u8] =
    include_bytes!("../../cli/pkg/assets/host/prerequisites-linux.sh");

/// Embedded Linux host runtime installer script.
pub const HOST_INSTALL_RUNTIME_LINUX_SH: &[u8] =
    include_bytes!("../../cli/pkg/assets/host/install-runtime-linux.sh");

/// Embedded official release trust roots JSON.
pub const OFFICIAL_TRUST_ROOTS_JSON: &[u8] =
    include_bytes!("../../cli/pkg/updater/official_trust_roots.json");

/// Embedded guest fanout helper script.
pub const FANOUT_GUEST_SH: &str = include_str!("../../cli/pkg/cli/fanout_guest.sh");

/// Looks up a file by relative path inside an embedded asset table.
pub fn lookup<'a>(table: &'a [(&'a str, &'a [u8])], rel: &str) -> Option<&'a [u8]> {
    let clean = rel.trim_start_matches('/');
    table
        .binary_search_by_key(&clean, |(path, _)| *path)
        .ok()
        .map(|idx| table[idx].1)
}
