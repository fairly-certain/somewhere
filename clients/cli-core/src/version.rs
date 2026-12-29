//! Build identity, Go-compatible OS/arch naming, channel classification, and semver helpers.

use std::cmp::Ordering;
use std::sync::OnceLock;

use regex::Regex;
use semver::Version;
use serde::{Deserialize, Serialize};

/// Canonical product name.
pub const PRODUCT: &str = "somewhere";
/// Canonical primary binary name.
pub const COMMAND: &str = "somewhere";
/// Embedded identity marker inspected offline by the updater when verifying release binaries.
pub const RELEASE_IDENTITY_MARKER: &[u8] = b"\0SW_RELEASE_IDENTITY:v1:somewhere\0";

/// Stable version payload consumed by humans, automation, `smoke_test.py`, and CI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionInfo {
    /// Product identifier (`"somewhere"`).
    pub product: String,
    /// Command name (`"somewhere"` or `"sw"`).
    pub command: String,
    /// Release or dev version string.
    pub version: String,
    /// Short git commit SHA.
    pub commit: String,
    /// UTC build timestamp.
    pub build_date: String,
    /// Runtime/compiler version string (preserves JSON field name `go_version`).
    pub go_version: String,
    /// Go-style OS name (`"linux"`, `"darwin"`, etc.).
    pub os: String,
    /// Go-style architecture name (`"amd64"`, `"arm64"`, etc.).
    pub arch: String,
}

/// Maps Rust `std::env::consts::OS` to Go's `GOOS` convention (`"macos"` -> `"darwin"`).
pub fn go_os() -> &'static str {
    map_go_os(std::env::consts::OS)
}

/// Pure OS mapping helper for tests.
pub fn map_go_os(rust_os: &str) -> &str {
    match rust_os {
        "macos" => "darwin",
        other => other,
    }
}

/// Maps Rust `std::env::consts::ARCH` to Go's `GOARCH` convention (`"x86_64"` -> `"amd64"`,
/// `"aarch64"` -> `"arm64"`).
pub fn go_arch() -> &'static str {
    map_go_arch(std::env::consts::ARCH)
}

/// Pure architecture mapping helper for tests.
pub fn map_go_arch(rust_arch: &str) -> &str {
    match rust_arch {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

/// Returns the compiled binary's [`VersionInfo`].
pub fn current() -> VersionInfo {
    std::hint::black_box(RELEASE_IDENTITY_MARKER.as_ptr());
    let version = option_env!("SOMEWHERE_VERSION").unwrap_or("dev").to_owned();
    let commit = option_env!("SOMEWHERE_COMMIT").unwrap_or("none").to_owned();
    let build_date = option_env!("SOMEWHERE_BUILD_DATE")
        .unwrap_or("unknown")
        .to_owned();
    let toolchain = option_env!("SOMEWHERE_RUSTC_VERSION")
        .unwrap_or("rust")
        .to_owned();
    VersionInfo {
        product: PRODUCT.to_owned(),
        command: COMMAND.to_owned(),
        version,
        commit,
        build_date,
        go_version: toolchain,
        os: go_os().to_owned(),
        arch: go_arch().to_owned(),
    }
}

fn stable_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^v[0-9]+\.[0-9]+\.[0-9]+$").unwrap_or_else(|_| unreachable!()))
}

fn beta_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^v[0-9]+\.[0-9]+\.[0-9]+-beta\.[0-9]+$").unwrap_or_else(|_| unreachable!())
    })
}

fn canary_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^v[0-9]+\.[0-9]+\.[0-9]+-canary\.[0-9A-Za-z.-]+$")
            .unwrap_or_else(|_| unreachable!())
    })
}

fn local_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^dev-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{7,40}$").unwrap_or_else(|_| unreachable!())
    })
}

/// Returns true for canonical `vMAJOR.MINOR.PATCH`.
pub fn is_stable_release(value: &str) -> bool {
    stable_re().is_match(value)
}

/// Returns true for `vMAJOR.MINOR.PATCH-beta.N`.
pub fn is_beta_release(value: &str) -> bool {
    beta_re().is_match(value)
}

/// Returns true for `vMAJOR.MINOR.PATCH-canary.*`.
pub fn is_canary_release(value: &str) -> bool {
    canary_re().is_match(value)
}

/// Returns true for local-build stamps `dev-<UTC>-<hex>`.
pub fn is_local_build(value: &str) -> bool {
    local_re().is_match(value)
}

/// Infers the release channel (`"stable"`, `"beta"`, `"canary"`, `"local"`, or `""`).
pub fn channel_of(value: &str) -> &'static str {
    if is_stable_release(value) {
        "stable"
    } else if is_beta_release(value) {
        "beta"
    } else if is_canary_release(value) {
        "canary"
    } else if is_local_build(value) || value == "dev" {
        "local"
    } else {
        ""
    }
}

/// Compares two `v`-prefixed semver versions, returning `None` if either is non-semver.
pub fn compare_versions(a: &str, b: &str) -> Option<Ordering> {
    let va = Version::parse(a.strip_prefix('v').unwrap_or(a)).ok()?;
    let vb = Version::parse(b.strip_prefix('v').unwrap_or(b)).ok()?;
    Some(va.cmp(&vb))
}

/// Returns the daemon build string `"swd <version> <commit>"`.
pub fn daemon_build(info: &VersionInfo) -> String {
    format!("swd {} {}", info.version, info.commit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_os_arch_and_channels() {
        assert_eq!(map_go_os("macos"), "darwin");
        assert_eq!(map_go_os("linux"), "linux");
        assert_eq!(map_go_arch("x86_64"), "amd64");
        assert_eq!(map_go_arch("aarch64"), "arm64");
        assert_eq!(channel_of("v1.2.3"), "stable");
        assert_eq!(channel_of("v1.2.3-beta.4"), "beta");
        assert_eq!(channel_of("v1.2.3-canary.20261229.1"), "canary");
        assert_eq!(channel_of("dev-20261229T050000Z-abcdef1"), "local");
        assert_eq!(compare_versions("v1.2.3", "v1.2.4"), Some(Ordering::Less));
    }
}
