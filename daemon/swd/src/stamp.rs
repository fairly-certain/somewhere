//! The build stamp (rust-r2.md, "forged"): `make` passes the `dev-<time>-<commit>` stamp
//! from `cli/scripts/build-version.sh` and the commit at compile time, and `--version`
//! prints the JSON the installer reads.

use serde_json::{Value, json};

/// The stamp `make` passed, `dev` for a plain `cargo build`.
pub const VERSION: &str = match option_env!("SOMEWHERE_VERSION") {
    Some(version) => version,
    None => "dev",
};

/// The short commit `make` passed.
pub const COMMIT: &str = match option_env!("SOMEWHERE_COMMIT") {
    Some(commit) => commit,
    None => "unknown",
};

/// When `make` built it.
pub const BUILD_DATE: &str = match option_env!("SOMEWHERE_BUILD_DATE") {
    Some(date) => date,
    None => "",
};

/// The build as the daemon View and the lifetime name it: `swd <version> <commit>`.
pub fn build() -> String {
    format!("swd {VERSION} {COMMIT}")
}

/// `--version`'s JSON: the Go daemon's members, product included, which `sw daemon install`
/// requires to be `somewhere`, with the Rust toolchain in place of Go's.
pub fn version(command: &str, activation: &str) -> Value {
    json!({
        "product": "somewhere",
        "command": command,
        "version": VERSION,
        "commit": COMMIT,
        "build_date": BUILD_DATE,
        "implementation": "rust",
        "os": goos(std::env::consts::OS),
        "arch": goarch(std::env::consts::ARCH),
        "activation": activation,
    })
}

/// A Rust target OS in Go's spelling, `GOOS`: what `sw daemon install` compares the
/// offered build with and the contract's `platforms` name. Rust's `macos` is Go's `darwin`;
/// an OS neither spells differently keeps its name, so the installer refuses it by name.
pub fn goos(os: &str) -> &str {
    match os {
        "macos" => "darwin",
        other => other,
    }
}

/// A Rust target architecture in Go's spelling, `GOARCH`.
pub fn goarch(arch: &str) -> &str {
    match arch {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every target `forged` ships for, by Rust's names, as the installer's `GOOS/GOARCH`.
    #[test]
    fn every_shipped_target_is_named_as_the_installer_names_it() {
        for (os, arch, platform) in [
            ("linux", "x86_64", "linux/amd64"),
            ("linux", "aarch64", "linux/arm64"),
            ("macos", "x86_64", "darwin/amd64"),
            ("macos", "aarch64", "darwin/arm64"),
        ] {
            assert_eq!(format!("{}/{}", goos(os), goarch(arch)), platform);
        }
    }

    #[test]
    fn this_builds_version_names_its_platform_as_go_does() {
        let version = version("swd", "none");
        let want_os = if cfg!(target_os = "macos") {
            "darwin"
        } else if cfg!(target_os = "linux") {
            "linux"
        } else {
            std::env::consts::OS
        };
        assert_eq!(version["os"], want_os);
        assert!(
            ["amd64", "arm64"].contains(&version["arch"].as_str().unwrap_or_default()),
            "{version}"
        );
        assert_eq!(version["product"], "somewhere");
    }
}
