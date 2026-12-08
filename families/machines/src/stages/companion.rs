//! `Stage::Companion`: resolves the host's versioned guest companion binary, verifies its
//! ELF64 header against the guest architecture, streams it into `~/.local/bin/somewhere`
//! (with a `~/.local/bin/sw` symlink), and verifies `somewhere version -o json`.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::{Map, json};
use sha2::{Digest as _, Sha256};
use sw_compute::{Executor, OperationContext, ProviderError, reason};

use crate::stages::guest_io;
use crate::stages::profile::GuestProfile;
use crate::stages::{LifecycleRequest, Stage, StageReport};

const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;

fn host_platform() -> String {
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    format!("{os}-{arch}")
}

/// Pure-Rust ELF64 architecture check (`\x7fELF`, class=2 (64-bit), little-endian, expected `e_machine`).
pub(crate) fn verify_elf64_arch(bytes: &[u8], arch: &str) -> Result<(), String> {
    if bytes.len() < 20 || &bytes[0..4] != b"\x7fELF" {
        return Err("not an ELF binary".into());
    }
    if bytes[4] != 2 {
        return Err("not a 64-bit ELF binary".into());
    }
    let machine = match bytes[5] {
        1 => u16::from_le_bytes([bytes[18], bytes[19]]),
        2 => u16::from_be_bytes([bytes[18], bytes[19]]),
        _ => return Err("unknown ELF endianness".into()),
    };
    let want = match arch {
        "amd64" | "x86_64" => EM_X86_64,
        "arm64" | "aarch64" => EM_AARCH64,
        other => return Err(format!("unsupported guest arch {other}")),
    };
    if machine != want {
        return Err(format!("ELF machine {machine} does not match {arch}"));
    }
    Ok(())
}

enum CompanionLookup {
    Found { path: PathBuf, version: String },
    NotVersioned,
}

fn active_companion(home: &Path, guest_arch: &str) -> Result<CompanionLookup, String> {
    let active = home.join(".local/bin/somewhere");
    let Ok(target) = std::fs::canonicalize(&active) else {
        return Ok(CompanionLookup::NotVersioned);
    };
    let install_root = home.join(".local/share/somewhere");
    let Some((resolved_root, relative)) = ["releases", "versions"].into_iter().find_map(|layout| {
        let root = std::fs::canonicalize(install_root.join(layout)).ok()?;
        let relative = target.strip_prefix(&root).ok()?;
        Some((root, relative))
    }) else {
        return Ok(CompanionLookup::NotVersioned);
    };
    let parts: Vec<&str> = relative
        .components()
        .filter_map(|c| c.as_os_str().to_str())
        .collect();
    if parts.len() != 3 || parts[1] != host_platform() || parts[2] != "somewhere" {
        return Ok(CompanionLookup::NotVersioned);
    }
    let install_version = parts[0];
    let guest_platform = format!("linux-{guest_arch}");
    let mut source = resolved_root
        .join(install_version)
        .join(&guest_platform)
        .join("somewhere-guest");
    if !source.exists() {
        source = resolved_root
            .join(install_version)
            .join(&guest_platform)
            .join("somewhere");
    }
    let meta = std::fs::symlink_metadata(&source).map_err(|_| {
        format!("active Somewhere version {install_version} has no {guest_platform} companion")
    })?;
    if !meta.file_type().is_file() || meta.permissions().mode() & 0o111 == 0 {
        return Err(format!(
            "active Somewhere guest companion {} must be a managed executable regular file",
            source.display()
        ));
    }
    Ok(CompanionLookup::Found {
        path: source,
        version: install_version.to_owned(),
    })
}

#[derive(Deserialize)]
struct GuestVersion {
    #[serde(default)]
    version: String,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

const COMPANION_MATCH_CHECK_SCRIPT: &str = r#"remote="$1"
sw_link="$2"
want="$3"
if [ -x "$remote" ] && command -v sha256sum >/dev/null 2>&1; then
  got=$(sha256sum "$remote" 2>/dev/null | awk '{print $1}')
  if [ "$got" = "$want" ]; then
    ln -sfn somewhere "$sw_link"
    exec "$remote" version -o json
  fi
fi
exit 3"#;

const COMPANION_INSTALL_AND_VERIFY_SCRIPT: &str = r#"set -eu
remote="$1"
sw_link="$2"
mkdir -p "$(dirname "$remote")"
umask 077
tmp="${remote}.forge-tmp.$$"
cat > "$tmp"
chmod 0755 "$tmp"
mv -f "$tmp" "$remote"
ln -sfn somewhere "$sw_link"
exec "$remote" version -o json"#;

/// Runs `Stage::Companion` against `machine` whose guest platform arch is `guest_arch` (`"amd64"` or `"arm64"`).
pub(crate) async fn run_companion(
    executor: &dyn Executor,
    profile: &GuestProfile,
    op: &OperationContext,
    request: &LifecycleRequest,
    guest_arch: &str,
) -> Result<StageReport, ProviderError> {
    let mut result = Map::new();
    result.insert("machine".into(), json!(request.machine));
    let arch = if guest_arch.is_empty() {
        "amd64"
    } else {
        guest_arch
    };
    let (source, expected_version) = match active_companion(&profile.home_dir, arch) {
        Ok(CompanionLookup::Found { path, version }) => (path, version),
        Ok(CompanionLookup::NotVersioned) => {
            result.insert(
                "companion".into(),
                json!("skipped: host Somewhere is not a versioned installation"),
            );
            return Ok(StageReport {
                stage: Stage::Companion,
                ran: true,
                result,
            });
        }
        Err(why) => {
            return Err(ProviderError::Failed {
                reason: reason::SW_PROVIDER_FAILED,
                message: why,
            });
        }
    };
    let bytes = std::fs::read(&source).map_err(|e| ProviderError::Failed {
        reason: reason::SW_PROVIDER_READ_FAILED,
        message: format!("read companion {}: {e}", source.display()),
    })?;
    verify_elf64_arch(&bytes, arch).map_err(|why| ProviderError::Failed {
        reason: reason::SW_PROVIDER_FAILED,
        message: format!(
            "companion {} failed ELF verification: {why}",
            source.display()
        ),
    })?;
    let bin_dir = format!("{}/.local/bin", profile.guest_home());
    let remote = format!("{bin_dir}/somewhere");
    let sw_link = format!("{bin_dir}/sw");
    let want_digest = sha256_hex(&bytes);
    let match_probe = guest_io::run_raw(
        executor,
        op,
        &request.machine,
        vec![
            "sh".into(),
            "-c".into(),
            COMPANION_MATCH_CHECK_SCRIPT.into(),
            "check-companion".into(),
            remote.clone(),
            sw_link.clone(),
            want_digest,
        ],
        BTreeMap::new(),
        None,
        false,
        SignedDuration::from_secs(15),
    )
    .await?;
    let (verify_stdout, status_word) = if match_probe.status == 0 {
        (match_probe.stdout, "current")
    } else {
        let verify = guest_io::run_checked(
            executor,
            op,
            &request.machine,
            vec![
                "sh".into(),
                "-c".into(),
                COMPANION_INSTALL_AND_VERIFY_SCRIPT.into(),
                "install-companion".into(),
                remote,
                sw_link,
            ],
            BTreeMap::new(),
            Some(bytes),
            false,
            SignedDuration::from_mins(2),
            "install, link, and verify Somewhere companion",
        )
        .await?;
        (verify.stdout, "synced")
    };
    let reported = serde_json::from_slice::<GuestVersion>(&verify_stdout)
        .ok()
        .map(|v| v.version)
        .filter(|v| !v.is_empty())
        .unwrap_or(expected_version);
    result.insert(
        "companion".into(),
        json!(format!("{status_word} {reported}")),
    );
    Ok(StageReport {
        stage: Stage::Companion,
        ran: true,
        result,
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    const RELEASE: &str = "dev-20261130T230609Z-4c9e89a-f6d41d4b1fe8";

    fn write_executable(path: &Path) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, b"fixture").unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn activate(home: &Path, layout: &str) -> PathBuf {
        let release = home
            .join(".local/share/somewhere")
            .join(layout)
            .join(RELEASE);
        let cli = release.join(host_platform()).join("somewhere");
        write_executable(&cli);
        let bin = home.join(".local/bin");
        std::fs::create_dir_all(&bin).unwrap();
        symlink(cli, bin.join("somewhere")).unwrap();
        release
    }

    #[test]
    fn resolves_the_active_release_and_legacy_version_for_the_guest_architecture() {
        let (guest_arch, guest_platform) = if host_platform() == "linux-arm64" {
            ("amd64", "linux-amd64")
        } else {
            ("arm64", "linux-arm64")
        };
        for (layout, name) in [("releases", "somewhere"), ("versions", "somewhere-guest")] {
            let home = tempfile::tempdir().unwrap();
            let release = activate(home.path(), layout);
            let expected = release
                .canonicalize()
                .unwrap()
                .join(guest_platform)
                .join(name);
            write_executable(&expected);

            let companion = active_companion(home.path(), guest_arch).unwrap();
            assert!(matches!(companion, CompanionLookup::Found { path, version }
                if path == expected && version == RELEASE));
        }
    }

    #[test]
    fn rejects_a_symlink_in_place_of_the_managed_guest_executable() {
        let home = tempfile::tempdir().unwrap();
        let release = activate(home.path(), "releases");
        let unmanaged = home.path().join("unmanaged");
        write_executable(&unmanaged);
        let guest = release.join("linux-arm64");
        std::fs::create_dir_all(&guest).unwrap();
        symlink(unmanaged, guest.join("somewhere-guest")).unwrap();

        let result = active_companion(home.path(), "arm64");
        assert!(
            matches!(result, Err(message) if message.contains("managed executable regular file"))
        );
    }
}
