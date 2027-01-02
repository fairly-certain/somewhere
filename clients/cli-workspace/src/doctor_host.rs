//! Linux host runtime binary drift diagnostics for `sw doctor`.

#[cfg(any(target_os = "linux", test))]
use std::path::{Path, PathBuf};

#[cfg(any(target_os = "linux", test))]
use crate::doctor::DoctorCheck;

#[cfg(any(target_os = "linux", test))]
fn parse_machined_service_exec(unit_text: &str) -> Option<(PathBuf, Option<String>)> {
    for line in unit_text.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("ExecStart=") else {
            continue;
        };
        let mut tokens = shlex::split(rest)
            .unwrap_or_else(|| rest.split_whitespace().map(str::to_owned).collect());
        let Some(bin) = tokens.drain(..1).next() else {
            continue;
        };
        let bin = bin.trim_start_matches(['-', '@', '+', '!', ':']);
        if bin.is_empty() {
            continue;
        }
        let path = PathBuf::from(bin);
        let digest = path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .filter(|s| s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
            .map(str::to_owned);
        return Some((path, digest));
    }
    None
}

#[cfg(any(target_os = "linux", test))]
fn assess_machined_drift(
    unit_text: Option<&str>,
    service_bin_exists: bool,
    companion_path: Option<&Path>,
    companion_sha256: Option<&str>,
) -> Option<DoctorCheck> {
    let unit_text = unit_text?;
    let (service_bin, service_sha) = parse_machined_service_exec(unit_text)?;
    let install_cmd = format!(
        "sudo SOMEWHERE_ROLE=host {} host runtime install --apply",
        companion_path.map_or_else(|| "sw-machined".to_owned(), |p| p.display().to_string())
    );
    if !service_bin_exists {
        return Some(DoctorCheck {
            subject: "runtime".to_owned(),
            name: "sw-machined".to_owned(),
            level: "warn".to_owned(),
            message: format!(
                "sw-machined.service ExecStart binary is missing: {}",
                service_bin.display()
            ),
            fix: Some(install_cmd),
        });
    }
    let (Some(svc_sha), Some(cli_sha)) = (service_sha.as_deref(), companion_sha256) else {
        return Some(DoctorCheck {
            subject: "runtime".to_owned(),
            name: "sw-machined".to_owned(),
            level: "ok".to_owned(),
            message: format!("installed at {}", service_bin.display()),
            fix: None,
        });
    };
    let svc_short = &svc_sha[..12];
    let cli_short = &cli_sha[..cli_sha.len().min(12)];
    if svc_sha == cli_sha {
        Some(DoctorCheck {
            subject: "runtime".to_owned(),
            name: "sw-machined".to_owned(),
            level: "ok".to_owned(),
            message: format!("sw-machined.service matches installed CLI ({svc_short})"),
            fix: None,
        })
    } else {
        Some(DoctorCheck {
            subject: "runtime".to_owned(),
            name: "sw-machined".to_owned(),
            level: "warn".to_owned(),
            message: format!(
                "sw-machined.service runs {svc_short} but installed sw-machined is {cli_short}"
            ),
            fix: Some(install_cmd),
        })
    }
}

#[cfg(target_os = "linux")]
fn locate_sw_machined_cli() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("sw-machined");
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join("sw-machined");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn sha256_file_hex(path: &Path) -> Option<String> {
    let mut file = std::fs::File::open(path).ok()?;
    crate::fs_sync::sha256_reader_hex(&mut file).ok()
}

/// Compares the root `sw-machined.service` ExecStart binary against the installed CLI binary.
#[cfg(target_os = "linux")]
pub(crate) fn linux_machined_drift_check() -> Option<DoctorCheck> {
    let unit_text = std::fs::read_to_string("/etc/systemd/system/sw-machined.service").ok()?;
    let service_bin_exists =
        parse_machined_service_exec(&unit_text).is_some_and(|(path, _)| path.is_file());
    let companion = locate_sw_machined_cli();
    let companion_sha = companion.as_deref().and_then(sha256_file_hex);
    assess_machined_drift(
        Some(&unit_text),
        service_bin_exists,
        companion.as_deref(),
        companion_sha.as_deref(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn machined_drift_absent_when_service_not_installed() {
        assert!(assess_machined_drift(None, false, None, None).is_none());
    }

    #[test]
    fn machined_drift_ok_when_hashes_match() {
        let sha = "c16bccce499df955130416d4a8c0a43a94b045c53e06358e22f1b487f3197c0a";
        let unit = format!(
            "[Service]\nExecStart=/usr/local/lib/somewhere/runtime/{sha}/sw-machined internal machined\n"
        );
        let check = assess_machined_drift(
            Some(&unit),
            true,
            Some(Path::new("/home/u/.local/bin/sw-machined")),
            Some(sha),
        )
        .expect("check");
        assert_eq!(check.level, "ok");
        assert!(check.message.contains("c16bccce499d"));
        assert!(check.fix.is_none());
    }

    #[test]
    fn machined_drift_warns_with_install_fix_when_stale() {
        let old_sha = "31eabadfae0f101a8c0c20b50eff4f9b18b5d4440112e13ca36088201e175e29";
        let new_sha = "c16bccce499df955130416d4a8c0a43a94b045c53e06358e22f1b487f3197c0a";
        let unit = format!(
            "[Service]\nExecStart=/usr/local/lib/somewhere/runtime/{old_sha}/sw-machined internal machined\n"
        );
        let check = assess_machined_drift(
            Some(&unit),
            true,
            Some(Path::new("/home/u/.local/bin/sw-machined")),
            Some(new_sha),
        )
        .expect("check");
        assert_eq!(check.level, "warn");
        assert!(check.message.contains("31eabadfae0f"));
        assert!(check.message.contains("c16bccce499d"));
        assert_eq!(
            check.fix.as_deref(),
            Some(
                "sudo SOMEWHERE_ROLE=host /home/u/.local/bin/sw-machined host runtime install --apply"
            )
        );
    }

    #[test]
    fn machined_drift_warns_when_service_binary_missing() {
        let old_sha = "31eabadfae0f101a8c0c20b50eff4f9b18b5d4440112e13ca36088201e175e29";
        let unit = format!(
            "[Service]\nExecStart=/usr/local/lib/somewhere/runtime/{old_sha}/sw-machined internal machined\n"
        );
        let check = assess_machined_drift(
            Some(&unit),
            false,
            Some(Path::new("/home/u/.local/bin/sw-machined")),
            Some(old_sha),
        )
        .expect("check");
        assert_eq!(check.level, "warn");
        assert!(check.message.contains("missing"));
        assert!(
            check
                .fix
                .as_deref()
                .unwrap_or("")
                .contains("host runtime install --apply")
        );
    }
}
