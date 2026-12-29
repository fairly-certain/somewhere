//! Embedded Agent Skills inventory, installation, and safe targeted uninstallation.

use std::path::Path;

use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::fs::write_atomic;

pub(crate) const HARNESS_DIRS: &[&str] = &[
    ".claude/skills",
    ".codex/skills",
    ".cursor/skills",
    ".config/opencode/skills",
    ".pi/agent/skills",
];

/// Canonical embedded Somewhere skill names (matches `clients/cli/pkg/assets/skills/`).
pub(crate) const MANAGED_SKILLS: &[&str] = &[
    "sw-accounts",
    "sw-agent",
    "sw-claims",
    "sw-compute",
    "sw-daemon",
    "sw-ingress",
    "sw-machines",
    "sw-mobile",
    "sw-secrets",
    "sw-vpn",
    "sw-work",
    "sw-workspace",
];

const EMBEDDED_SKILL_FILES: &[(&str, &str)] = &[
    (
        "sw-accounts",
        include_str!("../../cli/pkg/assets/skills/sw-accounts/SKILL.md"),
    ),
    (
        "sw-agent",
        include_str!("../../cli/pkg/assets/skills/sw-agent/SKILL.md"),
    ),
    (
        "sw-claims",
        include_str!("../../cli/pkg/assets/skills/sw-claims/SKILL.md"),
    ),
    (
        "sw-compute",
        include_str!("../../cli/pkg/assets/skills/sw-compute/SKILL.md"),
    ),
    (
        "sw-daemon",
        include_str!("../../cli/pkg/assets/skills/sw-daemon/SKILL.md"),
    ),
    (
        "sw-ingress",
        include_str!("../../cli/pkg/assets/skills/sw-ingress/SKILL.md"),
    ),
    (
        "sw-machines",
        include_str!("../../cli/pkg/assets/skills/sw-machines/SKILL.md"),
    ),
    (
        "sw-mobile",
        include_str!("../../cli/pkg/assets/skills/sw-mobile/SKILL.md"),
    ),
    (
        "sw-secrets",
        include_str!("../../cli/pkg/assets/skills/sw-secrets/SKILL.md"),
    ),
    (
        "sw-vpn",
        include_str!("../../cli/pkg/assets/skills/sw-vpn/SKILL.md"),
    ),
    (
        "sw-work",
        include_str!("../../cli/pkg/assets/skills/sw-work/SKILL.md"),
    ),
    (
        "sw-workspace",
        include_str!("../../cli/pkg/assets/skills/sw-workspace/SKILL.md"),
    ),
];

/// Installs managed Somewhere skills (from `source_dir` if provided, otherwise embedded
/// `SKILL.md` files) into `<home>/.agents/skills/<name>` and symlinks into existing harness dirs.
pub(crate) fn install_managed_skills(home: &Path, source_dir: Option<&Path>) -> CliResult<usize> {
    let base = home.join(".agents").join("skills");
    let mut linked = 0usize;
    for &(name, embedded_md) in EMBEDDED_SKILL_FILES {
        let target = base.join(name);
        let bytes = if let Some(src) = source_dir {
            let src_md = src.join(name).join("SKILL.md");
            if src_md.is_file() {
                std::fs::read(&src_md).map_err(|e| {
                    CliError::new(
                        "SW_SKILLS_INSTALL_FAILED",
                        format!("read {}: {e}", src_md.display()),
                    )
                })?
            } else {
                embedded_md.as_bytes().to_vec()
            }
        } else {
            embedded_md.as_bytes().to_vec()
        };
        write_atomic(&target.join("SKILL.md"), &bytes, 0o644, 0o755)?;
        #[cfg(unix)]
        for rel in HARNESS_DIRS {
            let parent = home.join(rel);
            if !parent.is_dir() {
                continue;
            }
            let link_path = parent.join(name);
            if link_path.symlink_metadata().is_err() {
                std::os::unix::fs::symlink(&target, &link_path).map_err(|e| {
                    CliError::new(
                        "SW_SKILLS_INSTALL_FAILED",
                        format!(
                            "symlink {} -> {}: {e}",
                            link_path.display(),
                            target.display()
                        ),
                    )
                })?;
                linked += 1;
            }
        }
    }
    Ok(linked)
}

/// Removes ONLY managed Somewhere skill symlinks (whose name is in [`MANAGED_SKILLS`] and whose
/// exact target equals `<home>/.agents/skills/<name>`). Optionally removes the managed base dirs.
pub(crate) fn remove_managed_skills(home: &Path, remove_base_dirs: bool) -> CliResult<usize> {
    let base = home.join(".agents").join("skills");
    let mut removed = 0usize;
    for rel in HARNESS_DIRS {
        let parent = home.join(rel);
        if !parent.is_dir() {
            continue;
        }
        for name in MANAGED_SKILLS {
            let link_path = parent.join(name);
            let Ok(meta) = std::fs::symlink_metadata(&link_path) else {
                continue;
            };
            if !meta.file_type().is_symlink() {
                continue;
            }
            let target = std::fs::read_link(&link_path).map_err(|e| {
                CliError::new(
                    "SW_SKILLS_UNINSTALL_FAILED",
                    format!("readlink {}: {e}", link_path.display()),
                )
            })?;
            let expected = base.join(name);
            if target == expected {
                std::fs::remove_file(&link_path).map_err(|e| {
                    CliError::new(
                        "SW_SKILLS_UNINSTALL_FAILED",
                        format!("remove {}: {e}", link_path.display()),
                    )
                })?;
                removed += 1;
            }
        }
    }
    if remove_base_dirs {
        for name in MANAGED_SKILLS {
            let dir = base.join(name);
            if dir.is_dir() {
                std::fs::remove_dir_all(&dir).map_err(|e| {
                    CliError::new(
                        "SW_SKILLS_UNINSTALL_FAILED",
                        format!("remove {}: {e}", dir.display()),
                    )
                })?;
                removed += 1;
            }
        }
    }
    Ok(removed)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn skills_uninstall_spares_unrelated_symlinks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path();
        let claude_skills = home.join(".claude/skills");
        std::fs::create_dir_all(&claude_skills).expect("mkdir claude");

        let linked = install_managed_skills(home, None).expect("install");
        assert_eq!(linked, MANAGED_SKILLS.len());

        let custom_dir = home.join(".agents/skills/my-custom-skill");
        std::fs::create_dir_all(&custom_dir).expect("mkdir custom");
        let custom_link = claude_skills.join("my-custom-skill");
        std::os::unix::fs::symlink(&custom_dir, &custom_link).expect("symlink custom");

        let ext_dir = home.join("external-sw-claims");
        std::fs::create_dir_all(&ext_dir).expect("mkdir ext");
        let managed_override = claude_skills.join("sw-claims");
        std::fs::remove_file(&managed_override).expect("remove original");
        std::os::unix::fs::symlink(&ext_dir, &managed_override).expect("symlink override");

        let removed = remove_managed_skills(home, false).expect("uninstall");
        assert_eq!(removed, MANAGED_SKILLS.len() - 1);
        assert!(custom_link.symlink_metadata().is_ok(), "custom link spared");
        assert!(
            managed_override.symlink_metadata().is_ok(),
            "user override spared"
        );
        assert!(
            claude_skills.join("sw-daemon").symlink_metadata().is_err(),
            "managed link removed"
        );
    }
}
