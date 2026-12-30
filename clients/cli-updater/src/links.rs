//! Atomic symlink flipping and rollback snapshot management.

use std::fs;
use std::io::{self, Read as _, Write};
use std::path::{Path, PathBuf};

use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::fs::ensure_dir;

use crate::layout::{bin_path, current_link, install_root, previous_link};
pub use crate::links_trust::{
    is_managed_bin_link, is_managed_swd_link, managed_name, managed_release_dir,
    optional_trusted_link, shadowed_sw_on_path, split_release_dir_version, trusted_link,
    verify_executable_regular_file, version_from_target,
};
use crate::manifest::ReleaseManifest;

/// Host companion symlinks managed under `~/.local/bin/`.
pub const COMPANION_BINS: &[&str] = &[
    "sw-netd",
    "sw-vpnd",
    "sw-broker",
    "sw-conform",
    "sw-machined",
];

/// Snapshot of symlink targets taken before flipping links so rollback restores exact state.
#[derive(Debug, Clone, Default)]
pub struct LinkSnapshot {
    /// Whether `current` existed before activation.
    pub had_current: bool,
    /// Previous `current` target.
    pub prev_current_target: PathBuf,
    /// Whether `previous` existed before activation.
    pub had_previous: bool,
    /// Previous `previous` target.
    pub prev_previous_target: PathBuf,
    /// Whether `~/.local/bin/somewhere` existed before activation.
    pub had_somewhere: bool,
    /// Previous `~/.local/bin/somewhere` target.
    pub prev_somewhere_target: PathBuf,
    /// Whether `~/.local/bin/swd` existed before activation.
    pub had_swd: bool,
    /// Previous `~/.local/bin/swd` target.
    pub prev_swd_target: PathBuf,
    /// Whether this activation modified `~/.local/bin/swd`.
    pub changed_swd: bool,
    /// Companion symlinks modified by this activation.
    pub companion_snapshot: Vec<CompanionBackup>,
}

/// Backup entry for one companion symlink.
#[derive(Debug, Clone)]
pub struct CompanionBackup {
    /// Link path under `~/.local/bin/`.
    pub link: PathBuf,
    /// Whether the link existed before activation.
    pub existed: bool,
    /// Previous target if `existed`.
    pub old_target: PathBuf,
    /// New target written during activation.
    pub new_target: PathBuf,
}

/// Outcome of flipping links for a release activation.
#[derive(Debug, Clone)]
pub struct ActivatedLinks {
    /// Previous release dir or target recorded in `previous`.
    pub previous_target: String,
    /// Whether `~/.local/bin/swd` was linked.
    pub daemon_applied: bool,
    /// Backup snapshot for rollback.
    pub snapshot: LinkSnapshot,
}

/// Request parameters for [`activate_release`].
#[derive(Debug)]
pub struct ActivateRequest<'a> {
    /// Home directory owning `~/.local/share/somewhere` and `~/.local/bin`.
    pub home: &'a Path,
    /// Host platform (`linux-amd64`, `darwin-arm64`, etc.).
    pub platform: &'a str,
    /// Immutable staged release directory.
    pub release_dir: &'a Path,
    /// Verified manifest for `release_dir`.
    pub manifest: &'a ReleaseManifest,
    /// Whether `--apply-daemon` was requested.
    pub apply_daemon: bool,
    /// Whether a managed daemon is already present.
    pub daemon_managed: bool,
    /// `PATH` string for `sw` shadow detection.
    pub path_env: &'a str,
}

/// Points `link` at `target` atomically via symlink-in-same-dir + rename.
#[cfg(unix)]
pub fn atomic_symlink(target: &Path, link: &Path) -> CliResult<()> {
    let parent = link.parent().unwrap_or_else(|| Path::new("."));
    ensure_dir(parent, 0o755)?;
    let tmp = tempfile::Builder::new()
        .prefix(".sw-link-")
        .tempfile_in(parent)
        .map_err(|e| {
            CliError::new(
                "SW_UPDATE_ACTIVATE_FAILED",
                "cannot reserve staged link path",
            )
            .with_cause(e)
        })?;
    let tmp_path = tmp.into_temp_path();
    let temp = tmp_path.to_path_buf();
    tmp_path.close().map_err(|e| {
        CliError::new(
            "SW_UPDATE_ACTIVATE_FAILED",
            "cannot prepare staged link path",
        )
        .with_cause(e)
    })?;
    std::os::unix::fs::symlink(target, &temp).map_err(|e| {
        CliError::new("SW_UPDATE_ACTIVATE_FAILED", "cannot stage active link").with_cause(e)
    })?;
    if let Err(e) = rustix::fs::renameat(rustix::fs::CWD, &temp, rustix::fs::CWD, link) {
        let _ = fs::remove_file(&temp);
        return Err(
            CliError::new("SW_UPDATE_ACTIVATE_FAILED", "cannot switch active link")
                .with_cause(io::Error::from_raw_os_error(e.raw_os_error())),
        );
    }
    Ok(())
}

/// Restores `link` to its prior state, refusing to remove an unexpectedly modified link.
pub fn restore_link(
    link: &Path,
    installed_target: &Path,
    old_target: &Path,
    existed: bool,
) -> CliResult<()> {
    if existed {
        return atomic_symlink(old_target, link);
    }
    let current = fs::read_link(link).map_err(|e| {
        CliError::new("SW_UPDATE_ACTIVATE_FAILED", "cannot inspect rollback link").with_cause(e)
    })?;
    if current != installed_target {
        return Err(CliError::new(
            "SW_UPDATE_COLLISION",
            "refusing to remove an unexpectedly changed rollback link",
        ));
    }
    fs::remove_file(link).map_err(|e| {
        CliError::new("SW_UPDATE_ACTIVATE_FAILED", "cannot restore rollback link").with_cause(e)
    })
}

/// Validates existing managed links before flipping any symlink.
pub fn preflight_links(home: &Path, platform: &str, apply_daemon: bool) -> CliResult<LinkSnapshot> {
    let root = install_root(home);
    let mut snap = LinkSnapshot::default();
    if let Some(target) = optional_trusted_link(&current_link(&root), &root, platform)? {
        snap.had_current = true;
        snap.prev_current_target = target;
    }
    if let Some(target) = optional_trusted_link(&previous_link(&root), &root, platform)? {
        snap.had_previous = true;
        snap.prev_previous_target = target;
    }
    let active = bin_path(home, "somewhere");
    if let (Some(_), true) = is_managed_bin_link(&active, &root)? {
        let verified = trusted_link(&active, &root, platform)?;
        snap.had_somewhere = true;
        snap.prev_somewhere_target = verified;
    }
    match is_managed_swd_link(&bin_path(home, "swd"), &root) {
        Ok((Some(t), true)) => {
            snap.had_swd = true;
            snap.prev_swd_target = t;
        }
        Ok(_) => {}
        Err(e) if apply_daemon => return Err(e),
        Err(_) => {}
    }
    Ok(snap)
}

fn files_have_identical_bytes(a: &Path, b: &Path) -> io::Result<bool> {
    let mut fa = fs::File::open(a)?;
    let mut fb = fs::File::open(b)?;
    let mut buf_a = [0u8; 64 * 1024];
    let mut buf_b = [0u8; 64 * 1024];
    loop {
        let n_a = read_full_or_eof(&mut fa, &mut buf_a)?;
        let n_b = read_full_or_eof(&mut fb, &mut buf_b)?;
        if n_a != n_b || buf_a[..n_a] != buf_b[..n_b] {
            return Ok(false);
        }
        if n_a == 0 {
            return Ok(true);
        }
    }
}

fn read_full_or_eof(file: &mut fs::File, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

/// Returns `"sw"` only when the release directory ships a distinct regular non-symlink `sw`
/// binary whose bytes differ from `somewhere` (or when `somewhere` does not exist); otherwise
/// returns `"somewhere"` so activation symlinks `~/.local/bin/sw` directly to the signed
/// `somewhere` binary without keeping two separate executables or re-signing it.
pub fn sw_alias_target_name(release_dir: &Path, platform: &str) -> &'static str {
    let dir = release_dir.join(platform);
    let sw_path = dir.join("sw");
    let somewhere_path = dir.join("somewhere");
    let Ok(sw_meta) = fs::symlink_metadata(&sw_path) else {
        return "somewhere";
    };
    if !sw_meta.file_type().is_file() {
        return "somewhere";
    }
    if let Ok(somewhere_meta) = fs::metadata(&somewhere_path)
        && somewhere_meta.is_file()
        && somewhere_meta.len() == sw_meta.len()
        && files_have_identical_bytes(&sw_path, &somewhere_path).unwrap_or(false)
    {
        return "somewhere";
    }
    "sw"
}

/// Flips `previous`, `current`, and `~/.local/bin/*` symlinks atomically without ever
/// clobbering foreign/unmanaged binaries. Emits a stderr notice if another `sw` shadows
/// `~/.local/bin/sw` on `PATH`.
pub fn activate_release(
    req: &ActivateRequest<'_>,
    err: &mut dyn Write,
) -> CliResult<ActivatedLinks> {
    let (home, platform, release_dir, manifest) =
        (req.home, req.platform, req.release_dir, req.manifest);
    let (apply_daemon, daemon_managed, path_env) =
        (req.apply_daemon, req.daemon_managed, req.path_env);
    let root = install_root(home);
    let active = bin_path(home, "somewhere");
    let mut snap = preflight_links(home, platform, apply_daemon)?;

    verify_executable_regular_file(&release_dir.join(platform).join("somewhere"), &active)?;
    ensure_dir(active.parent().unwrap_or_else(|| Path::new(".")), 0o755)?;

    let plat_release = manifest.platforms.get(platform);
    // Fail closed before flipping any link when an unmanaged binary/symlink sits at ~/.local/bin/swd
    // in either --apply-daemon or automatic daemon-managed activation paths.
    let wants_swd = plat_release.is_some_and(|p| p.components.contains_key("swd"))
        && (apply_daemon || daemon_managed);
    if wants_swd && let (Some(t), true) = is_managed_swd_link(&bin_path(home, "swd"), &root)? {
        snap.had_swd = true;
        snap.prev_swd_target = t;
    }

    let new_prev = if snap.had_current && snap.prev_current_target != release_dir {
        Some(snap.prev_current_target.clone())
    } else if !snap.had_current && snap.had_somewhere {
        Some(snap.prev_somewhere_target.clone())
    } else {
        None
    };

    let prev_link = previous_link(&root);
    if let Some(ref prev_target) = new_prev {
        atomic_symlink(prev_target, &prev_link)?;
    }
    let cur_link = current_link(&root);
    if let Err(e) = atomic_symlink(release_dir, &cur_link) {
        if let Some(ref prev_target) = new_prev {
            let _ = restore_link(
                &prev_link,
                prev_target,
                &snap.prev_previous_target,
                snap.had_previous,
            );
        }
        return Err(e);
    }

    let want_somewhere = cur_link.join(platform).join("somewhere");
    if (!snap.had_somewhere || snap.prev_somewhere_target != want_somewhere)
        && let Err(e) = atomic_symlink(&want_somewhere, &active)
    {
        let _ = restore_snapshot(home, platform, &snap, release_dir);
        return Err(e);
    }

    let sw_link = bin_path(home, "sw");
    let sw_name = sw_alias_target_name(release_dir, platform);
    match is_managed_bin_link(&sw_link, &root) {
        Err(_) => {
            let _ = writeln!(
                err,
                "notice: {} already belongs to another tool and was left untouched; add `alias sw=somewhere` to your shell rc if you want the short name.",
                sw_link.display()
            );
        }
        Ok((old_opt, existed)) => {
            let want_sw = cur_link.join(platform).join(sw_name);
            let old = old_opt.unwrap_or_default();
            if !existed || old != want_sw {
                if let Err(e) = atomic_symlink(&want_sw, &sw_link) {
                    let _ = restore_snapshot(home, platform, &snap, release_dir);
                    return Err(e);
                }
                snap.companion_snapshot.push(CompanionBackup {
                    link: sw_link.clone(),
                    existed,
                    old_target: old,
                    new_target: want_sw,
                });
            }
            if let Some(shadow) = shadowed_sw_on_path(path_env, &sw_link, &root) {
                let _ = writeln!(
                    err,
                    "notice: another `sw` executable at {shadow} precedes {} on PATH; add `alias sw=somewhere` to your shell rc to use Somewhere as `sw`.",
                    sw_link.display()
                );
            }
        }
    }

    for bin_name in COMPANION_BINS {
        if !plat_release.is_some_and(|p| p.components.contains_key(*bin_name))
            || !release_dir.join(platform).join(bin_name).is_file()
        {
            continue;
        }
        let link = bin_path(home, bin_name);
        let Ok((old_opt, existed)) = is_managed_bin_link(&link, &root) else {
            continue;
        };
        let want = cur_link.join(platform).join(bin_name);
        let old = old_opt.unwrap_or_default();
        if !existed || old != want {
            if let Err(e) = atomic_symlink(&want, &link) {
                let _ = restore_snapshot(home, platform, &snap, release_dir);
                return Err(e);
            }
            snap.companion_snapshot.push(CompanionBackup {
                link,
                existed,
                old_target: old,
                new_target: want,
            });
        }
    }

    let mut daemon_applied = false;
    if plat_release.is_some_and(|p| p.components.contains_key("swd"))
        && (apply_daemon || daemon_managed)
    {
        let swd_link = bin_path(home, "swd");
        let want_swd = cur_link.join(platform).join("swd");
        if !snap.had_swd || snap.prev_swd_target != want_swd {
            if let Err(e) = atomic_symlink(&want_swd, &swd_link) {
                let _ = restore_snapshot(home, platform, &snap, release_dir);
                return Err(e);
            }
            snap.changed_swd = true;
        }
        daemon_applied = true;
    }

    let previous_target = new_prev
        .or_else(|| {
            snap.had_somewhere
                .then(|| snap.prev_somewhere_target.clone())
        })
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    Ok(ActivatedLinks {
        previous_target,
        daemon_applied,
        snapshot: snap,
    })
}

/// Restores all symlinks captured in `snap`.
pub fn restore_snapshot(
    home: &Path,
    platform: &str,
    snap: &LinkSnapshot,
    staged_release_dir: &Path,
) -> CliResult<()> {
    let root = install_root(home);
    let cur_link = current_link(&root);
    let prev_link = previous_link(&root);
    let mut first_err: Option<CliError> = None;
    let mut record = |res: CliResult<()>| {
        if let Err(e) = res
            && first_err.is_none()
        {
            first_err = Some(e);
        }
    };

    if snap.changed_swd {
        record(restore_link(
            &bin_path(home, "swd"),
            &cur_link.join(platform).join("swd"),
            &snap.prev_swd_target,
            snap.had_swd,
        ));
    }
    for c in snap.companion_snapshot.iter().rev() {
        record(restore_link(
            &c.link,
            &c.new_target,
            &c.old_target,
            c.existed,
        ));
    }
    let want_somewhere = cur_link.join(platform).join("somewhere");
    if !snap.had_somewhere || snap.prev_somewhere_target != want_somewhere {
        record(restore_link(
            &bin_path(home, "somewhere"),
            &want_somewhere,
            &snap.prev_somewhere_target,
            snap.had_somewhere,
        ));
    }
    record(restore_link(
        &cur_link,
        staged_release_dir,
        &snap.prev_current_target,
        snap.had_current,
    ));
    if snap.had_current && snap.prev_current_target != staged_release_dir {
        record(restore_link(
            &prev_link,
            &snap.prev_current_target,
            &snap.prev_previous_target,
            snap.had_previous,
        ));
    } else if !snap.had_current && snap.had_somewhere {
        record(restore_link(
            &prev_link,
            &snap.prev_somewhere_target,
            &snap.prev_previous_target,
            snap.had_previous,
        ));
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}
