//! Filesystem type lookup for store paths (e.g. `ext4`, `tmpfs`, `apfs`).

use std::path::Path;

/// Returns the filesystem type holding `path` (e.g. `ext4`, `tmpfs`, `ramfs`, `apfs`),
/// or an empty string when unavailable or when `path` does not exist.
pub fn filesystem_of(path: &Path) -> String {
    #[cfg(target_os = "linux")]
    {
        filesystem_of_linux(path)
    }
    #[cfg(target_os = "macos")]
    {
        filesystem_of_macos(path)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = path;
        String::new()
    }
}

#[cfg(target_os = "linux")]
fn filesystem_of_linux(path: &Path) -> String {
    let Ok(canonical) = std::fs::canonicalize(path) else {
        return String::new();
    };
    let Ok(mountinfo) = std::fs::read_to_string("/proc/self/mountinfo") else {
        return String::new();
    };
    mountinfo_fs_type(&canonical, &mountinfo)
}

#[cfg(any(target_os = "linux", test))]
fn mountinfo_fs_type(canonical: &Path, mountinfo: &str) -> String {
    let mut best_len = 0usize;
    let mut best_fs = String::new();
    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let mut left_fields = left.split_whitespace();
        let Some(raw_mount) = left_fields.nth(4) else {
            continue;
        };
        let Some(raw_fs) = right.split_whitespace().next() else {
            continue;
        };
        let mount = unescape_mount_path(raw_mount);
        let mount_path = Path::new(&mount);
        if canonical.starts_with(mount_path) {
            let len = mount.len();
            if len >= best_len {
                best_len = len;
                best_fs = normalize_linux_fs(raw_fs).to_owned();
            }
        }
    }
    best_fs
}

#[cfg(any(target_os = "linux", test))]
fn normalize_linux_fs(fs: &str) -> &str {
    if fs == "fuse" || fs.starts_with("fuse.") {
        "fuse"
    } else {
        fs
    }
}

#[cfg(any(target_os = "linux", test))]
fn unescape_mount_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && let Ok(text) = std::str::from_utf8(&bytes[i + 1..i + 4])
            && let Ok(val) = u8::from_str_radix(text, 8)
        {
            out.push(val);
            i += 4;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(target_os = "macos")]
fn filesystem_of_macos(path: &Path) -> String {
    if !path.exists() {
        return String::new();
    }
    let Ok(canonical) = std::fs::canonicalize(path) else {
        return String::new();
    };
    let Ok(output) =
        sw_tools_core::process::run_stdout(&sw_tools_core::process::CommandSpec::new("mount"))
    else {
        return String::new();
    };
    // Lines have the form: `/dev/disk3s1 on /System/Volumes/Data (apfs, local, ...)`
    let mut best_len = 0usize;
    let mut best_fs = String::new();
    for line in output.lines() {
        let Some((_, rest)) = line.split_once(" on ") else {
            continue;
        };
        let Some((mount_str, meta)) = rest.rsplit_once(" (") else {
            continue;
        };
        let mount_path = Path::new(mount_str);
        if canonical.starts_with(mount_path) && mount_str.len() >= best_len {
            best_len = mount_str.len();
            if let Some(fstype) = meta.split([',', ')']).next() {
                best_fs = fstype.trim().to_owned();
            }
        }
    }
    best_fs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mountinfo_picks_longest_matching_mount() {
        let info = "\
1 0 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
2 1 0:2 / /tmp rw,nosuid - tmpfs tmpfs rw
3 1 0:3 / /space\\040dir rw - xfs /dev/sdb1 rw
";
        assert_eq!(mountinfo_fs_type(Path::new("/home/u/a"), info), "ext4");
        assert_eq!(mountinfo_fs_type(Path::new("/tmp/foo"), info), "tmpfs");
        assert_eq!(mountinfo_fs_type(Path::new("/space dir/x"), info), "xfs");
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn filesystem_of_tempdir_is_nonempty_and_absent_is_empty() {
        let dir = tempfile::tempdir().expect("tempdir");
        let got = filesystem_of(dir.path());
        assert!(!got.is_empty(), "filesystem_of returned empty");
        assert_eq!(filesystem_of(&dir.path().join("absent")), "");
    }
}
