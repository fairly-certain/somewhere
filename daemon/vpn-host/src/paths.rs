//! Neutral Somewhere VPN and `sw-netd` state directory and Unix control socket paths.

use std::path::{Path, PathBuf};

/// Neutral Somewhere VPN state directory under `home` (`~/.local/state/somewhere/vpns`).
#[must_use]
pub fn multi_state_dir(home: &Path) -> PathBuf {
    home.join(".local")
        .join("state")
        .join("somewhere")
        .join("vpns")
}

/// Hardened root-owned v2 multi-VPN helper socket path.
#[must_use]
pub fn root_multi_socket() -> PathBuf {
    if cfg!(target_os = "macos") {
        PathBuf::from("/var/run/somewhere/vpnd/control.sock")
    } else {
        PathBuf::from("/run/somewhere/vpnd/control.sock")
    }
}

/// Reports whether the privileged OS service (macOS LaunchDaemon or Linux systemd unit)
/// for `sw-vpnd multi` is installed on this host.
#[must_use]
pub fn is_root_multi_helper_installed() -> bool {
    if cfg!(target_os = "macos") {
        Path::new("/Library/LaunchDaemons/dev.fairlycertain.somewhere.multi-vpn.plist").exists()
    } else {
        Path::new("/etc/systemd/system/sw-vpnd-multi.service").exists()
    }
}

/// Control socket for `sw-vpnd multi`: prefers the root-owned v2 socket whenever present
/// or whenever the root helper service is installed, falling back to the legacy user socket.
#[must_use]
pub fn multi_socket(home: &Path) -> PathBuf {
    let root = root_multi_socket();
    if root.exists() || is_root_multi_helper_installed() {
        return root;
    }
    multi_state_dir(home).join("control.sock")
}

/// Legacy user-mode control socket path (`~/.local/state/somewhere/vpns/control.sock`).
#[must_use]
pub fn legacy_multi_socket(home: &Path) -> PathBuf {
    multi_state_dir(home).join("control.sock")
}

/// Neutral Somewhere `sw-netd` state directory under `home`
/// (`$XDG_STATE_HOME/somewhere/netd` when `home == $HOME`, else `~/.local/state/somewhere/netd`).
#[must_use]
pub fn netd_state_dir(home: &Path) -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_STATE_HOME")
        .filter(|v| !v.is_empty() && v.to_str().is_none_or(|s| !s.trim().is_empty()))
        && std::env::var_os("HOME").is_some_and(|h| Path::new(&h) == home)
    {
        return PathBuf::from(xdg).join("somewhere").join("netd");
    }
    home.join(".local")
        .join("state")
        .join("somewhere")
        .join("netd")
}

/// Hardened root-owned `sw-netd` control socket path.
#[must_use]
pub fn root_netd_socket() -> PathBuf {
    if cfg!(target_os = "macos") {
        PathBuf::from("/var/run/somewhere/netd/control.sock")
    } else {
        PathBuf::from("/run/somewhere/netd/control.sock")
    }
}

/// Reports whether the privileged OS service (macOS LaunchDaemon or Linux systemd unit)
/// for `sw-netd` is installed on this host.
#[must_use]
pub fn is_root_netd_helper_installed() -> bool {
    if cfg!(target_os = "macos") {
        Path::new("/Library/LaunchDaemons/dev.fairlycertain.somewhere.netd.plist").exists()
    } else {
        Path::new("/etc/systemd/system/sw-netd.service").exists()
    }
}

/// User-mode `sw-netd` control socket path (`~/.local/state/somewhere/netd/control.sock`).
#[must_use]
pub fn user_netd_socket(home: &Path) -> PathBuf {
    netd_state_dir(home).join("control.sock")
}

/// Control socket for `sw-netd`: prefers the root-owned socket whenever present
/// or whenever the root helper service is installed, falling back to the user socket.
#[must_use]
pub fn netd_socket(home: &Path) -> PathBuf {
    let root = root_netd_socket();
    if root.exists() || is_root_netd_helper_installed() {
        return root;
    }
    user_netd_socket(home)
}
