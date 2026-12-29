//! Ubuntu 24.04 package prerequisite checks and APT transaction safety analyzer
//! (`runtime/internal/hostprereq` and `clients/cli/pkg/assets/host/prerequisites-linux.sh`).

use std::collections::BTreeSet;
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::process::{CommandRunner, CommandSpec};

/// Required Ubuntu 24.04 userspace packages for Firecracker host runtime.
pub const REQUIRED_PACKAGES: &[&str] = &[
    "ca-certificates",
    "dnsmasq-base",
    "e2fsprogs",
    "git",
    "iproute2",
    "iptables",
    "kmod",
    "nftables",
    "openssh-client",
    "procps",
    "udev",
    "util-linux",
    "zfsutils-linux",
];

/// Protected package prefixes that automatic preparation refuses to install or alter.
pub const PROTECTED_PREFIXES: &[&str] = &[
    "linux-",
    "dkms",
    "zfs-dkms",
    "systemd",
    "qemu",
    "docker",
    "containerd",
    "network-manager",
];

/// Outcome of a prerequisite check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrereqResult {
    pub ready: bool,
    pub detail: String,
    #[serde(default)]
    pub installed: Vec<String>,
    #[serde(default)]
    pub missing: Vec<String>,
}

/// Verified APT new-package plan produced by [`analyze_apt_simulation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AptPlan {
    pub selected: Vec<String>,
    pub configured: Vec<String>,
}

/// Checks `/etc/os-release` content for Ubuntu 24.04.
pub fn is_ubuntu_2404(os_release: &str) -> bool {
    let mut is_ubuntu = false;
    let mut is_2404 = false;
    for raw in os_release.lines() {
        let line = raw.trim();
        if line == "ID=ubuntu" {
            is_ubuntu = true;
        }
        if line == "VERSION_ID=\"24.04\"" || line == "VERSION_ID=24.04" {
            is_2404 = true;
        }
    }
    is_ubuntu && is_2404
}

/// Checks required packages using `dpkg-query` through `runner`.
pub fn check_packages(runner: &dyn CommandRunner) -> PrereqResult {
    let mut installed = Vec::new();
    let mut missing = Vec::new();
    let mut detail_lines = Vec::new();
    for pkg in REQUIRED_PACKAGES {
        let spec = CommandSpec::new("dpkg-query")
            .args(["-W", "-f=${db:Status-Status}\t${Version}\n", pkg])
            .env("LC_ALL", "C");
        match runner.run(&spec) {
            Ok(out) if out.success => {
                let text = String::from_utf8_lossy(&out.stdout);
                if let Some(ver) = text.trim().strip_prefix("installed\t") {
                    installed.push((*pkg).to_owned());
                    detail_lines.push(format!("Installed {pkg} {ver}"));
                } else {
                    missing.push((*pkg).to_owned());
                    detail_lines.push(format!("Missing {pkg}"));
                }
            }
            Ok(_) | Err(_) => {
                missing.push((*pkg).to_owned());
                detail_lines.push(format!("Missing {pkg}"));
            }
        }
    }
    let ready = missing.is_empty();
    if ready {
        detail_lines.push("Package prerequisites ready. No package changes are needed.".to_owned());
    } else {
        detail_lines.push(
            "Package prerequisites missing. Review host runtime prerequisites before applying."
                .to_owned(),
        );
    }
    PrereqResult {
        ready,
        detail: detail_lines.join("\n"),
        installed,
        missing,
    }
}

/// Analyzes `apt-get --simulate install` output, refusing removals, upgrades,
/// downgrades, protected packages, changes to already-installed packages, and
/// configuring packages outside the reviewed new-package selection.
pub fn analyze_apt_simulation(
    simulation: &str,
    already_installed: &BTreeSet<String>,
) -> CoreResult<AptPlan> {
    static INST_RE: OnceLock<Regex> = OnceLock::new();
    static CONF_RE: OnceLock<Regex> = OnceLock::new();
    let inst_re = INST_RE.get_or_init(|| {
        Regex::new(r"^Inst\s+([a-z0-9][a-z0-9.+:-]*)\s+\(([0-9][A-Za-z0-9.+:~_-]*)\s")
            .unwrap_or_else(|err| unreachable!("static regex: {err}"))
    });
    let conf_re = CONF_RE.get_or_init(|| {
        Regex::new(r"^Conf\s+([a-z0-9][a-z0-9.+:-]*)\s+\(([0-9][A-Za-z0-9.+:~_-]*)\s")
            .unwrap_or_else(|err| unreachable!("static regex: {err}"))
    });

    let mut selected = BTreeSet::new();
    let mut configured = BTreeSet::new();

    for raw in simulation.lines() {
        let line = raw.trim();
        if line.starts_with("Remv ") || line.starts_with("Purg ") {
            return Err(CoreError::invalid(
                "SW_APT_REMOVAL_REFUSED",
                "refusing an APT transaction that removes packages",
            ));
        }
        if line.starts_with("Inst ") {
            let Some(caps) = inst_re.captures(line) else {
                return Err(CoreError::invalid(
                    "SW_APT_ACTION_REFUSED",
                    format!(
                        "refusing an upgrade, downgrade or unrecognised APT install action: {line}"
                    ),
                ));
            };
            let name = caps.get(1).map_or("", |m| m.as_str());
            let version = caps.get(2).map_or("", |m| m.as_str());
            if PROTECTED_PREFIXES.iter().any(|p| name.starts_with(p)) {
                return Err(CoreError::invalid(
                    "SW_APT_PROTECTED_PACKAGE",
                    format!("APT requires protected package {name}; review that change separately"),
                ));
            }
            if already_installed.contains(name) {
                return Err(CoreError::invalid(
                    "SW_APT_EXISTING_PACKAGE",
                    format!("refusing to change existing package {name}"),
                ));
            }
            selected.insert(format!("{name}={version}"));
        } else if line.starts_with("Conf ") {
            let Some(caps) = conf_re.captures(line) else {
                return Err(CoreError::invalid(
                    "SW_APT_ACTION_REFUSED",
                    format!("refusing an unrecognised APT configuration action: {line}"),
                ));
            };
            let name = caps.get(1).map_or("", |m| m.as_str());
            let version = caps.get(2).map_or("", |m| m.as_str());
            configured.insert(format!("{name}={version}"));
        }
    }

    if let Some(extra) = configured.difference(&selected).next() {
        return Err(CoreError::invalid(
            "SW_APT_EXTRA_CONFIGURE",
            format!(
                "refusing to configure package outside the reviewed new-package selection: {extra}"
            ),
        ));
    }
    if selected.is_empty() {
        return Err(CoreError::invalid(
            "SW_APT_EMPTY_PLAN",
            "APT selected no new packages despite missing prerequisites",
        ));
    }
    Ok(AptPlan {
        selected: selected.into_iter().collect(),
        configured: configured.into_iter().collect(),
    })
}
