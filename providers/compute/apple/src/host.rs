//! The host an Apple instance runs on: its checks and its memory. The checks never start a
//! guest or change the container service. An absent image blocks creation but never makes an
//! existing machine unusable, so it is its own check.
//!
//! Memory is read the macOS way: the total from `sysctl -n hw.memsize`, and the available
//! from `vm_stat` as its free, inactive and speculative pages, which macOS hands out without
//! swapping, as `free -m`'s available column counts reclaimable memory on Linux.

use sw_compute::{CheckLevel, HostCapacity, HostCheck, HostReport, ProviderError, reason};
use sw_kernel_types::EffectFuture;

use crate::tools::Tools;

/// The checks, in the order they are reported.
pub const CHECKS: &[&str] = &["apple-container", "apple-image"];

/// Actionable guidance shown when a machine uses or appears to use a non-init OCI image.
pub(crate) const INIT_BASE_IMAGE_GUIDANCE: &str = "Apple `container machine` boots PID 1 `/sbin/init` (`systemd`), so bare non-init images like `ubuntu:24.04` exit immediately — build a systemd base image with `sw provider add apple --build-base` (or `guest/images/apple-base/Containerfile.minimal`)";

/// Bare Linux distribution repositories whose stock OCI entrypoint is a shell rather than `/sbin/init`.
const BARE_DISTRO_REPOS: &[&str] = &[
    "ubuntu",
    "debian",
    "alpine",
    "busybox",
    "fedora",
    "archlinux",
    "almalinux",
    "rockylinux",
    "centos",
    "kalilinux",
    "oraclelinux",
    "photon",
    "wolfi",
];

/// Whether `image` names a stock non-init Linux distribution image (such as `ubuntu:24.04` or
/// `docker.io/library/debian:12`) rather than a `local/sw-*` or custom `systemd` machine image.
pub(crate) fn looks_like_bare_distro_image(image: &str) -> bool {
    let trimmed = image.trim().to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.starts_with("local/") {
        return false;
    }
    let without_digest = trimmed.split('@').next().unwrap_or(&trimmed);
    let (repo, tag) = match without_digest.rfind('/') {
        Some(slash) => match without_digest[slash + 1..].split_once(':') {
            Some((name, tag)) => (format!("{}{name}", &without_digest[..=slash]), tag),
            None => (without_digest.to_owned(), ""),
        },
        None => match without_digest.split_once(':') {
            Some((name, tag)) => (name.to_owned(), tag),
            None => (without_digest.to_owned(), ""),
        },
    };
    if tag.contains("systemd")
        || tag.contains("init")
        || repo.contains("systemd")
        || repo.contains("init")
    {
        return false;
    }
    let canonical = repo
        .strip_prefix("docker.io/library/")
        .or_else(|| repo.strip_prefix("docker.io/"))
        .or_else(|| repo.strip_prefix("index.docker.io/library/"))
        .or_else(|| repo.strip_prefix("index.docker.io/"))
        .or_else(|| repo.strip_prefix("mirror.gcr.io/library/"))
        .or_else(|| repo.strip_prefix("public.ecr.aws/docker/library/"))
        .or_else(|| repo.strip_prefix("library/"))
        .unwrap_or(&repo);
    if canonical == "public.ecr.aws/ubuntu/ubuntu" || canonical == "quay.io/fedora/fedora" {
        return true;
    }
    BARE_DISTRO_REPOS.contains(&canonical)
}

/// Whether the final boot diagnostic matches a guest container that exited immediately instead of
/// staying up under PID 1 `/sbin/init`.
pub(crate) fn looks_like_missing_init_boot_failure(last: &str) -> bool {
    let cleaned = last.trim_matches(|c: char| c.is_whitespace() || c.is_ascii_control());
    if cleaned.is_empty()
        || cleaned.ends_with("exit status 1:")
        || cleaned.ends_with("exit status 127:")
    {
        return true;
    }
    let lower = cleaned.to_ascii_lowercase();
    lower.contains("no diagnostics")
        || lower.contains("cannot exec: container is not running")
        || lower.contains("container is not running")
        || lower.contains("init process exited")
        || lower.contains("/sbin/init")
        || lower.contains("exitcode: 127")
        || lower.contains("exit status 127")
        || lower.contains("the machine is stopped after its probe")
}

/// Formats the refusal message after all boot attempts fail, appending actionable `/sbin/init`
/// base-image guidance when the configured image is a bare distro image or the container exited
/// immediately.
pub(crate) fn boot_failure_message(
    name: &str,
    boots: u32,
    last: &str,
    image: Option<&str>,
) -> String {
    let base = format!(
        "{name} did not start after {boots} boots: {last}; inspect `container system logs --last 5m` and host memory pressure"
    );
    let bare_image = image.filter(|img| looks_like_bare_distro_image(img));
    if let Some(img) = bare_image {
        format!(
            "{base}; configured image `{img}` looks like a bare non-init distro image — {INIT_BASE_IMAGE_GUIDANCE}"
        )
    } else if looks_like_missing_init_boot_failure(last) {
        match image {
            Some(img) => format!(
                "{base}; if `{img}` has no `/sbin/init`, note that {INIT_BASE_IMAGE_GUIDANCE}"
            ),
            None => format!("{base}; {INIT_BASE_IMAGE_GUIDANCE}"),
        }
    } else {
        base
    }
}

/// Why the memory readings cannot be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CapacityError {
    #[error("sysctl hw.memsize answered {0:?}")]
    Total(String),
    #[error("vm_stat named no page size")]
    PageSize,
    #[error("vm_stat's {line:?} is not a page count")]
    Count { line: String },
}

/// The page counts `vm_stat` reports that macOS hands out without swapping.
const AVAILABLE: &[&str] = &["Pages free:", "Pages inactive:", "Pages speculative:"];

/// The host's memory from `sysctl -n hw.memsize` and `vm_stat`, with a warning when less
/// than a tenth of it is available.
pub fn capacity(memsize: &str, vm_stat: &str) -> Result<HostCapacity, CapacityError> {
    let total: u64 = memsize
        .trim()
        .parse()
        .ok()
        .filter(|b| *b > 0)
        .ok_or_else(|| CapacityError::Total(memsize.trim().to_owned()))?;
    let mut page = None;
    let mut pages = 0u64;
    for line in vm_stat.lines().map(str::trim) {
        if let Some((_, rest)) = line.split_once("page size of ") {
            page = rest
                .split_whitespace()
                .next()
                .and_then(|n| n.parse::<u64>().ok());
        }
        if let Some(label) = AVAILABLE.iter().find(|l| line.starts_with(**l)) {
            let count = line[label.len()..].trim().trim_end_matches('.');
            pages += count.parse::<u64>().map_err(|_| CapacityError::Count {
                line: line.to_owned(),
            })?;
        }
    }
    let page = page.filter(|p| *p > 0).ok_or(CapacityError::PageSize)?;
    let total_mib = total >> 20;
    let available_mib = pages.saturating_mul(page) >> 20;
    let warning = (available_mib < total_mib / 10).then(|| {
        "Host memory is under pressure; sleep unused machines before waking more.".to_owned()
    });
    Ok(HostCapacity {
        total_mib,
        available_mib,
        warning,
    })
}

/// The host's report over its tools.
#[derive(Debug)]
pub(crate) struct Host {
    pub(crate) tools: Tools,
    pub(crate) image: Option<String>,
}

fn check(name: &str, level: CheckLevel, message: impl Into<String>) -> HostCheck {
    HostCheck {
        name: name.to_owned(),
        level,
        message: message.into(),
    }
}

impl HostReport for Host {
    fn checks(&self) -> EffectFuture<'_, Vec<HostCheck>> {
        Box::pin(async move {
            let running =
                matches!(self.tools.status().await, Ok(out) if crate::tools::service_running(&out));
            let service = if running {
                check(
                    CHECKS[0],
                    CheckLevel::Ok,
                    "Apple container service is running",
                )
            } else {
                check(
                    CHECKS[0],
                    CheckLevel::Fail,
                    "Apple container service is unavailable; inspect `container system status`",
                )
            };
            let image = match &self.image {
                None => check(
                    CHECKS[1],
                    CheckLevel::Fail,
                    "configure apple.image with a pinned local image",
                ),
                Some(image) => match self.tools.image(image).await {
                    Ok(()) if looks_like_bare_distro_image(image) => check(
                        CHECKS[1],
                        CheckLevel::Warn,
                        format!(
                            "pinned image {image} looks like a bare non-init distro image; {INIT_BASE_IMAGE_GUIDANCE}"
                        ),
                    ),
                    Ok(()) => check(CHECKS[1], CheckLevel::Ok, image.clone()),
                    Err(_) if looks_like_bare_distro_image(image) => check(
                        CHECKS[1],
                        CheckLevel::Fail,
                        format!(
                            "pinned image {image} is unavailable locally and looks like a bare non-init distro image; {INIT_BASE_IMAGE_GUIDANCE}"
                        ),
                    ),
                    Err(_) => check(
                        CHECKS[1],
                        CheckLevel::Fail,
                        format!("pinned image {image} is unavailable locally"),
                    ),
                },
            };
            vec![service, image]
        })
    }

    fn capacity(&self) -> EffectFuture<'_, Result<HostCapacity, ProviderError>> {
        Box::pin(async move {
            let failed = |message: String| ProviderError::Failed {
                reason: reason::SW_PROVIDER_READ_FAILED,
                message,
            };
            let (memsize, pages) = self
                .tools
                .memory()
                .await
                .map_err(|e| failed(e.to_string()))?;
            capacity(&memsize, &pages).map_err(|e| failed(e.to_string()))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_failure_diagnostics_explain_missing_sbin_init_on_bare_or_exited_images() {
        for bare in [
            "ubuntu:24.04",
            "ubuntu",
            "ubuntu@sha256:0123456789abcdef",
            "docker.io/library/ubuntu:24.04",
            "library/debian:12",
            "debian:bookworm-slim",
            "alpine:3.20",
            "public.ecr.aws/ubuntu/ubuntu:24.04",
        ] {
            assert!(
                looks_like_bare_distro_image(bare),
                "expected {bare} to be recognized as a bare distro image"
            );
        }
        for init_ready in [
            "local/sw-dev-base:2026-12-06",
            "local/somewhere-dev-base:2026-10-15",
            "local/apple-base:minimal",
            "jrei/systemd-ubuntu:24.04",
            "ghcr.io/example/dev-machine:1",
        ] {
            assert!(
                !looks_like_bare_distro_image(init_ready),
                "expected {init_ready} not to be flagged as a bare distro image"
            );
        }

        for missing_init_err in [
            "boot: exit status 1: ",
            "boot: exit status 1:\u{4}\u{8}\u{8}",
            "boot: exit status 1: no diagnostics",
            "boot: exit status 1: Error: cannot exec: container is not running",
            "boot: exit status 1: init process exited [exitCode: 127]",
            "the machine is stopped after its probe",
        ] {
            assert!(
                looks_like_missing_init_boot_failure(missing_init_err),
                "expected {missing_init_err:?} to match missing-init boot failure"
            );
        }
        assert!(!looks_like_missing_init_boot_failure(
            "boot: exit status 1: Error: insufficient memory on host"
        ));

        let bare_msg = boot_failure_message(
            "swr-mac-w3",
            3,
            "boot: exit status 1: ",
            Some("ubuntu:24.04"),
        );
        assert!(bare_msg.contains("swr-mac-w3 did not start after 3 boots: boot: exit status 1: "));
        assert!(bare_msg.contains("/sbin/init"));
        assert!(bare_msg.contains("systemd"));
        assert!(bare_msg.contains("sw provider add apple --build-base"));
        assert!(bare_msg.contains("guest/images/apple-base/Containerfile.minimal"));

        let exited_msg = boot_failure_message(
            "swr-mac-w3",
            3,
            "boot: exit status 1: cannot exec: container is not running",
            Some("ghcr.io/example/custom:1"),
        );
        assert!(exited_msg.contains("/sbin/init"));
        assert!(exited_msg.contains("sw provider add apple --build-base"));

        let unrelated = boot_failure_message(
            "int-0004",
            3,
            "boot: exit status 1: Error: insufficient memory on host",
            Some("local/sw-dev-base:2026-12-06"),
        );
        assert_eq!(
            unrelated,
            "int-0004 did not start after 3 boots: boot: exit status 1: Error: insufficient memory on host; inspect `container system logs --last 5m` and host memory pressure"
        );
    }
}
