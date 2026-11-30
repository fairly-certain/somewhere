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
                    Ok(()) => check(CHECKS[1], CheckLevel::Ok, image.clone()),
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
