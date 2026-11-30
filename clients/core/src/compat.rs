//! Non-blocking API version-skew assessment between `forge-client-core` and `forged`.
//!
//! Compatibility is negotiated via `/v1/daemon`: as long as the daemon's `api` range overlaps
//! the client's supported contract range, the session continues without blocking, emitting
//! telemetry and a calm sync notice when either side is ahead.

use sw_contract::CONTRACT_VERSION;

use crate::store::DaemonInfo;

/// The command a user runs to synchronize `somewhere` and `swd` builds.
pub const SYNC_COMMAND: &str = "sw admin update";

/// Relationship between the client's supported contract range and the daemon's `api` range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkewDirection {
    /// Both sides share the same ceiling (or the daemon omitted an `api` range).
    Aligned,
    /// Overlapping range, with the daemon advertising a higher maximum contract version.
    DaemonAhead,
    /// Overlapping range, with the daemon advertising a lower maximum contract version.
    DaemonBehind,
    /// Disjoint or invalid version ranges with no shared contract version.
    Incompatible,
}

/// Result of comparing a client's supported contract range against a daemon's `api` range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionSkew {
    pub direction: SkewDirection,
    pub client_min: u32,
    pub client_max: u32,
    pub daemon_min: Option<u32>,
    pub daemon_max: Option<u32>,
    pub detail: String,
    pub sync_command: Option<&'static str>,
}

/// Assesses version skew between this client core (`CONTRACT_VERSION..=CONTRACT_VERSION`) and
/// the negotiated daemon.
pub fn assess_version_skew(info: &DaemonInfo) -> VersionSkew {
    assess_version_skew_for(CONTRACT_VERSION, CONTRACT_VERSION, info)
}

/// Assesses version skew for an explicit inclusive client contract range `[client_min, client_max]`.
pub fn assess_version_skew_for(client_min: u32, client_max: u32, info: &DaemonInfo) -> VersionSkew {
    let (Some(daemon_min), Some(daemon_max)) = (info.api_min, info.api_max) else {
        return VersionSkew {
            direction: SkewDirection::Aligned,
            client_min,
            client_max,
            daemon_min: info.api_min,
            daemon_max: info.api_max,
            detail: format!(
                "forged reported no API version range; assuming aligned with client v{client_min}..=v{client_max}"
            ),
            sync_command: None,
        };
    };

    if client_min > client_max
        || daemon_min > daemon_max
        || daemon_max < client_min
        || daemon_min > client_max
    {
        return VersionSkew {
            direction: SkewDirection::Incompatible,
            client_min,
            client_max,
            daemon_min: Some(daemon_min),
            daemon_max: Some(daemon_max),
            detail: format!(
                "forged API v{daemon_min}..=v{daemon_max} does not overlap client v{client_min}..=v{client_max}; run `{SYNC_COMMAND}` to sync"
            ),
            sync_command: Some(SYNC_COMMAND),
        };
    }

    if daemon_max > client_max {
        return VersionSkew {
            direction: SkewDirection::DaemonAhead,
            client_min,
            client_max,
            daemon_min: Some(daemon_min),
            daemon_max: Some(daemon_max),
            detail: format!(
                "forged supports API v{daemon_min}..=v{daemon_max} (newer than client v{client_min}..=v{client_max}); continuing on shared contract — run `{SYNC_COMMAND}` to sync"
            ),
            sync_command: Some(SYNC_COMMAND),
        };
    }

    if daemon_max < client_max {
        return VersionSkew {
            direction: SkewDirection::DaemonBehind,
            client_min,
            client_max,
            daemon_min: Some(daemon_min),
            daemon_max: Some(daemon_max),
            detail: format!(
                "forged supports API v{daemon_min}..=v{daemon_max} (older than client v{client_min}..=v{client_max}); continuing on shared contract — run `{SYNC_COMMAND}` to sync"
            ),
            sync_command: Some(SYNC_COMMAND),
        };
    }

    VersionSkew {
        direction: SkewDirection::Aligned,
        client_min,
        client_max,
        daemon_min: Some(daemon_min),
        daemon_max: Some(daemon_max),
        detail: format!(
            "client API v{client_min}..=v{client_max} is aligned with forged API v{daemon_min}..=v{daemon_max}"
        ),
        sync_command: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn daemon_with_api(api_min: Option<u32>, api_max: Option<u32>) -> DaemonInfo {
        DaemonInfo {
            id: "dmn_test".into(),
            epoch: Some(1),
            contract: CONTRACT_VERSION,
            build: Some("forge test".into()),
            api_min,
            api_max,
            negotiated_ms: 0,
        }
    }

    #[test]
    fn absent_api_range_is_aligned() {
        let skew = assess_version_skew(&daemon_with_api(None, None));
        assert_eq!(skew.direction, SkewDirection::Aligned);
        assert_eq!(skew.sync_command, None);
    }

    #[test]
    fn daemon_ahead_and_behind_report_sync_command() {
        let ahead = assess_version_skew_for(9, 9, &daemon_with_api(Some(9), Some(10)));
        assert_eq!(ahead.direction, SkewDirection::DaemonAhead);
        assert_eq!(ahead.sync_command, Some("sw admin update"));
        assert!(ahead.detail.contains("sw admin update"));

        let behind = assess_version_skew_for(9, 10, &daemon_with_api(Some(8), Some(9)));
        assert_eq!(behind.direction, SkewDirection::DaemonBehind);
        assert_eq!(behind.sync_command, Some("sw admin update"));
        assert!(behind.detail.contains("sw admin update"));
    }

    #[test]
    fn disjoint_ranges_are_incompatible() {
        let too_new = assess_version_skew_for(9, 9, &daemon_with_api(Some(10), Some(11)));
        assert_eq!(too_new.direction, SkewDirection::Incompatible);
        assert_eq!(too_new.sync_command, Some("sw admin update"));

        let too_old = assess_version_skew_for(9, 9, &daemon_with_api(Some(7), Some(8)));
        assert_eq!(too_old.direction, SkewDirection::Incompatible);
    }
}
