//! The catalogue Views every federated daemon folds for its enrolled peers.

use sw_core::{Daemon, StartRead};
use sw_kernel::{CapabilityName, FoldSpec, ViewDecl, ViewUpdate};

use super::composition_error;
use crate::error::SwdError;

/// Submits the daemon's one-shot startup reads and recurring schedules, logging each outcome.
pub(super) async fn submit_startup_reads(
    daemon: &Daemon,
    at_start: &[StartRead],
    schedules: &[StartRead],
) {
    for (name, answer) in daemon.submit_start_reads(at_start).await {
        match answer {
            Ok(submitted) => {
                tracing::info!(read = %name, outcome = ?submitted, "daemon.start-read")
            }
            Err(error) => tracing::warn!(read = %name, %error, "the start read was refused"),
        }
    }
    for (name, answer) in daemon.submit_schedules(schedules).await {
        match answer {
            Ok(submitted) => {
                tracing::info!(schedule = %name, outcome = ?submitted, "daemon.schedule")
            }
            Err(error) => tracing::warn!(schedule = %name, %error, "the schedule was refused"),
        }
    }
}

/// The catalogue Views a replica folds whether or not this daemon runs local machines.
pub(super) fn views() -> Result<Vec<ViewDecl>, SwdError> {
    let endpoints = ViewDecl {
        fold: FoldSpec {
            view: sw_family_ingress::VIEW.into(),
            key: "/key".into(),
            replace: true,
            stale_seconds: Some(90),
            unavailable_seconds: Some(300),
        },
        capability: CapabilityName::new(sw_family_ingress::OBSERVE).map_err(composition_error)?,
        rows: "/rows".into(),
        updates: vec![ViewUpdate::whole(
            CapabilityName::new(sw_family_ingress::POLL).map_err(composition_error)?,
            "/rows",
        )],
        resources: None,
        completeness: None,
        source: None,
        dynamic: None,
        index: None,
        partition: Default::default(),
    };
    let shares = ViewDecl {
        fold: FoldSpec {
            view: sw_family_ingress::SHARES_VIEW.into(),
            key: "/key".into(),
            replace: true,
            stale_seconds: Some(90),
            unavailable_seconds: Some(300),
        },
        capability: CapabilityName::new(sw_family_ingress::SHARES_SWEEP)
            .map_err(composition_error)?,
        rows: "/rows".into(),
        updates: vec![
            ViewUpdate::whole(
                CapabilityName::new(sw_family_ingress::SHARE).map_err(composition_error)?,
                "/rows",
            ),
            ViewUpdate::whole(
                CapabilityName::new(sw_family_ingress::REVOKE).map_err(composition_error)?,
                "/rows",
            ),
        ],
        resources: None,
        completeness: None,
        source: None,
        dynamic: None,
        index: None,
        partition: Default::default(),
    };
    let grants = ViewDecl {
        fold: FoldSpec {
            view: sw_family_ingress::GRANTS_VIEW.into(),
            key: "/key".into(),
            replace: true,
            stale_seconds: Some(90),
            unavailable_seconds: Some(300),
        },
        capability: CapabilityName::new(sw_family_ingress::GRANTS_SWEEP)
            .map_err(composition_error)?,
        rows: "/rows".into(),
        updates: vec![
            ViewUpdate::whole(
                CapabilityName::new(sw_family_ingress::GRANT).map_err(composition_error)?,
                "/rows",
            ),
            ViewUpdate::whole(
                CapabilityName::new(sw_family_ingress::GRANT_REVOKE).map_err(composition_error)?,
                "/rows",
            ),
        ],
        resources: None,
        completeness: None,
        source: None,
        dynamic: None,
        index: None,
        partition: Default::default(),
    };
    let personas = ViewDecl {
        fold: FoldSpec {
            view: sw_family_ingress::PERSONAS_VIEW.into(),
            key: "/key".into(),
            replace: true,
            stale_seconds: Some(300),
            unavailable_seconds: Some(900),
        },
        capability: CapabilityName::new(sw_family_ingress::PERSONAS_OBSERVE)
            .map_err(composition_error)?,
        rows: "/rows".into(),
        updates: vec![
            ViewUpdate::whole(
                CapabilityName::new(sw_family_ingress::PERSONA_SET).map_err(composition_error)?,
                "/rows",
            ),
            ViewUpdate::whole(
                CapabilityName::new(sw_family_ingress::PERSONA_CLEAR).map_err(composition_error)?,
                "/rows",
            ),
        ],
        resources: None,
        completeness: None,
        source: None,
        dynamic: None,
        index: None,
        partition: Default::default(),
    };
    Ok(vec![
        sw_family_machines::view().map_err(composition_error)?,
        sw_family_claims::view().map_err(composition_error)?,
        sw_family_compute::providers_view().map_err(composition_error)?,
        sw_family_compute::placements_view().map_err(composition_error)?,
        crate::updates::view()?,
        endpoints,
        shares,
        grants,
        personas,
    ])
}
