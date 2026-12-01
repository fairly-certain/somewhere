//! The catalogue Views every federated daemon folds for its enrolled peers.

use sw_kernel::{CapabilityName, FoldSpec, ViewDecl, ViewUpdate};

use super::composition_error;
use crate::error::SwdError;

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
    Ok(vec![
        sw_family_machines::view().map_err(composition_error)?,
        sw_family_claims::view().map_err(composition_error)?,
        sw_family_compute::providers_view().map_err(composition_error)?,
        sw_family_compute::placements_view().map_err(composition_error)?,
        crate::updates::view()?,
        endpoints,
        shares,
    ])
}
