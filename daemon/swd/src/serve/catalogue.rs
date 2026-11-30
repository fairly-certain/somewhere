//! The catalogue Views every federated daemon folds for its enrolled peers.

use sw_kernel::ViewDecl;

use super::composition_error;
use crate::error::SwdError;

/// The catalogue Views a replica folds whether or not this daemon runs local machines.
pub(super) fn views() -> Result<Vec<ViewDecl>, SwdError> {
    Ok(vec![
        sw_family_machines::view().map_err(composition_error)?,
        sw_family_claims::view().map_err(composition_error)?,
        sw_family_compute::providers_view().map_err(composition_error)?,
        sw_family_compute::placements_view().map_err(composition_error)?,
        crate::updates::view()?,
    ])
}
