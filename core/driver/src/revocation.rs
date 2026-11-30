//! Source revocation, cache validity, and F33 lineage entry points on [`Daemon`] (Slice 8 / S7).

use sw_kernel::EvidenceId;
use sw_kernel::evidence::{CacheValidity, DeliveredEvidence, SourceRevocation};

use crate::daemon::Daemon;
use crate::error::CoreError;

impl Daemon {
    /// Records upstream revocation of a principal's access to `(instance, object)` durably
    /// in the store and returns every retained artifact whose F33 `derived_from` lineage
    /// names that source object.
    pub async fn revoke_source_access(
        &self,
        revocation: SourceRevocation,
    ) -> Result<Vec<EvidenceId>, CoreError> {
        self.call(move |kernel, _| kernel.revoke_source_access(revocation))
            .await?
            .map_err(|e| self.refused(crate::error::from_kernel(e)))
    }

    /// Records a declared cache access-validity window for an evidence artifact.
    pub async fn set_cache_validity(&self, validity: CacheValidity) -> Result<(), CoreError> {
        self.call(move |kernel, _| kernel.set_cache_validity(validity))
            .await?
            .map_err(|e| self.refused(crate::error::from_kernel(e)))
    }

    /// Lists every pre-revocation delivery recorded for `reference`, each explicitly marked
    /// outside recall.
    pub async fn delivered_evidence(
        &self,
        reference: EvidenceId,
    ) -> Result<Vec<DeliveredEvidence>, CoreError> {
        self.call(move |kernel, _| kernel.delivered_evidence(reference))
            .await?
            .map_err(|e| self.refused(crate::error::from_kernel(e)))
    }

    /// Lists every retained artifact whose F33 `derived_from` lineage names `(instance, object)`.
    pub async fn artifacts_derived_from(
        &self,
        instance: String,
        object: String,
    ) -> Result<Vec<EvidenceId>, CoreError> {
        self.call(move |kernel, _| kernel.artifacts_derived_from(&instance, &object))
            .await?
            .map_err(|e| self.refused(crate::error::from_kernel(e)))
    }
}
