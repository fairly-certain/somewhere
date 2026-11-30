//! Restore-into-new-machine helper split from `export.rs` to keep file sizes bounded.

use std::collections::BTreeMap;

use sw_compute::{Action, CaptureId, CaptureReceipt, OperationContext, ProviderError};

use crate::instance::{Docker, before};

impl Docker {
    /// The restore of `capture` into the new machine `name`, with `memory_mib` and the broker
    /// channel its create names, never the source's: its container made under the attempt
    /// from the capture's image, or the one the attempt made already, left stopped.
    pub(crate) async fn restore_new(
        &self,
        op: &OperationContext,
        capture: &CaptureId,
        name: &str,
        memory_mib: Option<u64>,
        channel: Option<&str>,
        metadata: &BTreeMap<String, String>,
    ) -> Result<CaptureReceipt, ProviderError> {
        self.engine
            .known(op.deadline)
            .await
            .map_err(|e| before(&Action::RESTORE, e))?;
        let image = self.capture_image(op.deadline, capture, name).await?;
        let (resource, c, repeated) = self
            .ensure(op, name, &image, memory_mib, channel, metadata)
            .await?;
        Ok(CaptureReceipt {
            action: Action::RESTORE,
            capture: capture.clone(),
            resource,
            repeated,
            native: Self::native(&c),
        })
    }
}
