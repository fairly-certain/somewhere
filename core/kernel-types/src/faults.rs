//! Test-only attempt builder for providers and conformance tests (K3). Only the `faults`
//! feature builds this module, and nothing `forged` links enables it.

use crate::attempt::{Attempt, Fence, RestartCount};
use crate::id::OperationId;

/// An attempt identity for a provider's own tests, which call the provider without a
/// kernel: the provider conformance suite presents one per Intent it stands in for. A
/// fence is otherwise made only by the Lease table, and only this feature builds this.
pub fn attempt(operation: OperationId, restart: RestartCount, fence: u64) -> Attempt {
    Attempt {
        operation,
        restart,
        fence: Fence::stored(fence),
    }
}
