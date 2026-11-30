# Checkpoints, brokered access and pools

## D1 capabilities

A checkpoint records a recoverable machine state. A fork restores a checkpoint to a separate machine. Revert restores state in place where supported. Check [runtime recovery](../../../runtime/recovery/checkpoints.md) for provider constraints.

## Phase D2: brokered access

Access grants scope a machine or delegated run to a service through the host broker. Credentials are held by the host.

## Phase D3: pools

A pool manages warm members. A borrow leases one member for a run. Returning the member allows the pool to reset it before another borrow.
