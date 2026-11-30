//! Checkpoint seal type (checkpoints-grants-pools.md, "The checkpoint boundary").

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::cursor::Cursor;

/// The seal a checkpoint Operation's `result` entry carries: what it covers and what the
/// provider answered. Written in the transaction that records the checkpoint's success.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Seal {
    /// The resource the checkpoint covers, as its owner names it.
    pub resource: String,
    /// The journal cursor the capture began at: the boundary it covers.
    pub boundary: Cursor,
    /// The capture's identity as its provider answered it, such as a disk generation's.
    pub capture: Value,
}
