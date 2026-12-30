//! Wire conversion helpers between kernel types and the generated contract replication types
//! (`sw_contract::{ReplicationPage, ReplicationSnapshot, ReplicationFrame, ReplicatedEntry,
//! ReplicatedArtifact, ResourceGeneration, Tombstone, ReplicaViewState}`), plus additive
//! peer hello/heartbeat/CRDT wire payloads.

use std::num::NonZeroU64;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sw_kernel::replica::ViewState;
use sw_kernel::{CapabilityName, Code, EffectError, Entry, Seq};

use crate::crdt::{RemoteResourceDelta, SyncDigest};
use crate::hlc::Hlc;
use crate::hrw::NodeRole;
use crate::peers::failed;

/// Converts a `u64` counter to the contract's `i64` representation, saturating at `i64::MAX`.
pub fn i64_of(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

/// Converts a contract `i64` counter to `u64`, clamping negative values to `0`.
pub fn u64_of(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

/// Wraps a non-zero `u64` into `NonZeroU64`, failing cleanly on zero.
pub fn nonzero_u64(value: u64, what: &str) -> Result<NonZeroU64, EffectError> {
    NonZeroU64::new(value).ok_or_else(|| {
        failed(
            Code::Failed,
            sw_kernel::Reason::new("SW_DAEMON_ERROR"),
            format!("{what} must be non-zero"),
        )
    })
}

/// Parses a validated contract newtype string (`DaemonId`, `OperationId`, `Capability`, etc.).
pub fn parse_contract_id<T>(value: &str, what: &str) -> Result<T, EffectError>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    value.parse::<T>().map_err(|e| {
        failed(
            Code::Failed,
            sw_kernel::Reason::new("SW_DAEMON_ERROR"),
            format!("invalid contract {what} {value:?}: {e}"),
        )
    })
}

/// Constructs a contract [`sw_contract::ResourceGeneration`].
pub fn resource_generation(id: impl Into<String>, generation: u64) -> sw_contract::ResourceGeneration {
    sw_contract::ResourceGeneration {
        id: id.into(),
        generation: i64_of(generation),
    }
}

/// Whether a contract compaction [`sw_contract::Tombstone`] deleted the entry at `seq`.
pub fn tombstone_deleted(tombstone: &sw_contract::Tombstone, seq: Seq) -> bool {
    let seq_u64 = seq.get();
    seq_u64 >= tombstone.from.get()
        && seq_u64 <= tombstone.through.get()
        && !tombstone.kept.contains(&i64_of(seq_u64))
}

/// Converts a kernel [`Entry`] into its contract [`sw_contract::ReplicatedEntry`] form.
pub fn entry_to_wire(entry: &Entry) -> Result<sw_contract::ReplicatedEntry, EffectError> {
    let value = entry.to_row().map_err(|e| {
        failed(
            Code::Failed,
            sw_kernel::Reason::new("SW_DAEMON_ERROR"),
            format!("encode replicated entry: {e}"),
        )
    })?;
    serde_json::from_value(value).map_err(|e| {
        failed(
            Code::Failed,
            sw_kernel::Reason::new("SW_DAEMON_ERROR"),
            format!("replicated entry does not fit the contract: {e}"),
        )
    })
}

/// Decodes a contract [`sw_contract::ReplicatedEntry`] back into a kernel [`Entry`].
pub fn entry_from_wire(entry: &sw_contract::ReplicatedEntry) -> Result<Entry, EffectError> {
    let value = serde_json::to_value(entry).map_err(|e| {
        failed(
            Code::Failed,
            crate::replica::reason::SW_REPLICA_ENTRY,
            format!("encode wire entry: {e}"),
        )
    })?;
    Entry::from_row(value).map_err(|e| {
        failed(
            Code::Failed,
            crate::replica::reason::SW_REPLICA_ENTRY,
            format!("unreadable replicated entry: {e}"),
        )
    })
}

/// Converts a kernel [`ViewState`] into its contract [`sw_contract::ReplicaViewState`] form.
pub fn view_state_to_wire(state: &ViewState) -> Result<sw_contract::ReplicaViewState, EffectError> {
    serde_json::to_value(state)
        .and_then(serde_json::from_value)
        .map_err(|e| {
            failed(
                Code::Failed,
                sw_kernel::Reason::new("SW_DAEMON_ERROR"),
                format!("view state does not fit the contract: {e}"),
            )
        })
}

/// Decodes a contract [`sw_contract::ReplicaViewState`] back into a kernel [`ViewState`].
pub fn view_state_from_wire(
    state: &sw_contract::ReplicaViewState,
) -> Result<ViewState, EffectError> {
    serde_json::to_value(state)
        .and_then(serde_json::from_value)
        .map_err(|e| {
            failed(
                Code::Failed,
                crate::replica::reason::SW_REPLICA_SNAPSHOT,
                format!("unreadable replica view state: {e}"),
            )
        })
}

/// Constructs a contract [`sw_contract::ReplicationFrame`] directly from a kernel [`Entry`].
pub fn frame_from_entry(
    origin: &str,
    epoch: u64,
    capability: &CapabilityName,
    resource: Option<sw_contract::ResourceGeneration>,
    tombstone: Option<sw_contract::Tombstone>,
    entry: &Entry,
) -> Result<sw_contract::ReplicationFrame, EffectError> {
    let op_str = entry.operation.to_string();
    Ok(sw_contract::ReplicationFrame {
        origin: parse_contract_id(origin, "origin")?,
        epoch: nonzero_u64(epoch, "frame epoch")?,
        seq: nonzero_u64(entry.seq.get(), "frame seq")?,
        operation: parse_contract_id(&op_str, "operation")?,
        capability: parse_contract_id(capability.as_str(), "capability")?,
        resource,
        tombstone,
        entry: entry_to_wire(entry)?,
    })
}

/// An entry in the form the log stores it (the contract's `ReplicatedEntry`), its payload
/// apart from its header, which the flat journal form cannot always keep apart.
pub mod row {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use serde_json::Value;
    use sw_kernel::Entry;

    pub fn serialize<S: Serializer>(entry: &Entry, serializer: S) -> Result<S::Ok, S::Error> {
        entry
            .to_row()
            .map_err(serde::ser::Error::custom)?
            .serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Entry, D::Error> {
        Entry::from_row(Value::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

/// Additive HRW/HLC metadata carried on peer hello and heartbeat wire payloads.
///
/// Older peers omit every field; defaults preserve 100% backward compatibility.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PeerHelloMeta {
    #[serde(default, skip_serializing_if = "NodeRole::is_default")]
    pub node_role: NodeRole,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub account_scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hlc: Option<Hlc>,
    /// Whether the peer said a pre-sleep goodbye this epoch; omitted when `false`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub draining: bool,
}

/// Peer heartbeat payload carrying identity, role tier, advertised non-secret
/// `account_scopes`, and optional HLC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerHeartbeat {
    pub daemon: String,
    pub epoch: u64,
    pub build: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "NodeRole::is_default")]
    pub node_role: NodeRole,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub account_scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hlc: Option<Hlc>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub draining: bool,
}

/// Compact reconnect / delta-only CRDT sync request.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CrdtSyncRequest {
    #[serde(default)]
    pub digest: SyncDigest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hlc: Option<Hlc>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deltas: Vec<RemoteResourceDelta>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reconcile_scopes: Vec<String>,
}

/// Compact reconnect / delta-only CRDT sync response.
///
/// When `matched == true`, `deltas` is empty (zero resource payloads shipped).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CrdtSyncResponse {
    #[serde(default)]
    pub digest: SyncDigest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hlc: Option<Hlc>,
    #[serde(default)]
    pub matched: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deltas: Vec<RemoteResourceDelta>,
}

/// Measured statistics from one peer-to-peer CRDT digest/delta exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CrdtExchangeStats {
    pub digest_wire_bytes: usize,
    pub deltas_sent: usize,
    pub deltas_received: usize,
    pub payload_wire_bytes: usize,
    pub converged: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_heartbeat_is_backward_compatible_with_legacy_peers() {
        let legacy = serde_json::json!({
            "daemon": "dmn_01M6FYH37WM416B4G08RYAJBBG",
            "epoch": 2,
            "build": "dev"
        });
        let decoded: PeerHeartbeat = serde_json::from_value(legacy).expect("legacy decode");
        assert_eq!(decoded.node_role, NodeRole::Workstation);
        assert!(decoded.account_scopes.is_empty());
        assert_eq!(decoded.hlc, None);

        // Default/empty additive fields are omitted on serialization.
        let encoded = serde_json::to_value(&decoded).expect("encode");
        assert!(encoded.get("node_role").is_none());
        assert!(encoded.get("account_scopes").is_none());
        assert!(encoded.get("hlc").is_none());
        assert!(!decoded.draining);
        assert!(encoded.get("draining").is_none());

        // Non-default fields round-trip cleanly.
        let full = PeerHeartbeat {
            node_role: NodeRole::Laptop,
            account_scopes: vec!["sha256:abc123".into()],
            hlc: Some(Hlc::new(
                1_794_000_000_000,
                3,
                "dmn_01M6FYH37WM416B4G08RYAJBBG",
            )),
            ..decoded
        };
        let wire = serde_json::to_value(&full).expect("encode full");
        assert_eq!(wire["node_role"], "laptop");
        assert_eq!(wire["account_scopes"], serde_json::json!(["sha256:abc123"]));
        let draining = PeerHeartbeat {
            draining: true,
            ..full.clone()
        };
        let draining_wire = serde_json::to_value(&draining).expect("encode draining");
        assert_eq!(draining_wire["draining"], true);
        assert_eq!(
            serde_json::from_value::<PeerHeartbeat>(draining_wire).expect("decode draining"),
            draining
        );
        assert_eq!(
            serde_json::from_value::<PeerHeartbeat>(wire).expect("decode full"),
            full
        );
    }

    #[test]
    fn tombstone_deleted_honours_bounds_and_kept_entries() {
        let tombstone = sw_contract::Tombstone {
            from: NonZeroU64::new(3).expect("nz"),
            through: NonZeroU64::new(6).expect("nz"),
            kept: vec![4],
        };
        assert!(!tombstone_deleted(&tombstone, Seq::new(2)));
        assert!(tombstone_deleted(&tombstone, Seq::new(3)));
        assert!(!tombstone_deleted(&tombstone, Seq::new(4)));
        assert!(tombstone_deleted(&tombstone, Seq::new(5)));
        assert!(tombstone_deleted(&tombstone, Seq::new(6)));
        assert!(!tombstone_deleted(&tombstone, Seq::new(7)));
    }
}
