//! The replication wire (the contract's `ReplicationPage`, `ReplicationSnapshot` and their
//! parts) as the federation writes and reads it. The server checks every answer against the
//! generated wire type before it is sent, so the two cannot drift; the client reads these
//! types, which hold the kernel's own entries and View states rather than their wire maps.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sw_kernel::replica::ViewState;
use sw_kernel::{CapabilityName, Entry, OperationId, Seq};

use crate::crdt::{RemoteResourceDelta, SyncDigest};
use crate::hlc::Hlc;
use crate::hrw::NodeRole;

/// A resource's Generation, as a settled entry or a snapshot names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceGeneration {
    pub id: String,
    pub generation: u64,
}

/// What a compaction deleted of one Operation: every entry from `from` through `through`
/// except those in `kept`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tombstone {
    pub from: u64,
    pub through: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kept: Vec<u64>,
}

impl Tombstone {
    /// Whether the compaction deleted the entry at `seq`.
    pub fn deleted(&self, seq: Seq) -> bool {
        let seq = seq.get();
        seq >= self.from && seq <= self.through && !self.kept.contains(&seq)
    }
}

/// One replicated entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Frame {
    pub origin: String,
    pub epoch: u64,
    pub seq: u64,
    pub operation: OperationId,
    pub capability: CapabilityName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<ResourceGeneration>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tombstone: Option<Tombstone>,
    #[serde(with = "row")]
    pub entry: Entry,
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

/// An entry that serialises in its row form, for a list of them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Row(#[serde(with = "row")] pub Entry);

/// An artifact a replicated result retained its output in, with its body.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Artifact {
    #[serde(rename = "ref")]
    pub reference: String,
    pub body: Value,
}

/// The entries after a cursor that a catalogue replicates.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Page {
    pub origin: String,
    pub epoch: u64,
    pub build: String,
    pub after: u64,
    pub through: u64,
    pub last: u64,
    pub frames: Vec<Frame>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<Artifact>,
}

/// One page of a bounded snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SnapshotPage {
    pub origin: String,
    pub epoch: u64,
    pub build: String,
    pub seq: u64,
    pub offset: u64,
    pub next: u64,
    pub total: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub generations: Vec<ResourceGeneration>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub views: Vec<ViewState>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub frames: Vec<Frame>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<Artifact>,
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
}
