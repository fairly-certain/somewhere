//! Provider-neutral file, directory, and artefact transfer contract (Phases 0–5).
//!
//! Defines the directional provider capability facts, network-boundary policy modes,
//! deterministic route negotiation (policy and guarantees filtered before ranking),
//! bounded chunk planning, resumable range tracking, and typed `SW_BROKER_BODY_LIMIT` /
//! `SW_TRANSFER_*` reason taxonomy.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// Default raw byte size per bounded-exec range chunk (512 KiB -> ~683 KiB base64).
pub const DEFAULT_EXEC_CHUNK_BYTES: u64 = 512 * 1024;

/// Minimum raw byte size when adapting downward after a `SW_BROKER_BODY_LIMIT` error (16 KiB).
pub const MIN_EXEC_CHUNK_BYTES: u64 = 16 * 1024;

/// Default buffered response limit enforced by `sw-broker`'s TypeScript SDK (4 MiB).
pub const DEFAULT_BROKER_BUFFERED_LIMIT_BYTES: u64 = 4 * 1024 * 1024;

/// Conservative JSON + framing envelope reserve inside one bounded-exec command response (64 KiB).
pub const EXEC_RESPONSE_ENVELOPE_RESERVE_BYTES: u64 = 64 * 1024;

/// Typed broker body-limit and transfer failure reasons.
pub mod reason {
    use sw_kernel_types::Reason;

    /// A buffered broker response exceeded the caller's byte cap.
    pub const SW_BROKER_BODY_LIMIT: Reason = Reason::new("SW_BROKER_BODY_LIMIT");
    /// Source file or tree changed while a transfer was in progress.
    pub const SW_TRANSFER_SOURCE_CHANGED: Reason = Reason::new("SW_TRANSFER_SOURCE_CHANGED");
    /// A chunk or final whole-file SHA-256 or byte count did not match.
    pub const SW_TRANSFER_INTEGRITY: Reason = Reason::new("SW_TRANSFER_INTEGRITY");
    /// A path attempted traversal, symlink escape, device node, or collision.
    pub const SW_TRANSFER_PATH_UNSAFE: Reason = Reason::new("SW_TRANSFER_PATH_UNSAFE");
    /// Destination changed concurrently or two-way sync detected an edit conflict.
    pub const SW_TRANSFER_CONFLICT: Reason = Reason::new("SW_TRANSFER_CONFLICT");
    /// No available route satisfies the requested publication, integrity, or network guarantees.
    pub const SW_TRANSFER_UNSUPPORTED: Reason = Reason::new("SW_TRANSFER_UNSUPPORTED");
    /// The source or destination machine Generation moved; stale checkpoint state cannot be reused.
    pub const SW_TRANSFER_GENERATION_CHANGED: Reason =
        Reason::new("SW_TRANSFER_GENERATION_CHANGED");
    /// Destination or private staging ran out of space or quota.
    pub const SW_TRANSFER_NO_SPACE: Reason = Reason::new("SW_TRANSFER_NO_SPACE");
    /// Transfer authority was revoked before completion.
    pub const SW_TRANSFER_REVOKED: Reason = Reason::new("SW_TRANSFER_REVOKED");
    /// Every eligible route would cross a forbidden network boundary.
    pub const SW_TRANSFER_NETWORK_FORBIDDEN: Reason = Reason::new("SW_TRANSFER_NETWORK_FORBIDDEN");
    /// Retained staging or checkpoint metadata expired before continuation ran.
    pub const SW_TRANSFER_RESUME_EXPIRED: Reason = Reason::new("SW_TRANSFER_RESUME_EXPIRED");
    /// A streaming transfer stalled past its idle timeout before completing.
    pub const SW_TRANSFER_IDLE_TIMEOUT: Reason = Reason::new("SW_TRANSFER_IDLE_TIMEOUT");

    /// Actionable hints for every transfer and broker body-limit reason.
    pub const HINTS: &[sw_kernel_types::next::Hint] = &[
        sw_kernel_types::next::hint(
            "SW_BROKER_BODY_LIMIT",
            "The provider answer exceeded the buffered broker limit; plan a chunked or streaming transfer with machine.transfer.plan.v1.",
        ),
        sw_kernel_types::next::hint(
            "SW_TRANSFER_SOURCE_CHANGED",
            "The source changed while reading; re-plan the transfer against a quiet source or snapshot with machine.transfer.plan.v1.",
        ),
        sw_kernel_types::next::hint(
            "SW_TRANSFER_INTEGRITY",
            "Discard corrupt staged ranges and retry the same call with the same key; if it persists, re-plan with machine.transfer.plan.v1.",
        ),
        sw_kernel_types::next::hint(
            "SW_TRANSFER_PATH_UNSAFE",
            "Choose a clean path inside the approved workspace or home root without escaping symlinks, then call machine.transfer.plan.v1 again.",
        ),
        sw_kernel_types::next::hint(
            "SW_TRANSFER_CONFLICT",
            "Inspect the destination changes or conflict report, then run workspace.sync.plan.v1 or machine.transfer.plan.v1 with an explicit publish mode.",
        ),
        sw_kernel_types::next::hint(
            "SW_TRANSFER_UNSUPPORTED",
            "Call machine.transfer.plan.v1 to inspect which provider guarantee is missing, or relax the unsupported requirement explicitly.",
        ),
        sw_kernel_types::next::hint(
            "SW_TRANSFER_GENERATION_CHANGED",
            "Read the machines View for the current Generation and start a fresh transfer instead of resuming the stale one.",
        ),
        sw_kernel_types::next::hint(
            "SW_TRANSFER_NO_SPACE",
            "Free disk space or clean abandoned staging files on the target, then retry the same call with the same key.",
        ),
        sw_kernel_types::next::hint(
            "SW_TRANSFER_REVOKED",
            "Read the access View and re-authorise the transfer under a current grant with access.grant.v1 before retrying.",
        ),
        sw_kernel_types::next::hint(
            "SW_TRANSFER_NETWORK_FORBIDDEN",
            "No route satisfies the transfer's network scope; read the providers View or explicitly approve an eligible route before calling machine.transfer.plan.v1.",
        ),
        sw_kernel_types::next::hint(
            "SW_TRANSFER_RESUME_EXPIRED",
            "The earlier staging state expired; start a fresh transfer with machine.transfer.plan.v1.",
        ),
        sw_kernel_types::next::hint(
            "SW_TRANSFER_IDLE_TIMEOUT",
            "The streaming transfer stalled before finishing; retry the same call with the same key or re-plan with machine.transfer.plan.v1.",
        ),
    ];

    /// Every transfer and broker body-limit reason in canonical order.
    pub const ALL: &[Reason] = &[
        SW_BROKER_BODY_LIMIT,
        SW_TRANSFER_SOURCE_CHANGED,
        SW_TRANSFER_INTEGRITY,
        SW_TRANSFER_PATH_UNSAFE,
        SW_TRANSFER_CONFLICT,
        SW_TRANSFER_UNSUPPORTED,
        SW_TRANSFER_GENERATION_CHANGED,
        SW_TRANSFER_NO_SPACE,
        SW_TRANSFER_REVOKED,
        SW_TRANSFER_NETWORK_FORBIDDEN,
        SW_TRANSFER_RESUME_EXPIRED,
        SW_TRANSFER_IDLE_TIMEOUT,
    ];
}

/// Direction of byte movement relative to the local host or initiating daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferDirection {
    Upload,
    Download,
}

/// Explicit network-boundary policy for a transfer.
///
/// Ordered strictly from most restrictive (`LocalOnly`) to broadest (`ApprovedNetwork`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkScope {
    /// Local descriptors, runtime Unix sockets, vsock, or host-native container sockets only.
    LocalOnly,
    /// Existing authorised provider management/control channels; never enables guest internet.
    ExistingControlOnly,
    /// Explicitly approved peer streams (Tailscale/Iroh) or object-store rendezvous endpoints.
    ApprovedNetwork,
}

impl NetworkScope {
    /// True when `self` (the policy ceiling) permits a route requiring `required`.
    #[must_use]
    pub const fn permits(self, required: Self) -> bool {
        (required as u8) <= (self as u8)
    }
}

/// Publication semantics at the destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublishMode {
    /// Stage, verify, fsync, and atomically replace one regular file.
    ReplaceFile,
    /// Stage, verify, fsync, and atomically swap a complete directory tree.
    ReplaceTree,
    /// Merge entries into an existing directory tree without deleting unrelated entries.
    OverlayTree,
    /// Verify into private staging without publishing to a live destination path.
    StageOnly,
}

/// Transport tier used to carry transfer bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferRouteKind {
    /// Tier A: Host-local binary stream (vsock mux, `sw-machined`, Docker archive).
    LocalBinary,
    /// Tier B: Cloud provider native file endpoint streamed through `sw-broker`.
    BrokerStream,
    /// Tier C: Approved peer stream (Tailscale/Iroh) or presigned object-store rendezvous.
    Rendezvous,
    /// Tier D: Universal bounded-range execution fallback (works on every exec-capable provider).
    BoundedExec,
}

/// Durable transfer coordinator lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferState {
    Planned,
    Authorised,
    Staging,
    Verifying,
    Publishing,
    Committed,
    Paused,
    Rejected,
    Reconciling,
}

impl TransferState {
    /// True when this state is terminal and no further transport work should run.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Committed | Self::Rejected)
    }

    /// True when a retained transfer in this state may be resumed after re-authorisation.
    #[must_use]
    pub const fn is_resumable(self) -> bool {
        matches!(self, Self::Paused | Self::Staging)
    }
}

/// Directional, instance-specific facts advertised by a provider transfer adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct TransferCapabilities {
    pub read_range: bool,
    pub write_range: bool,
    pub immutable_read: bool,
    pub source_digest: bool,
    pub staging: bool,
    pub atomic_file_replace: bool,
    pub atomic_tree_swap: bool,
    pub conditional_commit: bool,
    pub durable_resume: bool,
    pub guest_companion: bool,
    pub binary_stream: bool,
    pub sparse_extents: bool,
    pub max_request_bytes: u64,
    pub max_response_bytes: u64,
    pub max_parallel: u16,
    pub network_scope: NetworkScope,
}

impl TransferCapabilities {
    /// Conservative baseline facts for an exec-only cloud provider such as Boat.
    #[must_use]
    pub const fn bounded_exec_baseline(max_parallel: u16) -> Self {
        Self {
            read_range: true,
            write_range: true,
            immutable_read: false,
            source_digest: true,
            staging: true,
            atomic_file_replace: true,
            atomic_tree_swap: false,
            conditional_commit: false,
            durable_resume: true,
            guest_companion: false,
            binary_stream: false,
            sparse_extents: false,
            max_request_bytes: DEFAULT_EXEC_CHUNK_BYTES,
            max_response_bytes: DEFAULT_BROKER_BUFFERED_LIMIT_BYTES,
            max_parallel,
            network_scope: NetworkScope::ExistingControlOnly,
        }
    }
}

/// One candidate transport route considered during planning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferRouteCandidate {
    pub kind: TransferRouteKind,
    pub capabilities: TransferCapabilities,
    pub immediate_revocation: bool,
}

/// Policy and guarantee requirements supplied to route negotiation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferNegotiationRequest {
    pub direction: TransferDirection,
    pub publish: PublishMode,
    pub allowed_network: NetworkScope,
    pub require_durable_resume: bool,
    pub require_immediate_revocation: bool,
}

/// Record explaining why a candidate route was filtered out during planning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectedRoute {
    pub kind: TransferRouteKind,
    pub reason: String,
    pub detail: String,
}

/// Outcome of deterministic transfer route negotiation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferRouteDecision {
    pub selected: Option<TransferRouteKind>,
    pub rejected: Vec<RejectedRoute>,
    pub refusal_reason: Option<String>,
}

/// Filters candidates strictly by network scope, revocation, direction, and publish
/// guarantees before ranking surviving routes by transport tier (`LocalBinary` ->
/// `BrokerStream` -> `Rendezvous` -> `BoundedExec`).
#[must_use]
pub fn negotiate_transfer_route(
    req: &TransferNegotiationRequest,
    candidates: &[TransferRouteCandidate],
) -> TransferRouteDecision {
    let mut eligible: Vec<&TransferRouteCandidate> = Vec::new();
    let mut rejected = Vec::new();
    let mut saw_network_forbidden = false;

    for candidate in candidates {
        let caps = &candidate.capabilities;
        if !req.allowed_network.permits(caps.network_scope) {
            saw_network_forbidden = true;
            rejected.push(RejectedRoute {
                kind: candidate.kind,
                reason: reason::SW_TRANSFER_NETWORK_FORBIDDEN.as_str().to_owned(),
                detail: format!(
                    "route requires {:?} beyond allowed {:?}",
                    caps.network_scope, req.allowed_network
                ),
            });
            continue;
        }
        if req.require_immediate_revocation && !candidate.immediate_revocation {
            rejected.push(RejectedRoute {
                kind: candidate.kind,
                reason: reason::SW_TRANSFER_UNSUPPORTED.as_str().to_owned(),
                detail: "route cannot guarantee immediate mid-transfer revocation".into(),
            });
            continue;
        }
        let direction_ok = match req.direction {
            TransferDirection::Upload => caps.write_range,
            TransferDirection::Download => caps.read_range,
        };
        if !direction_ok {
            rejected.push(RejectedRoute {
                kind: candidate.kind,
                reason: reason::SW_TRANSFER_UNSUPPORTED.as_str().to_owned(),
                detail: format!("route does not support {:?} range movement", req.direction),
            });
            continue;
        }
        let publish_ok = match req.publish {
            PublishMode::ReplaceFile => match req.direction {
                // Downloads publish locally via atomic rename on the host; remote atomic_file_replace
                // is only required when publishing onto the remote machine (uploads).
                TransferDirection::Download => caps.read_range,
                TransferDirection::Upload => caps.atomic_file_replace,
            },
            PublishMode::ReplaceTree => caps.atomic_tree_swap,
            PublishMode::OverlayTree | PublishMode::StageOnly => caps.staging,
        };
        if !publish_ok {
            rejected.push(RejectedRoute {
                kind: candidate.kind,
                reason: reason::SW_TRANSFER_UNSUPPORTED.as_str().to_owned(),
                detail: format!("route cannot guarantee {:?} publication", req.publish),
            });
            continue;
        }
        if req.require_durable_resume && !caps.durable_resume {
            rejected.push(RejectedRoute {
                kind: candidate.kind,
                reason: reason::SW_TRANSFER_UNSUPPORTED.as_str().to_owned(),
                detail: "route does not support durable continuation".into(),
            });
            continue;
        }
        eligible.push(candidate);
    }

    eligible.sort_by_key(|c| c.kind);
    if let Some(best) = eligible.first() {
        return TransferRouteDecision {
            selected: Some(best.kind),
            rejected,
            refusal_reason: None,
        };
    }

    let refusal_reason = if saw_network_forbidden
        && rejected
            .iter()
            .all(|r| r.reason == reason::SW_TRANSFER_NETWORK_FORBIDDEN.as_str())
    {
        reason::SW_TRANSFER_NETWORK_FORBIDDEN.as_str().to_owned()
    } else {
        reason::SW_TRANSFER_UNSUPPORTED.as_str().to_owned()
    };
    TransferRouteDecision {
        selected: None,
        rejected,
        refusal_reason: Some(refusal_reason),
    }
}

/// One byte range inside a chunked transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ChunkRange {
    pub index: u64,
    pub offset: u64,
    pub length: u64,
}

/// Computes the maximum safe raw byte size for one base64-framed exec chunk given a
/// response ceiling and framing envelope reserve.
///
/// Returns `None` when no positive chunk size fits within the budget or `requested_raw_bytes == 0`.
/// Never exceeds `requested_raw_bytes` and never exceeds the available encoded budget.
#[must_use]
pub fn effective_exec_raw_chunk_bytes(
    requested_raw_bytes: u64,
    max_response_bytes: u64,
    envelope_reserve_bytes: u64,
) -> Option<u64> {
    if requested_raw_bytes == 0 {
        return None;
    }
    let available = max_response_bytes.saturating_sub(envelope_reserve_bytes);
    // Base64 expands 3 raw bytes into 4 encoded bytes.
    let ceiling_raw = (available / 4) * 3;
    if ceiling_raw == 0 {
        return None;
    }
    Some(requested_raw_bytes.min(ceiling_raw))
}

/// Partitions `total_bytes` into deterministic contiguous chunks of at most `chunk_bytes`.
/// A `0`-byte file produces an empty chunk list (published as an empty verified file).
#[must_use]
pub fn plan_chunks(total_bytes: u64, chunk_bytes: u64) -> Vec<ChunkRange> {
    if total_bytes == 0 {
        return Vec::new();
    }
    let step = chunk_bytes.max(1);
    let count = total_bytes.div_ceil(step);
    let mut out = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
    let mut offset = 0u64;
    let mut index = 0u64;
    while offset < total_bytes {
        let len = (total_bytes - offset).min(step);
        out.push(ChunkRange {
            index,
            offset,
            length: len,
        });
        offset += len;
        index += 1;
    }
    out
}

/// Tracks durably verified chunk indices for resumable transfers without storing file bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferResumeBitmap {
    pub total_bytes: u64,
    pub chunk_bytes: u64,
    pub expected_sha256: String,
    pub completed: BTreeSet<u64>,
}

impl TransferResumeBitmap {
    #[must_use]
    pub fn new(total_bytes: u64, chunk_bytes: u64, expected_sha256: String) -> Self {
        Self {
            total_bytes,
            chunk_bytes: chunk_bytes.max(1),
            expected_sha256,
            completed: BTreeSet::new(),
        }
    }

    /// Returns true if an existing checkpoint bitmap matches the freshly probed source file.
    #[must_use]
    pub fn matches_source(&self, total_bytes: u64, expected_sha256: &str) -> bool {
        self.total_bytes == total_bytes && self.expected_sha256 == expected_sha256
    }

    /// Marks chunk `index` durably verified on disk.
    pub fn mark_completed(&mut self, index: u64) {
        self.completed.insert(index);
    }

    /// Returns all chunk ranges not yet durably present.
    #[must_use]
    pub fn missing_chunks(&self) -> Vec<ChunkRange> {
        plan_chunks(self.total_bytes, self.chunk_bytes)
            .into_iter()
            .filter(|c| !self.completed.contains(&c.index))
            .collect()
    }

    /// Total logical bytes already durably present on disk.
    #[must_use]
    pub fn completed_bytes(&self) -> u64 {
        plan_chunks(self.total_bytes, self.chunk_bytes)
            .into_iter()
            .filter(|c| self.completed.contains(&c.index))
            .map(|c| c.length)
            .sum()
    }
}

/// Verified terminal receipt produced when a transfer commits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferReceipt {
    pub direction: TransferDirection,
    pub route: TransferRouteKind,
    pub bytes: u64,
    pub resumed_bytes: u64,
    pub chunks: u64,
    pub sha256: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_transfer_reason_is_unique_and_has_matching_hint() {
        let mut seen = BTreeSet::new();
        for r in reason::ALL {
            assert!(
                r.as_str().starts_with("SW_TRANSFER_") || r.as_str() == "SW_BROKER_BODY_LIMIT",
                "unexpected transfer reason prefix: {r}"
            );
            assert!(seen.insert(r.as_str()), "duplicate reason: {r}");
        }
        let hinted: Vec<&str> = reason::HINTS.iter().map(|h| h.reason).collect();
        let listed: Vec<&str> = reason::ALL
            .iter()
            .map(sw_kernel_types::Reason::as_str)
            .collect();
        assert_eq!(hinted, listed);
    }

    #[test]
    fn negotiation_enforces_network_scope_and_publish_guarantees_before_ranking() {
        let rendezvous = TransferRouteCandidate {
            kind: TransferRouteKind::Rendezvous,
            capabilities: TransferCapabilities {
                network_scope: NetworkScope::ApprovedNetwork,
                atomic_tree_swap: true,
                ..TransferCapabilities::bounded_exec_baseline(4)
            },
            immediate_revocation: false,
        };
        let exec = TransferRouteCandidate {
            kind: TransferRouteKind::BoundedExec,
            capabilities: TransferCapabilities::bounded_exec_baseline(2),
            immediate_revocation: true,
        };

        // Air-gapped ExistingControlOnly must reject Rendezvous and pick BoundedExec.
        let decision = negotiate_transfer_route(
            &TransferNegotiationRequest {
                direction: TransferDirection::Download,
                publish: PublishMode::ReplaceFile,
                allowed_network: NetworkScope::ExistingControlOnly,
                require_durable_resume: true,
                require_immediate_revocation: true,
            },
            &[rendezvous.clone(), exec.clone()],
        );
        assert_eq!(decision.selected, Some(TransferRouteKind::BoundedExec));
        assert_eq!(decision.rejected.len(), 1);
        assert_eq!(
            decision.rejected[0].reason,
            reason::SW_TRANSFER_NETWORK_FORBIDDEN.as_str()
        );

        // Requesting ReplaceTree refuses BoundedExec (atomic_tree_swap=false) and rejects Rendezvous under LocalOnly.
        let tree_decision = negotiate_transfer_route(
            &TransferNegotiationRequest {
                direction: TransferDirection::Upload,
                publish: PublishMode::ReplaceTree,
                allowed_network: NetworkScope::LocalOnly,
                require_durable_resume: false,
                require_immediate_revocation: false,
            },
            &[rendezvous, exec],
        );
        assert_eq!(tree_decision.selected, None);
        assert_eq!(
            tree_decision.refusal_reason.as_deref(),
            Some(reason::SW_TRANSFER_NETWORK_FORBIDDEN.as_str())
        );
    }

    #[test]
    fn negotiation_prefers_local_binary_then_broker_stream_then_rendezvous_then_exec() {
        let make = |kind: TransferRouteKind, scope: NetworkScope| TransferRouteCandidate {
            kind,
            capabilities: TransferCapabilities {
                network_scope: scope,
                ..TransferCapabilities::bounded_exec_baseline(4)
            },
            immediate_revocation: true,
        };
        let req = TransferNegotiationRequest {
            direction: TransferDirection::Download,
            publish: PublishMode::ReplaceFile,
            allowed_network: NetworkScope::ApprovedNetwork,
            require_durable_resume: true,
            require_immediate_revocation: true,
        };
        let chosen = negotiate_transfer_route(
            &req,
            &[
                make(
                    TransferRouteKind::BoundedExec,
                    NetworkScope::ExistingControlOnly,
                ),
                make(TransferRouteKind::Rendezvous, NetworkScope::ApprovedNetwork),
                make(
                    TransferRouteKind::BrokerStream,
                    NetworkScope::ExistingControlOnly,
                ),
                make(TransferRouteKind::LocalBinary, NetworkScope::LocalOnly),
            ],
        );
        assert_eq!(chosen.selected, Some(TransferRouteKind::LocalBinary));
    }

    #[test]
    fn chunk_planning_and_resume_bitmap_cover_zero_boundary_and_large_files() {
        assert!(plan_chunks(0, DEFAULT_EXEC_CHUNK_BYTES).is_empty());

        let exact = plan_chunks(DEFAULT_EXEC_CHUNK_BYTES, DEFAULT_EXEC_CHUNK_BYTES);
        assert_eq!(exact.len(), 1);
        assert_eq!(exact[0].length, DEFAULT_EXEC_CHUNK_BYTES);

        // 30 MiB + 17 bytes -> 61 chunks of 512 KiB (last chunk 17 bytes).
        let thirty_mib = 30 * 1024 * 1024 + 17;
        let chunks = plan_chunks(thirty_mib, DEFAULT_EXEC_CHUNK_BYTES);
        assert_eq!(chunks.len(), 61);
        assert_eq!(chunks.last().unwrap().length, 17);
        assert_eq!(chunks.iter().map(|c| c.length).sum::<u64>(), thirty_mib);

        // 1 GiB -> 2048 chunks of 512 KiB.
        let one_gib = 1024 * 1024 * 1024;
        assert_eq!(plan_chunks(one_gib, DEFAULT_EXEC_CHUNK_BYTES).len(), 2048);

        // Resume bitmap tracks only missing chunks and rejects changed source SHA.
        let mut bm = TransferResumeBitmap::new(thirty_mib, DEFAULT_EXEC_CHUNK_BYTES, "abc".into());
        bm.mark_completed(0);
        bm.mark_completed(1);
        assert_eq!(bm.missing_chunks().len(), 59);
        assert_eq!(bm.completed_bytes(), 2 * DEFAULT_EXEC_CHUNK_BYTES);
        assert!(bm.matches_source(thirty_mib, "abc"));
        assert!(!bm.matches_source(thirty_mib, "def"));
    }

    #[test]
    fn exec_chunk_ceiling_stays_safely_below_broker_limit() {
        let raw = effective_exec_raw_chunk_bytes(
            DEFAULT_EXEC_CHUNK_BYTES,
            DEFAULT_BROKER_BUFFERED_LIMIT_BYTES,
            EXEC_RESPONSE_ENVELOPE_RESERVE_BYTES,
        );
        assert_eq!(raw, Some(DEFAULT_EXEC_CHUNK_BYTES));
        // Under a tight 256 KiB response ceiling, raw chunk shrinks to 3/4*(256 KiB - 64 KiB).
        let tight = effective_exec_raw_chunk_bytes(
            DEFAULT_EXEC_CHUNK_BYTES,
            256 * 1024,
            EXEC_RESPONSE_ENVELOPE_RESERVE_BYTES,
        )
        .expect("fits");
        assert_eq!(tight, 144 * 1024);
        assert!(tight * 4 / 3 + EXEC_RESPONSE_ENVELOPE_RESERVE_BYTES <= 256 * 1024);
        // Zero remaining budget returns None instead of exceeding the cap.
        assert_eq!(
            effective_exec_raw_chunk_bytes(
                DEFAULT_EXEC_CHUNK_BYTES,
                EXEC_RESPONSE_ENVELOPE_RESERVE_BYTES,
                EXEC_RESPONSE_ENVELOPE_RESERVE_BYTES,
            ),
            None
        );
        assert_eq!(
            effective_exec_raw_chunk_bytes(0, DEFAULT_BROKER_BUFFERED_LIMIT_BYTES, 0),
            None
        );
        // Never promotes a small request above requested_raw_bytes.
        assert_eq!(
            effective_exec_raw_chunk_bytes(
                1,
                DEFAULT_BROKER_BUFFERED_LIMIT_BYTES,
                EXEC_RESPONSE_ENVELOPE_RESERVE_BYTES,
            ),
            Some(1)
        );
    }
}
