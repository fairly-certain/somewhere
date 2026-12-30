//! Content-addressed replica artifact cache and reference ownership (F28).
//!
//! Replica artifacts are deduplicated globally by their content digest (`sha256:...`) so
//! repeated inventory reads with identical content never store duplicate payload copies, while
//! per-`(operation, seq, ref)` ownership links allow authority compaction tombstones and
//! settled non-recurring Operations to reclaim obsolete blobs deterministically.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use sw_contract::ReplicatedArtifact;
use sw_kernel::{Body, EvidenceId, OperationId, Seq};

use super::DecodedFrame;

/// Summary statistics for a replica's content-addressed artifact store.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ArtifactStats {
    pub blobs: usize,
    pub refs: usize,
    pub blob_bytes: usize,
}

/// What recording one `(operation, seq, ref, digest)` link changed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RecordOutcome {
    pub blob_added: bool,
    pub ref_added: bool,
    /// True when neither the incoming page nor the local content-addressed cache holds `digest`.
    pub missing_blob: bool,
}

/// Content-addressed artifact storage held by one [`super::Replica`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ReplicaArtifacts {
    /// Distinct artifact bodies keyed by canonical content digest (`sha256:<64-hex>`).
    blobs: BTreeMap<String, Value>,
    /// Ownership links: `(operation, seq, ref)` -> `digest`.
    refs: BTreeMap<(OperationId, Seq, String), String>,
    /// Reverse lookup: `ref` -> `digest` for currently referenced artifacts.
    by_ref: BTreeMap<String, String>,
}

impl ReplicaArtifacts {
    /// Computes a canonical content digest fallback for a JSON artifact body.
    pub(crate) fn fallback_digest(body: &Value) -> String {
        crate::blobs::compute_digest(body.to_string().as_bytes())
    }

    /// Records a reference from `(operation, seq, reference)` to `digest`, storing `body` once
    /// if `digest` is not yet cached. Never records a dangling link if the blob is absent.
    pub fn record(
        &mut self,
        operation: OperationId,
        seq: Seq,
        reference: &str,
        digest: &str,
        body: Option<&Value>,
    ) -> RecordOutcome {
        let mut outcome = RecordOutcome::default();
        if let Some(body) = body {
            if !self.blobs.contains_key(digest) {
                self.blobs.insert(digest.to_owned(), body.clone());
                outcome.blob_added = true;
            }
        } else if !self.blobs.contains_key(digest) {
            outcome.missing_blob = true;
            return outcome;
        }
        let key = (operation, seq, reference.to_owned());
        let changed = self.refs.get(&key).map(String::as_str) != Some(digest);
        if changed {
            self.refs.insert(key, digest.to_owned());
            outcome.ref_added = true;
        }
        self.by_ref.insert(reference.to_owned(), digest.to_owned());
        outcome
    }

    /// Looks up a cached artifact body by `digest` first, falling back to `reference`.
    pub fn get(&self, reference: &str, digest: Option<&str>) -> Option<&Value> {
        if let Some(digest) = digest
            && let Some(body) = self.blobs.get(digest)
        {
            return Some(body);
        }
        self.by_ref
            .get(reference)
            .and_then(|digest| self.blobs.get(digest))
    }

    /// Looks up a cached blob by its content digest.
    pub fn blob(&self, digest: &str) -> Option<&Value> {
        self.blobs.get(digest)
    }

    /// All distinct `(digest, body)` blobs held.
    pub fn blobs(&self) -> impl Iterator<Item = (&str, &Value)> {
        self.blobs.iter().map(|(d, v)| (d.as_str(), v))
    }

    /// All `(operation, seq, ref, digest)` ownership links held.
    pub fn refs(&self) -> impl Iterator<Item = (OperationId, Seq, &str, &str)> {
        self.refs
            .iter()
            .map(|((op, seq, reference), digest)| (*op, *seq, reference.as_str(), digest.as_str()))
    }

    /// Applies an authority compaction tombstone to `operation`, deleting links for tombstoned
    /// sequences and garbage-collecting any blobs that no remaining link references.
    /// Returns the list of garbage-collected content digests.
    pub fn tombstone(
        &mut self,
        operation: OperationId,
        deleted: impl Fn(Seq) -> bool,
    ) -> Vec<String> {
        let before = self.refs.len();
        self.refs
            .retain(|(op, seq, _), _| !(*op == operation && deleted(*seq)));
        if self.refs.len() == before {
            return Vec::new();
        }
        self.gc_orphans()
    }

    /// Removes all artifact ownership links for a settled non-recurring `operation` and
    /// garbage-collects any blobs that no remaining link references.
    pub fn drop_operation(&mut self, operation: OperationId) -> Vec<String> {
        let before = self.refs.len();
        self.refs.retain(|(op, _, _), _| *op != operation);
        if self.refs.len() == before {
            return Vec::new();
        }
        self.gc_orphans()
    }

    /// Clears all blobs and links (e.g. on full snapshot reset).
    pub fn clear(&mut self) {
        self.blobs.clear();
        self.refs.clear();
        self.by_ref.clear();
    }

    /// Restores blobs and ownership links from `swd.replicas.db`.
    pub fn restore(
        &mut self,
        blobs: BTreeMap<String, Value>,
        refs: Vec<(OperationId, Seq, String, String)>,
    ) {
        self.clear();
        self.blobs = blobs;
        for (op, seq, reference, digest) in refs {
            self.by_ref.insert(reference.clone(), digest.clone());
            self.refs.insert((op, seq, reference), digest);
        }
    }

    /// Current distinct-blob count, reference-link count, and total JSON byte footprint.
    pub fn stats(&self) -> ArtifactStats {
        let blob_bytes = self.blobs.values().map(|v| v.to_string().len()).sum();
        ArtifactStats {
            blobs: self.blobs.len(),
            refs: self.refs.len(),
            blob_bytes,
        }
    }

    fn gc_orphans(&mut self) -> Vec<String> {
        let mut live_digests: BTreeSet<String> = BTreeSet::new();
        self.by_ref.clear();
        for ((_, _, reference), digest) in &self.refs {
            live_digests.insert(digest.clone());
            self.by_ref.insert(reference.clone(), digest.clone());
        }
        let mut reclaimed = Vec::new();
        self.blobs.retain(|digest, _| {
            if live_digests.contains(digest) {
                true
            } else {
                reclaimed.push(digest.clone());
                false
            }
        });
        reclaimed
    }
}

/// Indexed view of one replication page's shipped artifacts by both `ref` and content digest.
#[derive(Debug, Default)]
pub(crate) struct PageArtifactIndex<'a> {
    by_ref: BTreeMap<&'a str, &'a Value>,
    by_digest: BTreeMap<String, &'a Value>,
}

impl<'a> PageArtifactIndex<'a> {
    /// Indexes `artifacts` by `ref` and by any `ArtifactRef.content` declared on `frames`
    /// (falling back to SHA-256 of the JSON text when no frame names that ref).
    pub(crate) fn build(frames: &[&DecodedFrame], artifacts: &'a [ReplicatedArtifact]) -> Self {
        let mut by_ref: BTreeMap<&'a str, &'a Value> = BTreeMap::new();
        for art in artifacts {
            by_ref.insert(art.ref_.as_str(), &art.body);
        }
        let mut by_digest: BTreeMap<String, &'a Value> = BTreeMap::new();
        let mut indexed_refs: BTreeSet<&'a str> = BTreeSet::new();
        for frame in frames {
            if let Body::Result(result) = &frame.entry.body {
                for art in &result.artifacts {
                    let ref_str = art.reference.to_string();
                    if let Some((&k, &body)) = by_ref.get_key_value(ref_str.as_str()) {
                        by_digest.insert(art.content.to_string(), body);
                        indexed_refs.insert(k);
                    }
                }
            }
        }
        for art in artifacts {
            if !indexed_refs.contains(art.ref_.as_str()) {
                by_digest
                    .entry(ReplicaArtifacts::fallback_digest(&art.body))
                    .or_insert(&art.body);
            }
        }
        Self { by_ref, by_digest }
    }

    /// Indexes owned `frames` (used during snapshot ingestion).
    pub(crate) fn build_owned(
        frames: &[DecodedFrame],
        artifacts: &'a [ReplicatedArtifact],
    ) -> Self {
        let refs: Vec<&DecodedFrame> = frames.iter().collect();
        Self::build(&refs, artifacts)
    }

    /// Looks up a body shipped in this page by `reference` first, then by `digest`.
    pub(crate) fn get(&self, reference: &str, digest: Option<&str>) -> Option<&'a Value> {
        self.by_ref
            .get(reference)
            .copied()
            .or_else(|| digest.and_then(|d| self.by_digest.get(d).copied()))
    }
}

/// Outcome of ingesting all artifact references declared on a replicated frame.
#[derive(Debug, Default)]
pub(crate) struct IngestOutcome {
    pub(crate) new_blobs: Vec<String>,
    pub(crate) new_refs: Vec<(OperationId, Seq, String, String)>,
    /// Set when the result requires an artifact body (e.g. `output_artifact` or empty inline
    /// output with listed artifacts) that is absent from both the page and the replica cache.
    pub(crate) missing_required: Option<String>,
}

/// Preflights all admitted frames against `store` and `page_index` before mutating any replica
/// state so a missing required artifact refuses the page atomically.
pub(crate) fn preflight_page_artifacts(
    store: &ReplicaArtifacts,
    frames: &[&DecodedFrame],
    page_index: &PageArtifactIndex<'_>,
    heartbeat: &str,
) -> Option<(u64, String)> {
    let mut introduced_digests: BTreeSet<String> = BTreeSet::new();
    for frame in frames {
        if frame.capability.as_str() == heartbeat {
            continue;
        }
        let Body::Result(result) = &frame.entry.body else {
            continue;
        };
        let needs_artifact = result.output_artifact.is_some() || result.output.is_empty();
        for art in &result.artifacts {
            let ref_str = art.reference.to_string();
            let digest = art.content.to_string();
            if page_index.get(&ref_str, Some(&digest)).is_some() {
                introduced_digests.insert(digest);
                continue;
            }
            if store.blob(&digest).is_some() || introduced_digests.contains(&digest) {
                continue;
            }
            let is_required = result.output_artifact == Some(art.reference) || needs_artifact;
            if is_required {
                return Some((frame.seq, format!("{ref_str} ({digest})")));
            }
        }
    }
    None
}

/// Records any artifacts referenced by `frame` into `store`, returning newly added digests,
/// newly added `(operation, seq, ref, digest)` links, and whether a required body was missing.
pub(crate) fn ingest_frame_artifacts(
    store: &mut ReplicaArtifacts,
    frame: &DecodedFrame,
    page_index: &PageArtifactIndex<'_>,
) -> IngestOutcome {
    let Body::Result(result) = &frame.entry.body else {
        return IngestOutcome::default();
    };
    let mut out = IngestOutcome::default();
    let needs_artifact = result.output_artifact.is_some() || result.output.is_empty();
    for art in &result.artifacts {
        let ref_str = art.reference.to_string();
        let digest = art.content.to_string();
        let body = page_index.get(&ref_str, Some(&digest));
        let outcome = store.record(frame.operation, frame.entry.seq, &ref_str, &digest, body);
        if outcome.missing_blob {
            let is_required = result.output_artifact == Some(art.reference) || needs_artifact;
            if is_required && out.missing_required.is_none() {
                out.missing_required = Some(format!("{ref_str} ({digest})"));
            }
            continue;
        }
        if outcome.blob_added {
            out.new_blobs.push(digest.clone());
        }
        if outcome.ref_added {
            out.new_refs
                .push((frame.operation, frame.entry.seq, ref_str, digest));
        }
    }
    out
}

/// Resolves an artifact by `EvidenceId` for `frame` from the current page or the replica's
/// content-addressed cache.
pub(crate) fn resolve_artifact(
    store: &ReplicaArtifacts,
    frame: &DecodedFrame,
    page_index: &PageArtifactIndex<'_>,
    reference: EvidenceId,
) -> Option<Value> {
    let ref_str = reference.to_string();
    let digest = match &frame.entry.body {
        Body::Result(result) => result
            .artifacts
            .iter()
            .find(|a| a.reference == reference)
            .map(|a| a.content.to_string()),
        _ => None,
    };
    if let Some(body) = page_index.get(&ref_str, digest.as_deref()) {
        return Some(body.clone());
    }
    store.get(&ref_str, digest.as_deref()).cloned()
}
