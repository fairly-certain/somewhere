//! Pure deterministic planner for incremental content-addressed tree sync.
//!
//! Performs case-folding and Unicode NFC/NFD collision checks, 3-way conflict detection against
//! a recorded baseline, and safe deletion planning without performing any I/O.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};

use crate::error::{ProviderError, ProviderRefusal};
use crate::file_transfer::{normalize_sha256_hex, validate_transfer_mode, validate_transfer_path};
use crate::guest_cas::{
    CasConflictPolicy, GuestCasApplyFile, GuestCasConflict, GuestCasDeleteEntry,
    GuestCasManifestEntry,
};
use crate::identity::Action;
use crate::transfer::reason as transfer_reason;

/// Recorded baseline mapping canonical relative path -> lowercase 64-hex SHA-256.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CasSyncBaseline {
    #[serde(default)]
    pub entries: BTreeMap<String, String>,
}

/// Deterministic incremental sync plan produced by [`plan_cas_sync`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CasSyncPlan {
    /// Files that must be written (or written as `.sw-conflict-<sha8>` under `KeepBoth`).
    pub writes: Vec<GuestCasApplyFile>,
    /// Number of source files whose content and mode already match the target.
    pub unchanged: u32,
    /// Target files eligible for verified deletion.
    pub deletes: Vec<GuestCasDeleteEntry>,
    /// Detected 3-way conflicts (populated for all policies; blocks apply when `Fail`).
    pub conflicts: Vec<GuestCasConflict>,
    /// Unique chunk digests referenced by `writes` that are not already present on the target.
    pub needed_chunks: Vec<String>,
    /// Total source payload bytes across the tree.
    pub total_source_bytes: u64,
    /// Estimated payload bytes to transfer for `writes` before deduplicating against guest CAS.
    pub planned_write_bytes: u64,
}

/// Canonicalises arbitrary Unicode sequences to standard NFC and folds case so cross-platform
/// collisions (macOS APFS NFD vs Linux ext4 NFC, `č` vs `c\u030C`, `Readme.md` vs `readme.md`,
/// `FOO` vs `foo/bar`) are detected deterministically.
fn canonical_collision_key(path: &str) -> String {
    let normalizer = icu_normalizer::ComposingNormalizerBorrowed::new_nfc();
    normalizer.normalize(path).to_lowercase()
}

/// Validates every relative path and refuses duplicate, directory-prefix, case-folding, or
/// Unicode NFC/NFD collisions across `paths`.
pub fn check_tree_path_collisions<'a>(
    paths: impl IntoIterator<Item = &'a str>,
    machine: &str,
) -> Result<(), ProviderError> {
    let mut exact = BTreeSet::new();
    let mut dirs = BTreeSet::new();
    let mut folded: HashMap<String, String> = HashMap::new();

    for raw in paths {
        let clean = validate_transfer_path(raw, machine)?;
        if clean.starts_with('/') {
            return Err(ProviderRefusal::new(
                transfer_reason::SW_TRANSFER_PATH_UNSAFE,
                format!("tree sync path {raw:?} must be relative"),
            )
            .action(Action::EXEC)
            .resource(machine)
            .into());
        }
        if !exact.insert(clean.clone()) {
            return Err(ProviderRefusal::new(
                transfer_reason::SW_TRANSFER_PATH_UNSAFE,
                format!("duplicate tree sync path {clean:?}"),
            )
            .action(Action::EXEC)
            .resource(machine)
            .into());
        }
        let key = canonical_collision_key(&clean);
        if let Some(prev) = folded.insert(key, clean.clone())
            && prev != clean
        {
            return Err(ProviderRefusal::new(
                transfer_reason::SW_TRANSFER_PATH_UNSAFE,
                format!("paths {prev:?} and {clean:?} collide under case or Unicode normalisation"),
            )
            .action(Action::EXEC)
            .resource(machine)
            .into());
        }
        let parts: Vec<&str> = clean.split('/').collect();
        for i in 1..parts.len() {
            dirs.insert(canonical_collision_key(&parts[..i].join("/")));
        }
    }

    for path in &exact {
        if dirs.contains(&canonical_collision_key(path)) {
            return Err(ProviderRefusal::new(
                transfer_reason::SW_TRANSFER_PATH_UNSAFE,
                format!("path {path:?} collides with a parent directory in the same tree"),
            )
            .action(Action::EXEC)
            .resource(machine)
            .into());
        }
    }
    Ok(())
}

/// Builds a deterministic 3-way incremental CAS sync plan from `source`, `target`, and `baseline`.
pub fn plan_cas_sync(
    machine: &str,
    source: &[GuestCasManifestEntry],
    target: &[GuestCasManifestEntry],
    baseline: &CasSyncBaseline,
    conflict_policy: CasConflictPolicy,
    allow_delete: bool,
) -> Result<CasSyncPlan, ProviderError> {
    check_tree_path_collisions(source.iter().map(|e| e.path.as_str()), machine)?;
    check_tree_path_collisions(target.iter().map(|e| e.path.as_str()), machine)?;

    let mut target_by_path: BTreeMap<&str, &GuestCasManifestEntry> = BTreeMap::new();
    let mut target_chunks: BTreeSet<&str> = BTreeSet::new();
    for entry in target {
        target_by_path.insert(entry.path.as_str(), entry);
        for c in &entry.chunks {
            target_chunks.insert(c.as_str());
        }
    }

    let mut source_paths: BTreeSet<&str> = BTreeSet::new();
    let mut writes = Vec::new();
    let mut conflicts = Vec::new();
    let mut needed_seen = BTreeSet::new();
    let mut needed_chunks = Vec::new();
    let mut unchanged = 0u32;
    let mut total_source_bytes = 0u64;
    let mut planned_write_bytes = 0u64;

    for src in source {
        source_paths.insert(src.path.as_str());
        let src_sha = normalize_sha256_hex(&src.sha256, machine)?;
        let src_mode = validate_transfer_mode(src.mode, machine)?;
        let desired_mode = if src_mode == 0 { 0o644 } else { src_mode };
        for digest in &src.chunks {
            let _ = normalize_sha256_hex(digest, machine)?;
        }
        total_source_bytes = total_source_bytes.saturating_add(src.size);

        let base_sha = baseline
            .entries
            .get(&src.path)
            .map(|b| normalize_sha256_hex(b, machine))
            .transpose()?;

        if let Some(dst) = target_by_path.get(src.path.as_str()) {
            let dst_sha = normalize_sha256_hex(&dst.sha256, machine)?;
            let dst_mode = if (dst.mode & 0o777) == 0 {
                0o644
            } else {
                dst.mode & 0o777
            };
            if dst_sha == src_sha && dst_mode == desired_mode {
                unchanged = unchanged.saturating_add(1);
                continue;
            }
            let is_conflict = match conflict_policy {
                CasConflictPolicy::Overwrite => false,
                CasConflictPolicy::Fail | CasConflictPolicy::KeepBoth => match &base_sha {
                    None => true,
                    Some(base) => base != &dst_sha,
                },
            };
            if is_conflict {
                let reason = if base_sha.is_none() {
                    "target_exists"
                } else {
                    "target_modified"
                };
                conflicts.push(GuestCasConflict {
                    path: src.path.clone(),
                    reason: reason.to_owned(),
                    target_sha256: Some(dst_sha),
                });
                if conflict_policy == CasConflictPolicy::Fail {
                    continue;
                }
            }
        }

        planned_write_bytes = planned_write_bytes.saturating_add(src.size);
        for digest in &src.chunks {
            if !target_chunks.contains(digest.as_str()) && needed_seen.insert(digest.clone()) {
                needed_chunks.push(digest.clone());
            }
        }
        writes.push(GuestCasApplyFile {
            path: src.path.clone(),
            size: src.size,
            mode: desired_mode,
            sha256: src_sha,
            chunks: src.chunks.clone(),
            base_sha256: base_sha,
        });
    }

    let mut deletes = Vec::new();
    if allow_delete {
        for (base_path, raw_base_sha) in &baseline.entries {
            if source_paths.contains(base_path.as_str()) {
                continue;
            }
            let base_sha = normalize_sha256_hex(raw_base_sha, machine)?;
            let Some(dst) = target_by_path.get(base_path.as_str()) else {
                continue;
            };
            let dst_sha = normalize_sha256_hex(&dst.sha256, machine)?;
            if conflict_policy != CasConflictPolicy::Overwrite && dst_sha != base_sha {
                conflicts.push(GuestCasConflict {
                    path: base_path.clone(),
                    reason: "delete_modified".to_owned(),
                    target_sha256: Some(dst_sha),
                });
                continue;
            }
            deletes.push(GuestCasDeleteEntry {
                path: base_path.clone(),
                base_sha256: base_sha,
            });
        }
    }

    Ok(CasSyncPlan {
        writes,
        unchanged,
        deletes,
        conflicts,
        needed_chunks,
        total_source_bytes,
        planned_write_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::file_transfer::sha256_hex;

    fn entry(path: &str, data: &[u8]) -> GuestCasManifestEntry {
        let sha = sha256_hex(data);
        GuestCasManifestEntry {
            path: path.to_owned(),
            size: data.len() as u64,
            mode: 0o644,
            sha256: sha.clone(),
            chunks: if data.is_empty() { vec![] } else { vec![sha] },
        }
    }

    /// The collision check makes a single input pass: 50k unique paths cost one visit each,
    /// and a collision planted at the very last index is still detected on that same pass.
    ///
    /// Counting iterator `.next()` calls proves the input is read once; it does not prove the
    /// hash-table work inside the check is O(n).
    #[test]
    fn cas_sync_plan_handles_50k_paths_in_a_single_input_pass_and_detects_late_case_collision() {
        const N: usize = 50_000;
        let paths: Vec<String> = (0..N).map(|i| format!("f{i:05}.txt")).collect();

        let mut visited = 0usize;
        check_tree_path_collisions(
            paths.iter().map(String::as_str).inspect(|_| visited += 1),
            "m1",
        )
        .expect("50k unique paths must be accepted");
        assert_eq!(
            visited, N,
            "the check visited {visited} of {N} unique paths"
        );

        let mut with_duplicate = paths.clone();
        with_duplicate[N - 1] = paths[0].clone();
        let mut visited = 0usize;
        let err = check_tree_path_collisions(
            with_duplicate
                .iter()
                .map(String::as_str)
                .inspect(|_| visited += 1),
            "m1",
        )
        .expect_err("a duplicate path must be refused");
        assert!(
            err.to_string().contains("duplicate tree sync path"),
            "{err}"
        );
        assert_eq!(
            visited,
            N,
            "a collision at index {} was only caught after {visited} visits",
            N - 1
        );
    }

    #[test]
    fn refuses_case_and_unicode_nfc_nfd_collisions() {
        assert!(check_tree_path_collisions(["Readme.md", "readme.md"], "m1").is_err());
        assert!(
            check_tree_path_collisions(["note-\u{00e9}.txt", "note-e\u{0301}.txt"], "m1").is_err()
        );
        // M1: full Unicode NFC normalization (e.g. č vs c + combining caron)
        assert!(
            check_tree_path_collisions(["note-\u{010d}.txt", "note-c\u{030c}.txt"], "m1").is_err()
        );
        // M1: directory prefix comparison uses the same case/Unicode folding
        assert!(check_tree_path_collisions(["dir", "dir/file.txt"], "m1").is_err());
        assert!(check_tree_path_collisions(["FOO", "foo/bar"], "m1").is_err());
        assert!(check_tree_path_collisions(["a.txt", "sub/b.txt"], "m1").is_ok());
    }

    #[test]
    fn plans_zero_writes_on_unchanged_and_safe_deletes_only() {
        let a = entry("a.txt", b"alpha");
        let b = entry("b.txt", b"beta");
        let untracked = entry("target-only.txt", b"keep");
        let baseline = CasSyncBaseline {
            entries: BTreeMap::from([
                ("a.txt".into(), a.sha256.clone()),
                ("b.txt".into(), b.sha256.clone()),
            ]),
        };

        // Repeat unchanged: 0 writes, 0 needed chunks, 2 unchanged
        let same = plan_cas_sync(
            "m1",
            &[a.clone(), b.clone()],
            &[a.clone(), b.clone(), untracked.clone()],
            &baseline,
            CasConflictPolicy::Fail,
            true,
        )
        .unwrap();
        assert!(same.writes.is_empty());
        assert!(same.needed_chunks.is_empty());
        assert!(same.deletes.is_empty());
        assert_eq!(same.unchanged, 2);

        // Delete b.txt locally while leaving target-only.txt untracked -> deletes only b.txt!
        let del = plan_cas_sync(
            "m1",
            std::slice::from_ref(&a),
            &[a.clone(), b.clone(), untracked],
            &baseline,
            CasConflictPolicy::Fail,
            true,
        )
        .unwrap();
        assert_eq!(del.deletes.len(), 1);
        assert_eq!(del.deletes[0].path, "b.txt");
        assert!(del.conflicts.is_empty());
    }
}
