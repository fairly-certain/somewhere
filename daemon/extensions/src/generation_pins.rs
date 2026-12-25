//! Which Generation of each bundle a Context last started, kept beside the extensions' work so a
//! restart brings the same one back, and moved on when a newer one has been installed since.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use sw_digest::{Bundle as BundleKind, Digest};
use sw_kernel::ContextId;

use crate::modules::Modules;

/// Directory name inside `settings.work` (when `work` is not `<state>/extensions`) or file
/// suffix beside `settings.work` persisting the last started Generation digest per
/// `(bundle_id, ContextId)` so restart restores each Context's exact Generation.
pub(crate) const CONTEXT_GENERATIONS_FILE: &str = ".context-generations";

fn context_generations_path(work_dir: &Path) -> std::path::PathBuf {
    if work_dir.file_name().and_then(|n| n.to_str()) == Some("extensions") {
        work_dir.with_file_name("extensions-context-generations.json")
    } else {
        work_dir.join(CONTEXT_GENERATIONS_FILE).join("state.json")
    }
}

type Pins = BTreeMap<(String, ContextId), Digest<BundleKind>>;
type ActiveByBundle = BTreeMap<String, Digest<BundleKind>>;

/// The key beside a bundle's Contexts that holds the `.current` Generation its pins were recorded
/// under. `@` is no Context ID, so a daemon that predates it skips the entry.
const RECORDED_UNDER: &str = "@current";

/// The sidecar's pins, and the `.current` Generation each bundle's pins were recorded under.
fn read_context_generations(work_dir: &Path) -> (Pins, ActiveByBundle) {
    let (mut pins, mut under) = (Pins::new(), ActiveByBundle::new());
    let Ok(text) = std::fs::read_to_string(context_generations_path(work_dir)) else {
        return (pins, under);
    };
    let Ok(raw) = serde_json::from_str::<BTreeMap<String, BTreeMap<String, String>>>(&text) else {
        return (pins, under);
    };
    for (bundle, by_ctx) in raw {
        for (ctx_str, digest_str) in by_ctx {
            let Ok(digest) = digest_str.parse::<Digest<BundleKind>>() else {
                continue;
            };
            if ctx_str == RECORDED_UNDER {
                under.insert(bundle.clone(), digest);
            } else if let Ok(ctx) = ctx_str.parse::<ContextId>() {
                pins.insert((bundle.clone(), ctx), digest);
            }
        }
    }
    (pins, under)
}

/// Loads persisted per-`(bundle_id, ContextId)` Generations from the extensions state sidecar.
#[cfg(test)]
pub(crate) fn load_context_generations(work_dir: &Path) -> Pins {
    read_context_generations(work_dir).0
}

/// Loads the persisted pins as they stand against `active`, each bundle's `.current` on disk now.
///
/// Every start records a pin, so one that matched `.current` when it was recorded only followed
/// it: an install since then moves it, or `sw provider install` would never take effect. A pin
/// that differed from `.current` was a person's choice of an older Generation, and stays. A
/// sidecar from before [`RECORDED_UNDER`] cannot tell the two apart, so its default Context,
/// where unpinned starts run, follows and its named Contexts stay.
pub(crate) fn load_pins_following(work_dir: &Path, active: &ActiveByBundle) -> Pins {
    let (mut pins, under) = read_context_generations(work_dir);
    for ((bundle, ctx), pinned) in &mut pins {
        let Some(now) = active.get(bundle) else {
            continue;
        };
        let followed = under
            .get(bundle)
            .map_or_else(|| ctx.is_default(), |then| then == pinned);
        if followed && pinned != now {
            tracing::info!(%bundle, context = %ctx, from = %pinned, to = %now, "module.pin_followed_current");
            *pinned = *now;
        }
    }
    pins
}

static SNAPSHOT_SEQ: AtomicU64 = AtomicU64::new(0);

fn persist_context_generations(work_dir: &Path, map: &Pins, active: &ActiveByBundle) {
    let mut nested: BTreeMap<&str, BTreeMap<&str, String>> = BTreeMap::new();
    for ((bundle, ctx), digest) in map {
        nested
            .entry(bundle.as_str())
            .or_default()
            .insert(ctx.as_str(), digest.to_string());
    }
    for (bundle, by_ctx) in &mut nested {
        if let Some(digest) = active.get(*bundle) {
            by_ctx.insert(RECORDED_UNDER, digest.to_string());
        }
    }
    let Ok(bytes) = serde_json::to_vec(&nested) else {
        return;
    };
    let path = context_generations_path(work_dir);
    if let Some(parent) = path.parent()
        && std::fs::create_dir_all(parent).is_err()
    {
        return;
    }
    let seq = SNAPSHOT_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("tmp.{}.{seq}", std::process::id()));
    if let Err(err) = crate::upgrade_stage::write_atomic_via(&path, &tmp, &bytes) {
        tracing::debug!(path = %path.display(), %err, "context_generations.persist_skipped");
    }
}

/// In-memory `(bundle_id, ContextId) -> Digest` map with lock-free-I/O atomic persistence
/// (`P5`: disk writes run on a snapshot after dropping the in-memory map lock, serialized by
/// `io` and coalesced by monotonic `seq`).
#[derive(Debug)]
pub(crate) struct ContextGenerations {
    map: Mutex<BTreeMap<(String, ContextId), Digest<BundleKind>>>,
    seq: AtomicU64,
    io: Mutex<()>,
}

/// The pins kept beside `work_dir`, moved on where `active` has a newer install.
pub(crate) fn open(work_dir: &Path, active: &ActiveByBundle) -> ContextGenerations {
    ContextGenerations {
        map: Mutex::new(load_pins_following(work_dir, active)),
        seq: AtomicU64::new(0),
        io: Mutex::new(()),
    }
}

impl ContextGenerations {
    fn flush_if_latest(&self, work_dir: &Path, snapshot: &Pins, active: &ActiveByBundle, seq: u64) {
        let _io = self.io.lock().unwrap_or_else(PoisonError::into_inner);
        if self.seq.load(Ordering::Acquire) != seq {
            return;
        }
        persist_context_generations(work_dir, snapshot, active);
    }

    pub(crate) fn snapshot(&self) -> Vec<((String, ContextId), Digest<BundleKind>)> {
        self.map
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect()
    }
}

impl Modules {
    /// Every bundle's `.current` Generation, as this host knows it.
    fn active_snapshot(&self) -> ActiveByBundle {
        self.active_generations
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Records the last started Generation digest for `(bundle, context)` and persists a
    /// snapshot outside the in-memory `context_generations` lock (`P5`).
    pub(crate) fn record_context_generation(
        &self,
        bundle: &str,
        context: &ContextId,
        digest: Digest<BundleKind>,
    ) {
        let (snapshot, seq) = {
            let mut map = self
                .context_generations
                .map
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            map.insert((bundle.to_owned(), context.clone()), digest);
            let seq = self.context_generations.seq.fetch_add(1, Ordering::AcqRel) + 1;
            (map.clone(), seq)
        };
        self.context_generations.flush_if_latest(
            &self.settings.work,
            &snapshot,
            &self.active_snapshot(),
            seq,
        );
    }

    /// Removes the recorded Generation for `(bundle, context)` after an explicit context stop.
    pub(crate) fn forget_context_generation(&self, bundle: &str, context: &ContextId) {
        let maybe = {
            let mut map = self
                .context_generations
                .map
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if map.remove(&(bundle.to_owned(), context.clone())).is_none() {
                None
            } else {
                let seq = self.context_generations.seq.fetch_add(1, Ordering::AcqRel) + 1;
                Some((map.clone(), seq))
            }
        };
        if let Some((snapshot, seq)) = maybe {
            self.context_generations.flush_if_latest(
                &self.settings.work,
                &snapshot,
                &self.active_snapshot(),
                seq,
            );
        }
    }

    /// Removes all recorded per-Context Generations for `bundle` on uninstall.
    pub(crate) fn forget_bundle_generations(&self, bundle: &str) {
        let maybe = {
            let mut map = self
                .context_generations
                .map
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let before = map.len();
            map.retain(|(b, _), _| b != bundle);
            if map.len() == before {
                None
            } else {
                let seq = self.context_generations.seq.fetch_add(1, Ordering::AcqRel) + 1;
                Some((map.clone(), seq))
            }
        };
        if let Some((snapshot, seq)) = maybe {
            self.context_generations.flush_if_latest(
                &self.settings.work,
                &snapshot,
                &self.active_snapshot(),
                seq,
            );
        }
    }

    /// Returns the last started Generation digest for `(bundle, context)`, if recorded.
    pub(crate) fn context_generation(
        &self,
        bundle: &str,
        context: &ContextId,
    ) -> Option<Digest<BundleKind>> {
        self.context_generations
            .map
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(bundle.to_owned(), context.clone()))
            .copied()
    }

    /// Returns every `(ContextId, Digest)` recorded for `bundle`.
    pub(crate) fn recorded_contexts_for(
        &self,
        bundle: &str,
    ) -> Vec<(ContextId, Digest<BundleKind>)> {
        self.context_generations
            .map
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|((b, _), _)| b == bundle)
            .map(|((_, ctx), digest)| (ctx.clone(), *digest))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BUNDLE: &str = "sw-kind-cloud";

    fn generation(version: &str) -> Digest<BundleKind> {
        sw_digest::digest::<BundleKind>(&format!("{version:?}")).expect("digest")
    }

    fn active(digest: Digest<BundleKind>) -> ActiveByBundle {
        ActiveByBundle::from([(BUNDLE.to_owned(), digest)])
    }

    fn pin(context: &str, digest: Digest<BundleKind>) -> Pins {
        let context = context.parse().expect("context");
        Pins::from([((BUNDLE.to_owned(), context), digest)])
    }

    /// What a daemon that starts with `now` as `.current` restores from `recorded`, written while
    /// `then` was `.current`. No `then` is a sidecar from a daemon that did not record it.
    fn restored(recorded: &Pins, then: Option<Digest<BundleKind>>, now: ActiveByBundle) -> Pins {
        let dir = tempfile::tempdir().expect("tempdir");
        let work = dir.path().join("extensions");
        persist_context_generations(&work, recorded, &then.map(active).unwrap_or_default());
        load_pins_following(&work, &now)
    }

    #[test]
    fn a_pin_that_followed_current_moves_to_a_newer_install() {
        let (v1, v2) = (generation("v1"), generation("v2"));
        for context in ["default", "work"] {
            assert_eq!(
                restored(&pin(context, v1), Some(v1), active(v2)),
                pin(context, v2),
                "{context}"
            );
        }
    }

    #[test]
    fn a_pin_to_an_older_generation_stays_through_an_install() {
        let (v1, v2, v3) = (generation("v1"), generation("v2"), generation("v3"));
        for context in ["default", "work"] {
            assert_eq!(
                restored(&pin(context, v1), Some(v2), active(v3)),
                pin(context, v1),
                "{context}"
            );
        }
    }

    #[test]
    fn an_older_sidecar_moves_the_default_context_and_keeps_named_ones() {
        let (v1, v2) = (generation("v1"), generation("v2"));
        assert_eq!(
            restored(&pin("default", v1), None, active(v2)),
            pin("default", v2)
        );
        assert_eq!(
            restored(&pin("work", v1), None, active(v2)),
            pin("work", v1)
        );
    }

    #[test]
    fn a_bundle_with_no_valid_current_keeps_its_pin() {
        let v1 = generation("v1");
        assert_eq!(
            restored(&pin("default", v1), Some(v1), ActiveByBundle::new()),
            pin("default", v1)
        );
    }
}
