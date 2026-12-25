//! Which Generation of each bundle a Context last started, kept beside the extensions' work so a
//! restart brings the same one back, and moved on when a newer one has been installed since.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use serde_json::{Map, Value, json};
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

type ActiveByBundle = BTreeMap<String, Digest<BundleKind>>;

/// Whether a pin moves with `.current`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Standing {
    /// It was the Generation an unpinned start ran, so a newer install moves it. Without this,
    /// `sw provider install` would never take effect, because every start records a pin.
    Followed,
    /// A person chose it over `.current`, so it stays through installs.
    Held,
    /// Nobody could tell: the bundle had no readable `.current`, or an older daemon wrote the pin.
    Unknown,
    /// A newer daemon wrote a `@standing:<ctx>` value this daemon does not recognise; its raw
    /// entry stays in `Sidecar::unknown`, and this daemon neither moves nor rewrites it.
    Foreign,
}

impl Standing {
    /// How `pinned` stands where unpinned starts run `current`.
    fn against(pinned: Digest<BundleKind>, current: Option<Digest<BundleKind>>) -> Self {
        match current {
            Some(current) if current == pinned => Self::Followed,
            Some(_) => Self::Held,
            None => Self::Unknown,
        }
    }

    fn as_str(self) -> Option<&'static str> {
        match self {
            Self::Followed => Some("followed"),
            Self::Held => Some("held"),
            Self::Unknown | Self::Foreign => None,
        }
    }

    fn parse(text: &str) -> Option<Self> {
        [Self::Followed, Self::Held]
            .into_iter()
            .find(|s| s.as_str() == Some(text))
    }
}

/// One Context's Generation of one bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Pin {
    pub(crate) digest: Digest<BundleKind>,
    pub(crate) standing: Standing,
}

type Pins = BTreeMap<(String, ContextId), Pin>;

/// The sidecar as it is held in memory.
#[derive(Debug, Clone, Default)]
struct Sidecar {
    pins: Pins,
    /// Entries this daemon does not understand, by bundle, written back as they were read.
    unknown: Map<String, Value>,
}

/// The key beside a Context's Generation that says whether it followed `.current`:
/// `{"<bundle>": {"work": "sha256:…", "@standing:work": "held"}}`. `@` is in no Context ID, so
/// an older daemon skips the entry.
const STANDING_PREFIX: &str = "@standing:";

/// What a daemon wrote before [`STANDING_PREFIX`]: the `.current` that all of a bundle's pins
/// were compared with. It is read, and never written.
const RECORDED_UNDER: &str = "@current";

fn digest_of(value: &Value) -> Option<Digest<BundleKind>> {
    value.as_str()?.parse().ok()
}

/// Reads one bundle's entries into `pins`, and returns the ones it does not understand.
fn read_bundle(
    bundle: &str,
    mut entries: Map<String, Value>,
    pins: &mut Pins,
) -> Map<String, Value> {
    let under = entries.get(RECORDED_UNDER).and_then(digest_of);
    if under.is_some() {
        entries.remove(RECORDED_UNDER);
    }
    let contexts: Vec<(ContextId, Digest<BundleKind>)> = entries
        .iter()
        .filter_map(|(key, value)| Some((key.parse().ok()?, digest_of(value)?)))
        .collect();
    for (context, digest) in contexts {
        entries.remove(context.as_str());
        let marker = format!("{STANDING_PREFIX}{context}");
        let standing = match entries.get(&marker) {
            Some(value) => match value.as_str().and_then(Standing::parse) {
                Some(parsed) => {
                    entries.remove(&marker);
                    parsed
                }
                None => Standing::Foreign,
            },
            None => Standing::against(digest, under),
        };
        pins.insert((bundle.to_owned(), context), Pin { digest, standing });
    }
    entries
}

fn read_context_generations(work_dir: &Path) -> Sidecar {
    let mut sidecar = Sidecar::default();
    let raw = std::fs::read_to_string(context_generations_path(work_dir))
        .ok()
        .and_then(|text| serde_json::from_str::<Map<String, Value>>(&text).ok())
        .unwrap_or_default();
    for (bundle, entries) in raw {
        let left = match entries {
            Value::Object(entries) => read_bundle(&bundle, entries, &mut sidecar.pins),
            other => {
                sidecar.unknown.insert(bundle, other);
                continue;
            }
        };
        if !left.is_empty() {
            sidecar.unknown.insert(bundle, Value::Object(left));
        }
    }
    sidecar
}

/// The persisted Generation of each `(bundle, Context)`, as it stands on disk.
#[cfg(test)]
pub(crate) fn load_context_generations(
    work_dir: &Path,
) -> BTreeMap<(String, ContextId), Digest<BundleKind>> {
    digests(read_context_generations(work_dir).pins)
}

fn digests(pins: Pins) -> BTreeMap<(String, ContextId), Digest<BundleKind>> {
    pins.into_iter().map(|(k, pin)| (k, pin.digest)).collect()
}

/// The sidecar as it stands against `active`, each bundle's `.current` on disk now: what
/// [`Standing::Followed`] it moves, and what was held stays. A pin of unknown standing follows
/// in the default Context, where unpinned starts run, and is held in a named one. A bundle whose
/// `.current` is missing or broken keeps its pins, and how each one stood, for the next start.
fn load_following(work_dir: &Path, active: &ActiveByBundle) -> Sidecar {
    let mut sidecar = read_context_generations(work_dir);
    for ((bundle, ctx), pin) in &mut sidecar.pins {
        let Some(now) = active.get(bundle) else {
            continue;
        };
        if pin.standing == Standing::Unknown {
            pin.standing = if ctx.is_default() || pin.digest == *now {
                Standing::Followed
            } else {
                Standing::Held
            };
        }
        if pin.standing == Standing::Followed && pin.digest != *now {
            tracing::info!(%bundle, context = %ctx, from = %pin.digest, to = %now, "module.pin_followed_current");
            pin.digest = *now;
        }
    }
    sidecar
}

/// The persisted pins, moved on where they followed `.current` and `active` is newer.
pub(crate) fn load_pins_following(
    work_dir: &Path,
    active: &ActiveByBundle,
) -> BTreeMap<(String, ContextId), Digest<BundleKind>> {
    digests(load_following(work_dir, active).pins)
}

static SNAPSHOT_SEQ: AtomicU64 = AtomicU64::new(0);

fn persist_context_generations(work_dir: &Path, sidecar: &Sidecar) {
    let mut nested = sidecar.unknown.clone();
    for ((bundle, ctx), pin) in &sidecar.pins {
        let entries = nested.entry(bundle.as_str()).or_insert_with(|| json!({}));
        if !entries.is_object() {
            *entries = json!({});
        }
        entries[ctx.as_str()] = json!(pin.digest.to_string());
        if let Some(standing) = pin.standing.as_str() {
            entries[format!("{STANDING_PREFIX}{ctx}")] = json!(standing);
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

/// In-memory `(bundle_id, ContextId)` pins with lock-free-I/O atomic persistence
/// (`P5`: disk writes run on a snapshot after dropping the in-memory map lock, serialized by
/// `io` and coalesced by monotonic `seq`).
#[derive(Debug)]
pub(crate) struct ContextGenerations {
    sidecar: Mutex<Sidecar>,
    seq: AtomicU64,
    io: Mutex<()>,
}

/// The pins kept beside `work_dir`, moved on where `active` has a newer install.
pub(crate) fn open(work_dir: &Path, active: &ActiveByBundle) -> ContextGenerations {
    ContextGenerations {
        sidecar: Mutex::new(load_following(work_dir, active)),
        seq: AtomicU64::new(0),
        io: Mutex::new(()),
    }
}

impl ContextGenerations {
    fn lock(&self) -> std::sync::MutexGuard<'_, Sidecar> {
        self.sidecar.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Applies `change`, and writes the result when it says something changed.
    fn update(&self, work_dir: &Path, change: impl FnOnce(&mut Sidecar) -> bool) {
        let (snapshot, seq) = {
            let mut sidecar = self.lock();
            if !change(&mut sidecar) {
                return;
            }
            let seq = self.seq.fetch_add(1, Ordering::AcqRel) + 1;
            (sidecar.clone(), seq)
        };
        let _io = self.io.lock().unwrap_or_else(PoisonError::into_inner);
        if self.seq.load(Ordering::Acquire) == seq {
            persist_context_generations(work_dir, &snapshot);
        }
    }

    pub(crate) fn snapshot(&self) -> Vec<((String, ContextId), Digest<BundleKind>)> {
        digests(self.lock().pins.clone()).into_iter().collect()
    }
}

fn remove_unknown_standing(
    unknown: &mut Map<String, Value>,
    bundle: &str,
    context: &ContextId,
) -> bool {
    let marker = format!("{STANDING_PREFIX}{context}");
    let Some(Value::Object(entries)) = unknown.get_mut(bundle) else {
        return false;
    };
    let removed = entries.remove(&marker).is_some();
    if entries.is_empty() {
        unknown.remove(bundle);
    }
    removed
}

impl Sidecar {
    fn record(
        &mut self,
        bundle: &str,
        context: &ContextId,
        digest: Digest<BundleKind>,
        current: Option<Digest<BundleKind>>,
    ) -> bool {
        let key = (bundle.to_owned(), context.clone());
        let replaced_digest = self.pins.get(&key).is_some_and(|pin| pin.digest != digest);
        let standing = match self.pins.get(&key) {
            Some(pin) if pin.digest == digest && pin.standing != Standing::Unknown => pin.standing,
            _ => Standing::against(digest, current),
        };
        if replaced_digest || standing.as_str().is_some() {
            remove_unknown_standing(&mut self.unknown, bundle, context);
        }
        self.pins.insert(key, Pin { digest, standing });
        true
    }

    fn forget(&mut self, bundle: &str, context: &ContextId) -> bool {
        let pin = self
            .pins
            .remove(&(bundle.to_owned(), context.clone()))
            .is_some();
        let marker = remove_unknown_standing(&mut self.unknown, bundle, context);
        pin || marker
    }
}

impl Modules {
    /// Records that `(bundle, context)` started `digest`, where an unpinned start runs `current`
    /// (`None` when `.current` cannot be read).
    ///
    /// A start of the Generation already pinned is a restart or a wake, which names the pin
    /// itself, so how the pin stood stays: `.current` may have moved on beside it since.
    pub(crate) fn record_context_generation(
        &self,
        bundle: &str,
        context: &ContextId,
        digest: Digest<BundleKind>,
        current: Option<Digest<BundleKind>>,
    ) {
        self.context_generations
            .update(&self.settings.work, |sidecar| {
                sidecar.record(bundle, context, digest, current)
            });
    }

    /// Removes the recorded Generation for `(bundle, context)` after an explicit context stop.
    pub(crate) fn forget_context_generation(&self, bundle: &str, context: &ContextId) {
        self.context_generations
            .update(&self.settings.work, |sidecar| {
                sidecar.forget(bundle, context)
            });
    }

    /// Removes everything recorded for `bundle` on uninstall.
    pub(crate) fn forget_bundle_generations(&self, bundle: &str) {
        self.context_generations
            .update(&self.settings.work, |sidecar| {
                let before = sidecar.pins.len();
                sidecar.pins.retain(|(b, _), _| b != bundle);
                let unknown = sidecar.unknown.remove(bundle).is_some();
                unknown || sidecar.pins.len() != before
            });
    }

    /// Returns the last started Generation digest for `(bundle, context)`, if recorded.
    pub(crate) fn context_generation(
        &self,
        bundle: &str,
        context: &ContextId,
    ) -> Option<Digest<BundleKind>> {
        self.context_generations
            .lock()
            .pins
            .get(&(bundle.to_owned(), context.clone()))
            .map(|pin| pin.digest)
    }

    /// Returns every `(ContextId, Digest)` recorded for `bundle`.
    pub(crate) fn recorded_contexts_for(
        &self,
        bundle: &str,
    ) -> Vec<(ContextId, Digest<BundleKind>)> {
        self.context_generations
            .lock()
            .pins
            .iter()
            .filter(|((b, _), _)| b == bundle)
            .map(|((_, ctx), pin)| (ctx.clone(), pin.digest))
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

    /// A sidecar as some daemon left it on disk, and what this daemon makes of it.
    struct Work {
        _dir: tempfile::TempDir,
        path: std::path::PathBuf,
    }

    impl Work {
        fn new(sidecar: &Value) -> Self {
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join("extensions");
            std::fs::write(context_generations_path(&path), sidecar.to_string()).expect("write");
            Self { _dir: dir, path }
        }

        fn read(&self) -> Value {
            let text = std::fs::read_to_string(context_generations_path(&self.path)).expect("read");
            serde_json::from_str(&text).expect("json")
        }

        /// The Generation `context` has once a daemon starts with `now` as `.current`.
        fn pinned(&self, context: &str, now: &ActiveByBundle) -> Option<Digest<BundleKind>> {
            load_pins_following(&self.path, now)
                .get(&(BUNDLE.to_owned(), context.parse().expect("context")))
                .copied()
        }

        /// A daemon that starts with `now` as `.current`, and writes when another bundle starts.
        fn boot_and_write(&self, now: &ActiveByBundle) {
            open(&self.path, now).update(&self.path, |sidecar| {
                let digest = generation("other");
                let key = ("other".to_owned(), ContextId::default());
                let standing = Standing::Followed;
                sidecar.pins.insert(key, Pin { digest, standing });
                true
            });
        }
    }

    /// One bundle's pin in `context`, marked with how it stood.
    fn marked(context: &str, digest: Digest<BundleKind>, standing: &str) -> Value {
        let marker = format!("{STANDING_PREFIX}{context}");
        json!({BUNDLE: {context: digest.to_string(), marker: standing}})
    }

    #[test]
    fn a_followed_pin_moves_to_a_newer_install_and_a_held_one_stays() {
        let (v1, v2) = (generation("v1"), generation("v2"));
        for context in ["default", "work"] {
            for (standing, expected) in [("followed", v2), ("held", v1)] {
                let work = Work::new(&marked(context, v1, standing));
                assert_eq!(
                    work.pinned(context, &active(v2)),
                    Some(expected),
                    "{context} {standing}"
                );
            }
        }
    }

    #[test]
    fn another_bundles_write_keeps_how_a_pin_stood_while_current_is_broken() {
        let (v1, v2) = (generation("v1"), generation("v2"));
        // The two the older rule gets wrong: a held default, and a named Context that followed.
        for (context, standing, expected) in [("default", "held", v1), ("work", "followed", v2)] {
            let work = Work::new(&marked(context, v1, standing));
            work.boot_and_write(&ActiveByBundle::new());
            assert_eq!(
                work.pinned(context, &active(v2)),
                Some(expected),
                "{context} {standing}"
            );
        }
    }

    #[test]
    fn a_sidecar_that_names_one_current_for_the_bundle_is_understood() {
        let (v1, v2, v3) = (generation("v1"), generation("v2"), generation("v3"));
        for context in ["default", "work"] {
            for (under, expected) in [(v1, v3), (v2, v1)] {
                let work = Work::new(
                    &json!({BUNDLE: {context: v1.to_string(), RECORDED_UNDER: under.to_string()}}),
                );
                // It is understood at once, and after this daemon rewrote it.
                assert_eq!(
                    work.pinned(context, &active(v3)),
                    Some(expected),
                    "{context}"
                );
                work.boot_and_write(&ActiveByBundle::new());
                assert_eq!(
                    work.pinned(context, &active(v3)),
                    Some(expected),
                    "{context}"
                );
            }
        }
    }

    #[test]
    fn an_older_sidecar_moves_the_default_context_and_keeps_named_ones() {
        let (v1, v2) = (generation("v1"), generation("v2"));
        for (context, expected) in [("default", v2), ("work", v1)] {
            let work = Work::new(&json!({BUNDLE: {context: v1.to_string()}}));
            assert_eq!(work.pinned(context, &active(v2)), Some(expected));
            // With no `.current` to compare with, it stays as open as it was.
            work.boot_and_write(&ActiveByBundle::new());
            assert_eq!(work.pinned(context, &active(v2)), Some(expected));
        }
    }

    #[test]
    fn a_bundle_with_no_valid_current_keeps_its_pin() {
        let v1 = generation("v1");
        let work = Work::new(&marked("default", v1, "followed"));
        assert_eq!(work.pinned("default", &ActiveByBundle::new()), Some(v1));
    }

    /// What a daemon from before standings reads: a digest under each key that is a Context ID.
    #[test]
    fn a_daemon_from_before_standings_reads_the_same_pins() {
        let v1 = generation("v1");
        let work = Work::new(&marked("work", v1, "held"));
        work.boot_and_write(&active(v1));
        let raw: BTreeMap<String, BTreeMap<String, String>> =
            serde_json::from_value(work.read()).expect("the shape an older daemon parses");
        let contexts: Vec<(&String, &String)> = raw[BUNDLE]
            .iter()
            .filter(|(key, _)| key.parse::<ContextId>().is_ok())
            .collect();
        assert_eq!(contexts, [(&"work".to_owned(), &v1.to_string())]);
    }

    #[test]
    fn a_rewrite_keeps_entries_this_daemon_does_not_understand() {
        let v1 = generation("v1").to_string();
        let kept = json!({
            BUNDLE: {
                "work": v1,
                "@standing:work": "a standing from a later daemon",
                "@later": "x",
                "personal": "sha999:abc"
            },
            "gone": {"@later": {"nested": 1}},
            "@format": 3
        });
        let work = Work::new(&kept);
        work.boot_and_write(&ActiveByBundle::new());
        let mut written = work.read();
        written.as_object_mut().expect("object").remove("other");
        assert_eq!(written, kept);
    }

    #[test]
    fn foreign_standing_survives_active_current_and_clears_on_replace_or_forget() {
        let (v1, v2) = (generation("v1"), generation("v2"));
        let work_ctx: ContextId = "work".parse().expect("context");
        let default_ctx = ContextId::default();
        let kept = json!({
            BUNDLE: {
                "default": v1.to_string(),
                "@standing:default": "future-mode",
                "work": v1.to_string(),
                "@standing:work": "future-mode",
                "@later": "x"
            }
        });
        let work = Work::new(&kept);
        // Active `.current` moving to v2 must not move pins or overwrite foreign standings.
        let loaded = load_following(&work.path, &active(v2));
        assert_eq!(
            loaded.pins[&(BUNDLE.to_owned(), default_ctx.clone())].digest,
            v1
        );
        assert_eq!(
            loaded.pins[&(BUNDLE.to_owned(), default_ctx.clone())].standing,
            Standing::Foreign
        );
        assert_eq!(
            loaded.pins[&(BUNDLE.to_owned(), work_ctx.clone())].digest,
            v1
        );
        assert_eq!(
            loaded.pins[&(BUNDLE.to_owned(), work_ctx.clone())].standing,
            Standing::Foreign
        );
        persist_context_generations(&work.path, &loaded);
        assert_eq!(work.read(), kept);

        // Same-digest restart with `current = None` keeps Foreign standing and raw marker.
        let mut s = loaded.clone();
        assert!(s.record(BUNDLE, &work_ctx, v1, None));
        assert_eq!(
            s.pins[&(BUNDLE.to_owned(), work_ctx.clone())].standing,
            Standing::Foreign
        );
        assert!(s.unknown[BUNDLE].get("@standing:work").is_some());

        // Replacing digest removes stale foreign marker even when `current = None`.
        assert!(s.record(BUNDLE, &work_ctx, v2, None));
        assert!(s.unknown[BUNDLE].get("@standing:work").is_none());

        // Forgetting default removes its foreign marker while leaving unrelated `@later`.
        assert!(s.forget(BUNDLE, &default_ctx));
        assert!(s.unknown[BUNDLE].get("@standing:default").is_none());
        assert_eq!(s.unknown[BUNDLE]["@later"], json!("x"));
    }
}
