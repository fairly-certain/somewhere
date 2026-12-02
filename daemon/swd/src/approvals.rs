//! The saved approvals file (rust-r2.md, commit 8): `saved-approvals.yaml` beside
//! `forge.yaml`, the list of patterns `sw daemon install` writes first and an always
//! reply to an ask adds to through the kernel's `kernel.approval.save.v1`. `forged` reads it
//! at start into the policy; its patterns' digest is the saved part of the policy
//! Generation, so a comment or the file's layout never moves it.
//!
//! A save appends one entry at the end of the file and keeps every entry and comment
//! already there. The new text must read back as the old patterns and the new one, or the
//! file is written again whole from its patterns. Each write goes to a private file beside
//! it, mode 0600, renamed over it, so a crash leaves the old file or the new one.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use sw_kernel::approval::{ApprovalStore, Stored};
use sw_kernel::policy::{Layer, LayerName, PolicyError, Saved, SavedPattern};
use sw_kernel::{Code, EffectError, EffectFuture, Reason};

/// Why a save failed.
pub const SW_APPROVAL_STORE: Reason = Reason::new("SW_APPROVAL_STORE");

const HEADER: &str = "# Saved approvals for forged. Each entry lets its principal run the matching actions\n# without being asked. An always reply to an ask adds one; edit or delete an entry to be\n# asked again.\n";

/// The saved approvals file beside the configuration file `config`.
pub fn path(config: &Path) -> PathBuf {
    config
        .parent()
        .unwrap_or(Path::new("."))
        .join("saved-approvals.yaml")
}

/// The file's approvals; a missing file is none.
pub fn load(path: &Path) -> Result<Saved, PolicyError> {
    match std::fs::read_to_string(path) {
        Ok(text) => Saved::parse(path.display().to_string(), &text),
        Err(_) => Saved::new(path.display().to_string(), Vec::new()),
    }
}

/// The delegation ceilings: each `ceilings/<name>.yaml` beside `forge.yaml`, a rule file of
/// layer ceiling a grant names by `<name>`. A file of another layer is refused, so a ceiling
/// cannot widen a person's own rules. No directory holds none.
pub(crate) fn ceilings(dir: &Path) -> Result<BTreeMap<String, Layer>, PolicyError> {
    let mut out = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir(dir.join("ceilings")) else {
        return Ok(out);
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "yaml"))
        .collect();
    paths.sort();
    for p in paths {
        let Some(name) = p.file_stem().and_then(|s| s.to_str()).map(str::to_owned) else {
            continue;
        };
        let text = std::fs::read_to_string(&p).map_err(|e| PolicyError {
            source_name: p.display().to_string(),
            detail: e.to_string(),
        })?;
        let layer = Layer::parse(p.display().to_string(), &text)?;
        if layer.name() != LayerName::Ceiling {
            return Err(PolicyError {
                source_name: p.display().to_string(),
                detail: format!(
                    "a ceiling's file declares layer {}, not ceiling",
                    layer.name()
                ),
            });
        }
        out.insert(name, layer);
    }
    Ok(out)
}

/// One entry as the file writes it. Every string is JSON-quoted, which YAML reads as a
/// double-quoted scalar.
fn entry(pattern: &SavedPattern) -> Result<String, serde_json::Error> {
    let mut out = format!(
        "- scope: {}\n  principal: {}\n  action: {}\n  resources: {}\n",
        pattern.scope,
        serde_json::to_string(&pattern.principal)?,
        serde_json::to_string(&pattern.action)?,
        serde_json::to_string(&pattern.resources)?,
    );
    if !pattern.context.is_default() {
        out.push_str(&format!(
            "  context: {}\n",
            serde_json::to_string(pattern.context.as_str())?
        ));
    }
    Ok(out)
}

/// The file's text with `pattern` added at its end, or none when it holds it already.
fn appended(path: &Path, text: &str, pattern: &SavedPattern) -> Result<Option<String>, String> {
    let source = path.display().to_string();
    let before = Saved::parse(source.clone(), text).map_err(|e| e.to_string())?;
    if before.patterns().contains(pattern) {
        return Ok(None);
    }
    let mut want = before.patterns().to_vec();
    want.push(pattern.clone());
    let mut out = if text.trim().is_empty() {
        HEADER.to_owned()
    } else {
        text.to_owned()
    };
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&entry(pattern).map_err(|e| e.to_string())?);
    let reads_back = Saved::parse(source.clone(), &out).is_ok_and(|s| s.patterns() == want);
    if !reads_back {
        // A file whose last list is not a block list, such as `[]`, is written again whole.
        out = HEADER.to_owned();
        for p in &want {
            out.push_str(&entry(p).map_err(|e| e.to_string())?);
        }
        let again = Saved::parse(source, &out).map_err(|e| e.to_string())?;
        if again.patterns() != want {
            return Err("the saved approvals do not read back as written".into());
        }
    }
    Ok(Some(out))
}

/// Atomically replaces a private settings file and persists its directory entry.
pub(crate) fn replace_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    let mut temporary = tempfile::NamedTempFile::new_in(dir)?;
    temporary.write_all(bytes)?;
    temporary.as_file().sync_all()?;
    temporary.persist(path).map_err(|e| e.error)?;
    std::fs::File::open(dir)?.sync_all()
}

/// Adds `pattern` to the file at `path` unless it holds it already.
pub fn save(path: &Path, pattern: &SavedPattern) -> Result<bool, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    match appended(path, &text, pattern)? {
        None => Ok(false),
        Some(text) => {
            replace_private(path, text.as_bytes())
                .map_err(|e| format!("{}: {e}", path.display()))?;
            Ok(true)
        }
    }
}

/// The daemon's saved approvals file as the kernel's store. Saves run one at a time, off
/// the runtime's workers.
#[derive(Debug)]
pub struct FileApprovals {
    path: PathBuf,
    lock: Arc<Mutex<()>>,
}

impl FileApprovals {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            lock: Arc::new(Mutex::new(())),
        }
    }
}

impl ApprovalStore for FileApprovals {
    fn save<'a>(
        &'a self,
        pattern: &'a SavedPattern,
    ) -> EffectFuture<'a, Result<Stored, EffectError>> {
        let path = self.path.clone();
        let lock = self.lock.clone();
        let pattern = pattern.clone();
        Box::pin(async move {
            let source = path.display().to_string();
            #[expect(
                clippy::disallowed_methods,
                reason = "debt(spawn): the approvals save off the runtime, awaited"
            )]
            let saved = tokio::task::spawn_blocking(move || {
                let _held = lock.lock().unwrap_or_else(PoisonError::into_inner);
                save(&path, &pattern)
            })
            .await
            .map_err(|e| e.to_string())
            .and_then(|saved| saved);
            match saved {
                Ok(added) => {
                    tracing::info!(file = %source, added, "approvals.saved");
                    Ok(Stored { source, added })
                }
                Err(message) => Err(EffectError {
                    code: Code::Failed,
                    reason: SW_APPROVAL_STORE,
                    message: format!("the approval was not saved: {message}"),
                    chain: Vec::new(),
                    retryable: true,
                }),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sw_kernel::policy::LayerName;

    /// The file `sw daemon install` writes (cli/internal/cli/daemon.go, writeApprovals).
    const INSTALLED: &str = r#"# Saved approvals for forged, written once by sw daemon install. forged grants
# nothing itself: each entry lets its principal run the matching actions without being
# asked. This one lets you wake and sleep every machine. Edit or delete it to be asked.
- scope: user
  principal: "dev-user@host-linux"
  action: "machine.*"
  resources: ["*"]
"#;

    fn pattern(action: &str, resources: &[&str]) -> SavedPattern {
        SavedPattern {
            scope: LayerName::User,
            principal: "dev-user@host-linux".into(),
            action: action.into(),
            resources: resources.iter().map(|r| (*r).to_owned()).collect(),
            context: Default::default(),
        }
    }

    #[test]
    fn the_go_installers_file_reads_under_the_rust_loader() {
        let saved = Saved::parse("installed", INSTALLED).unwrap();
        assert_eq!(saved.patterns(), [pattern("machine.*", &["*"])]);
        // A block list of resources, and an approval saved with none, as Go writes them.
        let go_save = format!(
            "{INSTALLED}- scope: user\n  principal: dev-user@host-linux\n  action: accounts.set.v1\n  resources:\n    - account:gitlab\n- scope: workspace\n  principal: x@y\n  action: a.b.v1\n  resources: []\n"
        );
        assert_eq!(Saved::parse("go", &go_save).unwrap().patterns().len(), 3);
    }

    #[test]
    fn a_save_appends_once_and_keeps_the_comments_and_entries() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("saved-approvals.yaml");
        std::fs::write(&file, INSTALLED).unwrap();
        let start = pattern("machine.start.v1", &["fake/int-9313"]);
        assert!(save(&file, &start).unwrap());
        assert!(!save(&file, &start).unwrap(), "saved once");
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.starts_with(INSTALLED), "{text}");
        let saved = load(&file).unwrap();
        assert_eq!(saved.patterns(), [pattern("machine.*", &["*"]), start]);
        let mode = std::fs::metadata(&file).unwrap().permissions();
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&mode) & 0o777,
            0o600
        );
    }

    #[test]
    fn a_missing_or_flow_list_file_is_written_whole() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("saved-approvals.yaml");
        let first = pattern("door.open.v1", &[]);
        assert!(save(&file, &first).unwrap());
        assert_eq!(
            load(&file).unwrap().patterns(),
            std::slice::from_ref(&first)
        );
        std::fs::write(&file, "[]\n").unwrap();
        assert!(save(&file, &first).unwrap());
        assert_eq!(load(&file).unwrap().patterns(), [first]);
        std::fs::write(
            &file,
            "- {scope: user, principal: \"*@*\", action: \"machine.*\", resources: [\"*\"]}\n",
        )
        .unwrap();
        let second = pattern("door.close.v1", &["a \"quoted\" door"]);
        assert!(save(&file, &second).unwrap());
        assert_eq!(load(&file).unwrap().patterns().len(), 2);
    }

    #[test]
    fn a_comment_does_not_move_the_generation() {
        let plain = Saved::parse("a", INSTALLED).unwrap();
        let commented = Saved::parse("b", &format!("# another note\n{INSTALLED}")).unwrap();
        assert_eq!(plain.generation(), commented.generation());
    }

    #[test]
    fn context_scoped_saved_approval_roundtrips_through_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("saved-approvals.yaml");
        let mut acme = pattern("machine.delete.v1", &[]);
        acme.context = "acme".parse().unwrap();
        assert!(save(&file, &acme).unwrap());
        assert!(!save(&file, &acme).unwrap(), "saved once");
        let loaded = load(&file).unwrap();
        assert_eq!(loaded.patterns(), std::slice::from_ref(&acme));

        let mut wildcard = pattern("machine.*", &["*"]);
        wildcard.context = "*".parse().unwrap();
        assert!(save(&file, &wildcard).unwrap());
        assert!(!save(&file, &wildcard).unwrap(), "saved once");
        let loaded = load(&file).unwrap();
        assert_eq!(loaded.patterns(), [acme, wildcard]);
    }
}
