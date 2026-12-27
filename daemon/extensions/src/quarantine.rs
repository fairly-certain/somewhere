//! Durable per-bundle generation quarantine (`<bundle_root>/.quarantine.json`).
//!
//! Survives daemon restarts, refuses symlink bundle roots/ancestors/targets and oversized or
//! malformed files (fail closed), and blocks re-promoting or starting quarantined generations
//! until explicitly cleared or rolled back.

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::bundle_lock::bundle_root_of;
use crate::installed::valid_sha256;

/// File name stored directly under `<bundle_root>/`.
pub const QUARANTINE_FILE: &str = ".quarantine.json";

/// Temporary sibling used for atomic rename.
const QUARANTINE_TMP: &str = ".quarantine.json.tmp";

/// Maximum accepted size of `.quarantine.json` (64 KiB).
pub const MAX_QUARANTINE_BYTES: u64 = 64 * 1024;

/// One durably quarantined bundle generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineEntry {
    /// Generation digest (`sha256:<64-hex>`).
    pub generation: String,
    pub reason: String,
    pub detail: String,
    pub quarantined_at: String,
    pub crashes: u32,
}

fn valid_generation(generation: &str) -> bool {
    generation.strip_prefix("sha256:").is_some_and(valid_sha256)
}

fn check_not_symlink(path: &Path, label: &str) -> Result<Option<std::fs::Metadata>, String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(format!("refusing symlink {label}: {}", path.display()))
        }
        Ok(meta) => Ok(Some(meta)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!("stat {label} {}: {err}", path.display())),
    }
}

/// Validates that `bundle_dir`, its resolved `bundle_root`, and any intermediate
/// `generations` directory inside `bundle_root` are not symlinks, returning
/// `(bundle_root, <bundle_root>/.quarantine.json)`.
fn quarantine_path(bundle_dir: &Path) -> Result<(PathBuf, PathBuf), String> {
    check_not_symlink(bundle_dir, "bundle directory")?;
    let root = bundle_root_of(bundle_dir).to_path_buf();
    if root != bundle_dir {
        check_not_symlink(&root, "bundle root")?;
        if let Some(parent) = bundle_dir.parent()
            && parent != root
        {
            check_not_symlink(parent, "bundle generations directory")?;
        }
    }
    let path = root.join(QUARANTINE_FILE);
    Ok((root, path))
}

fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        a.dev() == b.dev() && a.ino() == b.ino()
    }
    #[cfg(not(unix))]
    {
        a.len() == b.len() && a.file_type() == b.file_type()
    }
}

fn read_quarantine_file(path: &Path) -> Result<Vec<QuarantineEntry>, String> {
    let Some(pre) = check_not_symlink(path, QUARANTINE_FILE)? else {
        return Ok(Vec::new());
    };
    if !pre.file_type().is_file() {
        return Err(format!(
            "refusing non-regular {QUARANTINE_FILE}: {}",
            path.display()
        ));
    }
    if pre.len() > MAX_QUARANTINE_BYTES {
        return Err(format!(
            "{QUARANTINE_FILE} exceeds {MAX_QUARANTINE_BYTES} bytes: {}",
            path.display()
        ));
    }
    let file =
        std::fs::File::open(path).map_err(|err| format!("open {}: {err}", path.display()))?;
    let post = file
        .metadata()
        .map_err(|err| format!("fstat {}: {err}", path.display()))?;
    if !post.file_type().is_file() || !same_file(&pre, &post) {
        return Err(format!(
            "refusing changed or non-regular {QUARANTINE_FILE}: {}",
            path.display()
        ));
    }
    if post.len() > MAX_QUARANTINE_BYTES {
        return Err(format!(
            "{QUARANTINE_FILE} exceeds {MAX_QUARANTINE_BYTES} bytes: {}",
            path.display()
        ));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(post.len()).unwrap_or(0));
    file.take(MAX_QUARANTINE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| format!("read {}: {err}", path.display()))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_QUARANTINE_BYTES {
        return Err(format!(
            "{QUARANTINE_FILE} exceeds {MAX_QUARANTINE_BYTES} bytes: {}",
            path.display()
        ));
    }
    let entries: Vec<QuarantineEntry> = serde_json::from_slice(&bytes)
        .map_err(|err| format!("malformed {QUARANTINE_FILE} at {}: {err}", path.display()))?;
    for entry in &entries {
        if !valid_generation(&entry.generation) {
            return Err(format!(
                "invalid quarantined generation {:?} in {}",
                entry.generation,
                path.display()
            ));
        }
    }
    Ok(entries)
}

fn write_quarantine_file(
    root: &Path,
    path: &Path,
    entries: &[QuarantineEntry],
) -> Result<(), String> {
    if check_not_symlink(path, QUARANTINE_FILE)?.is_some_and(|meta| !meta.file_type().is_file()) {
        return Err(format!(
            "refusing non-regular {QUARANTINE_FILE}: {}",
            path.display()
        ));
    }
    let mut payload = serde_json::to_vec_pretty(entries)
        .map_err(|err| format!("serialize {QUARANTINE_FILE}: {err}"))?;
    payload.push(b'\n');
    if u64::try_from(payload.len()).unwrap_or(u64::MAX) > MAX_QUARANTINE_BYTES {
        return Err(format!(
            "{QUARANTINE_FILE} would exceed {MAX_QUARANTINE_BYTES} bytes"
        ));
    }
    std::fs::create_dir_all(root).map_err(|err| format!("mkdir {}: {err}", root.display()))?;
    let tmp = root.join(QUARANTINE_TMP);
    if let Some(tmp_meta) = check_not_symlink(&tmp, QUARANTINE_TMP)? {
        if !tmp_meta.file_type().is_file() {
            return Err(format!(
                "refusing non-regular {QUARANTINE_TMP}: {}",
                tmp.display()
            ));
        }
        std::fs::remove_file(&tmp)
            .map_err(|err| format!("remove stale {}: {err}", tmp.display()))?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let written = (|| -> std::io::Result<()> {
        #[expect(
            clippy::disallowed_methods,
            reason = "debt(files): durable quarantine temp file created with create_new, synced, and renamed atomically"
        )]
        let mut file = opts.open(&tmp)?;
        file.write_all(&payload)?;
        file.sync_all()?;
        drop(file);
        #[expect(
            clippy::disallowed_methods,
            reason = "debt(files): durable quarantine record written via synced temp file and atomic rename"
        )]
        std::fs::rename(&tmp, path)?;
        Ok(())
    })();
    if let Err(err) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("write {}: {err}", path.display()));
    }
    Ok(())
}

/// Loads all quarantined generations for `bundle_dir`.
///
/// Missing `.quarantine.json` returns `Ok(Vec::new())`. Symlinks, non-regular files,
/// files larger than [`MAX_QUARANTINE_BYTES`], and malformed JSON fail closed with `Err`.
pub fn load_quarantine(bundle_dir: &Path) -> Result<Vec<QuarantineEntry>, String> {
    let (_root, path) = quarantine_path(bundle_dir)?;
    read_quarantine_file(&path)
}

/// Returns the matching [`QuarantineEntry`] when `generation` is quarantined for `bundle_dir`.
///
/// Fails closed if `.quarantine.json` or its bundle directory is symlinked, oversized, or
/// malformed.
pub fn is_quarantined(
    bundle_dir: &Path,
    generation: &str,
) -> Result<Option<QuarantineEntry>, String> {
    let entries = load_quarantine(bundle_dir)?;
    Ok(entries.into_iter().find(|e| e.generation == generation))
}

/// Fails closed with a descriptive message when `generation` is quarantined or when
/// `.quarantine.json` cannot be safely read.
pub(crate) fn ensure_not_quarantined(bundle_dir: &Path, generation: &str) -> Result<(), String> {
    match is_quarantined(bundle_dir, generation)? {
        None => Ok(()),
        Some(entry) => Err(format!(
            "generation {generation} is quarantined ({}, crashes={}): {}",
            entry.reason, entry.crashes, entry.detail
        )),
    }
}

/// Checks that `installed`'s generation is not durably quarantined for its resolved bundle root
/// (supporting flat `<bundle_root>/<digest>` and nested `<bundle_root>/generations/<digest>`),
/// failing closed with [`crate::upgrade::PROMOTION_REFUSED`] before spawning any process.
pub(crate) fn ensure_installed_not_quarantined(
    installed: &crate::installed::Installed,
) -> Result<(), sw_kernel::EffectError> {
    ensure_not_quarantined(&installed.dir, &installed.generation.to_string()).map_err(|msg| {
        crate::modules::failed(
            crate::upgrade::PROMOTION_REFUSED,
            format!(
                "{} did not start: {msg}; nothing ran",
                installed.manifest.reference()
            ),
        )
    })
}

/// Durably records (or updates) a quarantined generation in `<bundle_root>/.quarantine.json`.
pub fn record_quarantine(bundle_dir: &Path, entry: QuarantineEntry) -> Result<(), String> {
    if !valid_generation(&entry.generation) {
        return Err(format!(
            "refusing to quarantine invalid generation digest {:?}",
            entry.generation
        ));
    }
    let (root, path) = quarantine_path(bundle_dir)?;
    let mut entries = read_quarantine_file(&path)?;
    if let Some(existing) = entries
        .iter_mut()
        .find(|e| e.generation == entry.generation)
    {
        existing.crashes = existing.crashes.saturating_add(entry.crashes.max(1));
        existing.reason = entry.reason;
        existing.detail = entry.detail;
        existing.quarantined_at = entry.quarantined_at;
    } else {
        entries.push(entry);
    }
    write_quarantine_file(&root, &path, &entries)
}

/// Removes `generation` from `<bundle_root>/.quarantine.json`.
///
/// Returns `Ok(true)` if an entry was removed, `Ok(false)` if it was not present. Fails closed
/// if `.quarantine.json` is symlinked, oversized, or malformed.
pub fn clear_quarantine(bundle_dir: &Path, generation: &str) -> Result<bool, String> {
    let (root, path) = quarantine_path(bundle_dir)?;
    let mut entries = read_quarantine_file(&path)?;
    let before = entries.len();
    entries.retain(|e| e.generation != generation);
    if entries.len() == before {
        return Ok(false);
    }
    if entries.is_empty() {
        std::fs::remove_file(&path).map_err(|err| format!("remove {}: {err}", path.display()))?;
    } else {
        write_quarantine_file(&root, &path, &entries)?;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(gen_char: char, crashes: u32) -> QuarantineEntry {
        QuarantineEntry {
            generation: format!("sha256:{}", gen_char.to_string().repeat(64)),
            reason: "SW_MODULE_UPGRADE_ROLLED_BACK".into(),
            detail: "crashed during health window".into(),
            quarantined_at: "2026-12-27T14:00:00Z".into(),
            crashes,
        }
    }

    #[test]
    fn round_trip_persists_accumulates_and_clears() {
        let dir = tempfile::tempdir().expect("tempdir");
        let bundle = dir.path().join("acme-bundle");
        std::fs::create_dir_all(&bundle).expect("mkdir");

        assert_eq!(load_quarantine(&bundle).expect("empty"), Vec::new());
        let first = sample('a', 1);
        record_quarantine(&bundle, first.clone()).expect("record");

        // Reload from disk simulating a daemon restart.
        let reloaded = is_quarantined(&bundle, &first.generation)
            .expect("lookup")
            .expect("present");
        assert_eq!(reloaded.crashes, 1);

        // Recording from a content-addressed generation subdir targets the bundle root.
        let gen_dir = bundle.join("a".repeat(64));
        std::fs::create_dir_all(&gen_dir).expect("mkdir gen");
        record_quarantine(&gen_dir, sample('a', 2)).expect("update");
        let updated = is_quarantined(&bundle, &first.generation)
            .expect("lookup")
            .expect("present");
        assert_eq!(updated.crashes, 3);

        assert!(clear_quarantine(&bundle, &first.generation).expect("clear"));
        assert!(!clear_quarantine(&bundle, &first.generation).expect("clear again"));
        assert!(
            is_quarantined(&bundle, &first.generation)
                .expect("gone")
                .is_none()
        );
        assert!(!bundle.join(QUARANTINE_FILE).exists());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_quarantine_file_and_bundle_dir_fail_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let bundle = dir.path().join("b");
        std::fs::create_dir_all(&bundle).expect("mkdir");
        let outside = dir.path().join("outside.json");
        std::fs::write(&outside, b"[]").expect("write outside");
        std::os::unix::fs::symlink(&outside, bundle.join(QUARANTINE_FILE)).expect("symlink");

        let err = load_quarantine(&bundle).expect_err("symlink file must fail");
        assert!(err.contains("refusing symlink"), "{err}");
        let err = is_quarantined(&bundle, &sample('b', 1).generation)
            .expect_err("symlink file must fail");
        assert!(err.contains("refusing symlink"), "{err}");
        let err = record_quarantine(&bundle, sample('b', 1))
            .expect_err("symlink target must never be overwritten");
        assert!(err.contains("refusing symlink"), "{err}");
        assert_eq!(std::fs::read_to_string(&outside).expect("read"), "[]");
        assert!(
            clear_quarantine(&bundle, &sample('b', 1).generation)
                .expect_err("symlink file must fail")
                .contains("refusing symlink")
        );

        let link_dir = dir.path().join("link-bundle");
        std::os::unix::fs::symlink(&bundle, &link_dir).expect("symlink dir");
        assert!(
            load_quarantine(&link_dir)
                .expect_err("symlink bundle dir must fail")
                .contains("refusing symlink")
        );
    }

    #[test]
    fn oversized_and_malformed_quarantine_files_fail_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let bundle = dir.path().join("b");
        std::fs::create_dir_all(&bundle).expect("mkdir");

        let big = vec![b' '; (MAX_QUARANTINE_BYTES as usize) + 1];
        std::fs::write(bundle.join(QUARANTINE_FILE), big).expect("write big");
        assert!(
            load_quarantine(&bundle)
                .expect_err("oversized must fail")
                .contains("exceeds")
        );

        std::fs::write(bundle.join(QUARANTINE_FILE), b"{not-json").expect("write bad");
        assert!(
            load_quarantine(&bundle)
                .expect_err("malformed must fail")
                .contains("malformed")
        );
    }

    fn write_test_bundle(
        dir: &Path,
        bundle_id: &str,
        marker: &Path,
    ) -> crate::installed::Installed {
        use std::os::unix::fs::PermissionsExt as _;

        let cfg_schema = serde_json::json!({"type": "object"});
        let cfg_digest = sw_digest::digest::<sw_digest::Schema>(&cfg_schema.to_string())
            .expect("digest")
            .to_string();
        let manifest_json = serde_json::json!({
            "bundle": bundle_id,
            "version": "1.0.0",
            "publisher": "somewhere",
            "host": "subprocess",
            "host_protocol": {"min": 2, "max": 2},
            "platforms": ["any"],
            "configuration": cfg_digest,
            "secrets": [],
            "devices": [],
            "permissions": [],
            "network": [],
            "optional": [],
            "requires": [],
            "limits": {"in_flight": 1},
            "provider": {
                "kind": bundle_id,
                "configuration": cfg_digest,
                "verbs": ["inventory"],
                "constraints": {
                    "architectures": ["amd64"],
                    "isolation": "container",
                    "persistence": "persistent",
                    "allocation": "allocate"
                },
                "class": "evidence_only",
                "ready": [],
                "sockets": [],
                "narrowing": {},
                "sealed": {"pointers": [], "pattern": "."}
            },
            "provides": []
        });
        let schemas_json = serde_json::json!({ cfg_digest: cfg_schema });
        let exec_bytes = format!("#!/bin/sh\ntouch '{}'\nexit 0\n", marker.display());
        let exec_hex: String = <sha2::Sha256 as sha2::Digest>::digest(exec_bytes.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        std::fs::create_dir_all(dir).expect("gen dir");
        std::fs::write(dir.join("manifest.json"), manifest_json.to_string()).expect("manifest");
        std::fs::write(dir.join("schemas.json"), schemas_json.to_string()).expect("schemas");
        let executable = dir.join(bundle_id);
        std::fs::write(&executable, exec_bytes).expect("write exe");
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700))
            .expect("chmod");
        std::fs::write(
            dir.join("install.json"),
            serde_json::json!({
                "executable": bundle_id,
                "executable_sha256": exec_hex,
                "trust": "trusted"
            })
            .to_string(),
        )
        .expect("install");
        crate::installed::read(dir).expect("read installed")
    }

    fn make_modules(
        root: &Path,
        bundles_dir: &Path,
        inst: &crate::installed::Installed,
    ) -> std::sync::Arc<crate::modules::Modules> {
        let work_dir = root.join("work");
        let state_dir = root.join("state");
        let config_dir = root.join("config");
        std::fs::create_dir_all(&work_dir).expect("work");
        std::fs::create_dir_all(&state_dir).expect("state");
        std::fs::create_dir_all(&config_dir).expect("config");
        let settings = crate::Settings {
            installed: bundles_dir.to_path_buf(),
            compiled: Vec::new(),
            work: work_dir,
            now: std::sync::Arc::new(|| jiff::Timestamp::UNIX_EPOCH),
            kill_group: std::sync::Arc::new(|_| {}),
            brokering: None,
            confine: crate::confine::Confine {
                state: state_dir.clone(),
                socket: state_dir.join("sw.sock"),
                config: config_dir,
                runtime: None,
                sockets: Vec::new(),
            },
            providers: crate::provider::providers(
                bundles_dir,
                sw_bundle::Forbidden::default(),
                &crate::scope::Ceilings::default(),
            ),
            ceilings: crate::scope::Ceilings::default(),
            claim_types: None,
        };
        let mut active = std::collections::BTreeMap::new();
        active.insert(inst.manifest.id().to_owned(), inst.generation);
        crate::modules::Modules::new_with_runtime(
            settings,
            vec![inst.clone()],
            active,
            std::collections::BTreeMap::new(),
            std::collections::BTreeMap::new(),
            crate::roles::Roles::default(),
            Vec::new(),
            sw_core::DaemonSlot::default(),
        )
        .expect("new_with_runtime")
    }

    #[tokio::test]
    async fn modules_start_refuses_quarantined_generation_without_spawning() {
        for (label, nested) in [("flat", false), ("nested", true)] {
            let dir = tempfile::tempdir().expect("tempdir");
            let bundles_dir = dir.path().join("bundles");
            let bundle_root = bundles_dir.join("q-bundle");
            let staging = dir.path().join(format!("stage-{label}"));
            let marker = dir.path().join(format!("spawned-{label}"));
            let staged_inst = write_test_bundle(&staging, "q-bundle", &marker);
            let real_hex = staged_inst
                .generation
                .to_string()
                .strip_prefix("sha256:")
                .expect("sha256 prefix")
                .to_owned();
            let gen_dir = if nested {
                bundle_root.join("generations").join(&real_hex)
            } else {
                bundle_root.join(&real_hex)
            };
            std::fs::create_dir_all(gen_dir.parent().expect("parent")).expect("mkdir parent");
            std::fs::rename(&staging, &gen_dir).expect("move to content-addressed dir");
            let inst = crate::installed::read(&gen_dir).expect("read installed from gen dir");
            let modules = make_modules(dir.path(), &bundles_dir, &inst);

            record_quarantine(
                &bundle_root,
                QuarantineEntry {
                    generation: inst.generation.to_string(),
                    reason: "SW_MODULE_UPGRADE_ROLLED_BACK".into(),
                    detail: "crashed in health window".into(),
                    quarantined_at: "2026-12-27T14:00:00Z".into(),
                    crashes: 2,
                },
            )
            .expect("record quarantine");

            let offer = crate::modules::Offer {
                manifest: inst.manifest.clone(),
                code: crate::modules::Behind::Installed(inst.clone()),
            };
            let proc_key = crate::modules::ProcessKey::scoped(
                inst.generation,
                sw_kernel::ContextId::new("tenant-b").expect("ctx"),
                None,
            );
            let op = sw_kernel::OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1);
            let err = modules
                .start(proc_key.clone(), &offer, op, None)
                .await
                .expect_err("Modules::start must refuse quarantined generation");
            assert_eq!(
                err.reason,
                crate::upgrade::PROMOTION_REFUSED,
                "{label}: unexpected reason: {err:?}"
            );
            assert!(
                err.message.contains("quarantined"),
                "{label}: expected quarantine detail, got: {}",
                err.message
            );
            assert!(
                modules.process(&proc_key).is_none(),
                "{label}: quarantined process must not be registered"
            );
            assert!(
                !marker.exists(),
                "{label}: quarantined executable must never be spawned"
            );

            // Also verify symlinked .quarantine.json fails closed through Modules::start.
            #[cfg(unix)]
            {
                let outside = dir.path().join("outside.json");
                std::fs::write(&outside, b"[]").expect("write outside");
                std::fs::remove_file(bundle_root.join(QUARANTINE_FILE)).expect("remove file");
                std::os::unix::fs::symlink(&outside, bundle_root.join(QUARANTINE_FILE))
                    .expect("symlink");
                let err = modules
                    .start(proc_key.clone(), &offer, op, None)
                    .await
                    .expect_err("Modules::start must refuse symlinked .quarantine.json");
                assert_eq!(
                    err.reason,
                    crate::upgrade::PROMOTION_REFUSED,
                    "{label}: unexpected symlink reason: {err:?}"
                );
                assert!(
                    err.message.contains("refusing symlink"),
                    "{label}: expected symlink refusal, got: {}",
                    err.message
                );
                assert!(
                    !marker.exists(),
                    "{label}: executable must never spawn with symlinked .quarantine.json"
                );
            }
        }
    }
}
