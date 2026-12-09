//! Installed bundles: one directory each under the daemon's `bundles` directory, holding
//! `manifest.json` (the contract's `BundleManifest`), `schemas.json` (each schema document
//! the manifest names, by digest), `install.json` (the operator's record: the executable in
//! the directory, its SHA-256 and the trust given it) and the executable. A directory that
//! does not load is reported and loads nothing. Nothing installed starts by itself: the
//! daemon's owner starts it with `kernel.module.start.v1`.
//!
//! The bundle's Generation names its code (F142): it is the digest of the manifest's digest
//! and the executable's together, so a new executable under the same manifest is a new
//! Generation. Every start copies the executable, hashing it as it reads, and runs the copy
//! only when the digest is the record's ([`crate::host`]).

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::Value;
use sw_digest::{Bundle as BundleKind, Digest};

use crate::ExtensionError;
use crate::manifest::Manifest;

pub const MANIFEST: &str = "manifest.json";
pub const SCHEMAS: &str = "schemas.json";
pub const INSTALL: &str = "install.json";
/// File inside `<bundles_dir>/<bundle_id>/` naming the active content-addressed generation
/// subdirectory (64-hex or `sha256-<64-hex>`).
pub const CURRENT: &str = ".current";

/// The operator's trust in a bundle, from its install record; a manifest never states its
/// own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Trust {
    Trusted,
    Untrusted,
}

/// The operator's install record.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Install {
    pub executable: String,
    /// The executable's SHA-256 as the operator installed it: 64 lowercase hexadecimal
    /// digits.
    pub executable_sha256: String,
    pub trust: Trust,
    /// The principal whose signature verified at install (K4): required of an untrusted
    /// bundle, whose every start checks it again.
    #[serde(default)]
    pub signer: Option<String>,
    /// The digest of the passing conformance report of this build, kept beside it as
    /// `conformance.json`, when `sw provider install` found one (K3, K4).
    #[serde(default)]
    pub conformance: Option<String>,
}

/// One installed subprocess bundle: its checked manifest, its executable with the digest
/// its install record gives, its trust and the Generation they make together.
#[derive(Debug, Clone)]
pub struct Installed {
    pub manifest: Manifest,
    pub executable: PathBuf,
    /// The executable's SHA-256 from the install record, lowercase hexadecimal.
    pub executable_sha256: String,
    pub trust: Trust,
    /// The Generation: the digest of the manifest's digest and the executable's.
    pub generation: Digest<BundleKind>,
    /// The resource limits its process runs under: an untrusted bundle's always, each member
    /// it leaves out the default; a trusted bundle's only those its manifest names (K4).
    pub limits: crate::scope::Limits,
    /// The bundle's directory.
    pub dir: PathBuf,
    /// The principal that signed it, from its install record.
    pub signer: Option<String>,
    /// The digest of the conformance report of this build its install record names.
    pub conformance: Option<String>,
}

/// The reason an untrusted bundle's manifest asks for what the second tier never gives.
pub const UNTRUSTED: &str = "SW_MANIFEST_UNTRUSTED";

impl Installed {
    /// The box its trust gives it.
    pub fn tier(&self) -> crate::confine::Tier {
        match self.trust {
            Trust::Trusted => crate::confine::Tier::First,
            Trust::Untrusted => crate::confine::Tier::Second,
        }
    }

    /// Why an untrusted bundle asks for more than the operator's `ceilings`; none for a
    /// trusted one, or one within them.
    pub fn past(&self, ceilings: &crate::scope::Ceilings) -> Option<ExtensionError> {
        if self.trust != Trust::Untrusted {
            return None;
        }
        let (member, asked, ceiling) = self.limits.past(ceilings)?;
        Some(ExtensionError::Manifest {
            reason: UNTRUSTED,
            message: format!(
                "{} is untrusted and declares limits.{member} {asked}, past the operator's ceiling {ceiling} in forge.yaml's extensions.untrusted.{member}",
                self.manifest.reference()
            ),
        })
    }
}

/// Whether `text` is a SHA-256 as an install record writes it: 64 lowercase hexadecimal
/// digits.
pub fn valid_sha256(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Whether `name` names a content-addressed generation subdirectory under
/// `<bundles_dir>/<bundle_id>/`: either 64 lowercase hex digits or `sha256-<64-hex>`.
pub fn is_digest_dir_name(name: &str) -> bool {
    valid_sha256(name) || name.strip_prefix("sha256-").is_some_and(valid_sha256)
}

/// Whether `name` is an extension-host control or temporary entry (never a bundle payload file
/// such as a dot-prefixed executable like `.worker`).
pub(crate) fn is_host_control_entry(name: &str) -> bool {
    matches!(
        name,
        CURRENT | ".previous" | ".previous.next" | ".previous.old" | ".classes"
    ) || name.ends_with(".upgrade.tmp")
        || name.starts_with(".current.restore.")
        || name
            .strip_prefix('.')
            .and_then(|s| s.strip_suffix(".tmp").or_else(|| s.strip_suffix(".old")))
            .is_some_and(is_digest_dir_name)
}

/// Canonical directory name for `generation` under `<bundles_dir>/<bundle_id>/`: the 64
/// lowercase hexadecimal digits of the digest (without the `sha256:` prefix).
pub fn digest_dir_name(generation: &Digest<BundleKind>) -> String {
    let text = generation.to_string();
    text.strip_prefix("sha256:").unwrap_or(&text).to_owned()
}

/// Content-addressed directory `<bundles_dir>/<bundle_id>/<sha256>/` for `generation`.
pub fn generation_dir(
    bundles_dir: &Path,
    bundle_id: &str,
    generation: &Digest<BundleKind>,
) -> PathBuf {
    bundles_dir
        .join(bundle_id)
        .join(digest_dir_name(generation))
}

/// Finds and reads a non-symlink content-addressed generation directory for `digest` under
/// `<bundle_dir>/<hex>/`, `<bundle_dir>/sha256-<hex>/`, `<bundle_dir>/generations/<hex>/`,
/// `<bundle_dir>/generations/sha256-<hex>/`, or any sibling digest subdir in `bundle_dir` whose
/// installed generation equals `digest`.
pub fn find_generation_installed(
    bundle_dir: &Path,
    digest: &Digest<BundleKind>,
) -> Option<Installed> {
    let hex = digest_dir_name(digest);
    let prefixed = format!("sha256-{hex}");
    let try_dir = |candidate: &Path| {
        if is_real_dir(candidate) && candidate.join(MANIFEST).is_file() {
            read(candidate)
                .ok()
                .filter(|inst| inst.generation == *digest)
        } else {
            None
        }
    };
    let generations = bundle_dir.join("generations");
    let direct_candidates = [
        bundle_dir.join(&hex),
        bundle_dir.join(&prefixed),
        generations.join(&hex),
        generations.join(&prefixed),
    ];
    for candidate in &direct_candidates {
        if candidate.parent() == Some(generations.as_path()) && !is_real_dir(&generations) {
            continue;
        }
        if let Some(inst) = try_dir(candidate) {
            return Some(inst);
        }
    }
    for sub in digest_subdirs(bundle_dir) {
        if let Some(inst) = try_dir(&sub) {
            return Some(inst);
        }
    }
    None
}

/// Whether a non-symlink content-addressed generation directory for `digest` exists under
/// `<bundle_dir>/<hex>/`, `<bundle_dir>/sha256-<hex>/`, `<bundle_dir>/generations/<hex>/`,
/// or `<bundle_dir>/generations/sha256-<hex>/` and reads back with generation digest `digest`.
pub fn has_generation_dir(bundle_dir: &Path, digest: &Digest<BundleKind>) -> bool {
    find_generation_installed(bundle_dir, digest).is_some()
}

fn is_regular_non_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
}

fn all_entries_readable_non_symlinks(dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in entries {
        let Ok(entry) = entry else {
            return false;
        };
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            return false;
        };
        if meta.file_type().is_symlink() {
            return false;
        }
        if meta.is_dir() {
            if !all_entries_readable_non_symlinks(&path) {
                return false;
            }
        } else if !meta.is_file() || std::fs::read(&path).is_err() {
            return false;
        }
    }
    true
}

/// Whether `dir` holds a complete, readable generation directory (every entry a readable
/// non-symlink file or subdirectory, matching executable SHA-256, readable `bundle.sig` when
/// signed/untrusted outside `planted`, matching `conformance.json` digest when recorded, and
/// valid `class.json` for this generation when present) so discarding `.<digest>.old` is safe.
fn generation_dir_intact(dir: &Path) -> bool {
    if !is_real_dir(dir) || !all_entries_readable_non_symlinks(dir) {
        return false;
    }
    for name in [MANIFEST, SCHEMAS, INSTALL] {
        if !is_regular_non_symlink(&dir.join(name)) {
            return false;
        }
    }
    for name in [
        crate::signature::SIGNATURE,
        crate::class::CONFORMANCE,
        crate::signature::CONFORMANCE_SIGNATURE,
        crate::class::CLASS,
    ] {
        let path = dir.join(name);
        match std::fs::symlink_metadata(&path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Ok(meta) if !meta.file_type().is_symlink() && meta.is_file() => {
                if (name == crate::signature::SIGNATURE
                    || name == crate::signature::CONFORMANCE_SIGNATURE)
                    && !std::fs::read(&path).is_ok_and(|b| !b.is_empty())
                {
                    return false;
                }
            }
            _ => return false,
        }
    }
    let Ok(inst) = read(dir) else {
        return false;
    };
    if !is_regular_non_symlink(&inst.executable)
        || !std::fs::read(&inst.executable)
            .is_ok_and(|b| crate::upgrade_stage::sha256_hex(&b) == inst.executable_sha256)
    {
        return false;
    }
    if (inst.signer.is_some() || inst.trust == Trust::Untrusted) && !cfg!(feature = "planted") {
        let sig = dir.join(crate::signature::SIGNATURE);
        if !is_regular_non_symlink(&sig) || !std::fs::read(&sig).is_ok_and(|b| !b.is_empty()) {
            return false;
        }
    }
    if let Some(expected_conf) = &inst.conformance {
        let conf = dir.join(crate::class::CONFORMANCE);
        let ok = is_regular_non_symlink(&conf)
            && std::fs::read(&conf).is_ok_and(|bytes| {
                format!("sha256:{}", crate::upgrade_stage::sha256_hex(&bytes)) == *expected_conf
            });
        if !ok {
            return false;
        }
    }
    let class_path = dir.join(crate::class::CLASS);
    match std::fs::symlink_metadata(&class_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Ok(_) => {
            let valid = std::fs::read_to_string(&class_path)
                .ok()
                .and_then(|s| serde_json::from_str::<crate::class::Recorded>(&s).ok())
                .is_some_and(|rec| {
                    rec.generation == inst.generation.to_string()
                        && (rec.class == "evidence_only"
                            || (rec.class == "authoritative"
                                && sw_kernel::Chain::new(rec.chain).is_ok()))
                });
            if !valid {
                return false;
            }
        }
        Err(_) => return false,
    }
    true
}

/// Recovers any content-addressed generation directory stashed at `.<digest>.old` (and removes
/// leftover `.<digest>.tmp` staging directories) using `.current` and full metadata verification
/// to distinguish committed vs. uncommitted or damaged swaps after an interrupted upgrade crash.
pub fn recover_interrupted_generations(bundle_dir: &Path) {
    let Ok(entries) = std::fs::read_dir(bundle_dir) else {
        return;
    };
    let active_dir = resolve_current_pointer_dir(bundle_dir);
    for entry in entries.filter_map(Result::ok) {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if let Some(rest) = name_str.strip_prefix('.')
            && let Some((stem, suffix)) = rest.split_once('.')
            && is_digest_dir_name(stem)
            && (suffix == "tmp" || suffix.starts_with("tmp."))
        {
            crate::upgrade_stage::remove_entry_any(&entry.path());
            continue;
        }
        let Some((stem, suffix)) = name_str.strip_prefix('.').and_then(|r| r.split_once('.'))
        else {
            continue;
        };
        if !(suffix == "old" || suffix.starts_with("old.")) || !is_digest_dir_name(stem) {
            continue;
        }
        let stashed = entry.path();
        let dest = bundle_dir.join(stem);
        match std::fs::symlink_metadata(&dest) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let _ =
                    crate::upgrade_stage::rename_dir(&stashed, &dest, "recover stashed generation");
            }
            Ok(_) => {
                let is_active = active_dir
                    .as_ref()
                    .zip(std::fs::canonicalize(&dest).ok())
                    .is_some_and(|(a, d)| *a == d);
                if (is_active && generation_dir_intact(&dest))
                    || (generation_dir_intact(&dest)
                        && (!is_real_dir(&stashed) || !stashed.join(MANIFEST).is_file()))
                {
                    crate::upgrade_stage::remove_entry_any(&stashed);
                } else {
                    crate::upgrade_stage::remove_entry_any(&dest);
                    let _ = crate::upgrade_stage::rename_dir(
                        &stashed,
                        &dest,
                        "recover stashed generation",
                    );
                }
            }
            Err(_) => {}
        }
    }
}

fn is_real_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
}

fn collect_digest_dirs(parent: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(parent) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        let p = entry.path();
        if is_real_dir(&p)
            && p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| !n.starts_with('.') && is_digest_dir_name(n))
        {
            out.push(p);
        }
    }
}

/// Sorted non-hidden, non-symlink content-addressed subdirectories inside `bundle_dir`
/// (both direct `<bundle>/<hex>` and nested `<bundle>/generations/<hex>`).
pub fn digest_subdirs(bundle_dir: &Path) -> Vec<PathBuf> {
    let mut subdirs = Vec::new();
    collect_digest_dirs(bundle_dir, &mut subdirs);
    let generations_dir = bundle_dir.join("generations");
    if is_real_dir(&generations_dir) {
        collect_digest_dirs(&generations_dir, &mut subdirs);
    }
    subdirs.sort();
    subdirs
}

fn is_contained_digest_subdir(canon_root: &Path, candidate: &Path) -> Option<PathBuf> {
    let resolved = std::fs::canonicalize(candidate).ok()?;
    let parent = resolved.parent()?;
    let contained = parent == canon_root
        || (parent.file_name().and_then(|n| n.to_str()) == Some("generations")
            && parent.parent() == Some(canon_root)
            && is_real_dir(&canon_root.join("generations")));
    if !contained {
        return None;
    }
    let name = resolved.file_name()?.to_str()?;
    if !is_digest_dir_name(name) || !is_real_dir(&resolved) || !resolved.join(MANIFEST).is_file() {
        return None;
    }
    Some(resolved)
}

fn resolve_current_pointer_dir(bundle_dir: &Path) -> Option<PathBuf> {
    let canon_root = std::fs::canonicalize(bundle_dir).ok()?;
    let pointer = bundle_dir.join(CURRENT);
    let meta = std::fs::symlink_metadata(&pointer).ok()?;
    if meta.file_type().is_symlink() {
        return is_contained_digest_subdir(&canon_root, &pointer);
    }
    if meta.is_file()
        && let Ok(raw) = std::fs::read_to_string(&pointer)
    {
        let name = raw.trim();
        let target = if !name.is_empty() && !name.contains(['/', '\\']) && is_digest_dir_name(name)
        {
            Some(bundle_dir.join(name))
        } else if let Some(hex) = name.strip_prefix("generations/")
            && !hex.is_empty()
            && !hex.contains(['/', '\\'])
            && is_digest_dir_name(hex)
            && is_real_dir(&bundle_dir.join("generations"))
        {
            Some(bundle_dir.join("generations").join(hex))
        } else {
            None
        };
        if let Some(target) = target
            && is_real_dir(&target)
        {
            return is_contained_digest_subdir(&canon_root, &target);
        }
    }
    None
}

/// Active generation directory inside `<bundles_dir>/<bundle_id>/`:
/// 1. `.current` pointer (symlink or file naming a direct `<hex>` or nested `generations/<hex>`
///    digest subdirectory contained strictly inside `bundle_dir`),
/// 2. Legacy flat `<bundles_dir>/<bundle_id>/` when it holds `manifest.json` directly.
///
/// Never silently picks an arbitrary digest directory when a CAS store has a missing or
/// corrupt `.current` pointer.
pub fn current_dir(bundle_dir: &Path) -> Option<PathBuf> {
    if let Some(resolved) = resolve_current_pointer_dir(bundle_dir) {
        return Some(resolved);
    }
    if bundle_dir.join(MANIFEST).is_file() {
        return Some(bundle_dir.to_path_buf());
    }
    None
}

/// The Generation of a bundle whose manifest has the digest `manifest` and whose executable
/// has the SHA-256 `executable`: the digest of `{"executable": .., "manifest": ..}`.
pub fn generation(
    manifest: &Digest<BundleKind>,
    executable: &str,
) -> Result<Digest<BundleKind>, ExtensionError> {
    let text =
        serde_json::json!({"manifest": manifest.to_string(), "executable": executable}).to_string();
    sw_digest::digest::<BundleKind>(&text).map_err(|e| ExtensionError::Manifest {
        reason: "SW_MANIFEST_INCOMPLETE",
        message: e.to_string(),
    })
}

fn problem(path: &Path, message: impl Into<String>) -> ExtensionError {
    ExtensionError::Installed {
        path: path.display().to_string(),
        message: message.into(),
    }
}

/// The bundle installed in `dir`.
pub fn read(dir: &Path) -> Result<Installed, ExtensionError> {
    let text = |name: &str| {
        std::fs::read_to_string(dir.join(name)).map_err(|e| problem(&dir.join(name), e.to_string()))
    };
    let manifest_text = text(MANIFEST)?;
    let schemas: BTreeMap<String, Value> = serde_json::from_str(&text(SCHEMAS)?)
        .map_err(|e| problem(&dir.join(SCHEMAS), e.to_string()))?;
    let install: Install = serde_json::from_str(&text(INSTALL)?)
        .map_err(|e| problem(&dir.join(INSTALL), e.to_string()))?;
    if install.executable.is_empty()
        || install.executable.contains(['/', '\\'])
        || install.executable == "."
        || install.executable == ".."
    {
        return Err(problem(
            &dir.join(INSTALL),
            format!(
                "names executable {:?}; it is a file name in the bundle's directory",
                install.executable
            ),
        ));
    }
    if !valid_sha256(&install.executable_sha256) {
        return Err(problem(
            &dir.join(INSTALL),
            "names no executable_sha256 of 64 lowercase hexadecimal digits",
        ));
    }
    let executable = dir.join(&install.executable);
    let meta = std::fs::metadata(&executable).map_err(|e| problem(&executable, e.to_string()))?;
    if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
        return Err(problem(&executable, "is not an executable file"));
    }
    let manifest = Manifest::read(&manifest_text, &schemas)?;
    if manifest.host() != sw_kernel::Host::Subprocess {
        return Err(problem(
            &dir.join(MANIFEST),
            format!("{} is not a subprocess bundle", manifest.reference()),
        ));
    }
    let executable = std::path::absolute(&executable).unwrap_or(executable);
    let generation = generation(&manifest.digest, &install.executable_sha256)?;
    if let Some(dir_name) = dir.file_name().and_then(|n| n.to_str())
        && is_digest_dir_name(dir_name)
    {
        let expected_hex = dir_name.strip_prefix("sha256-").unwrap_or(dir_name);
        let actual_hex = digest_dir_name(&generation);
        if expected_hex != actual_hex {
            return Err(problem(
                dir,
                format!(
                    "content-addressed directory {dir_name} does not match bundle generation sha256:{actual_hex}"
                ),
            ));
        }
    }
    let declared = manifest.limits();
    let limits = match install.trust {
        Trust::Trusted => declared,
        Trust::Untrusted => {
            untrusted(&manifest)?;
            if install.signer.as_deref().is_none_or(str::is_empty) {
                return Err(problem(
                    &dir.join(INSTALL),
                    format!(
                        "{} is untrusted and its install record names no signer; a third party's bundle installs signed, with sw provider install --untrusted",
                        manifest.reference()
                    ),
                ));
            }
            declared.or(crate::scope::UNTRUSTED_DEFAULT)
        }
    };
    Ok(Installed {
        manifest,
        executable,
        executable_sha256: install.executable_sha256,
        trust: install.trust,
        generation,
        limits,
        dir: std::path::absolute(dir).unwrap_or_else(|_| dir.to_path_buf()),
        signer: install.signer,
        conformance: install.conformance,
    })
}

/// Refuses what an untrusted bundle's manifest may never ask for (provider-kinds-k4.md,
/// decision 10): a Unix socket reached through `deps.http`, which is a local tool's and the
/// first tier's, and a device.
fn untrusted(manifest: &Manifest) -> Result<(), ExtensionError> {
    let reference = manifest.reference();
    let refuse = |message: String| ExtensionError::Manifest {
        reason: UNTRUSTED,
        message,
    };
    if manifest
        .manifest
        .provider
        .as_ref()
        .is_some_and(|p| !p.sockets.is_empty())
    {
        return Err(refuse(format!(
            "{reference} is untrusted and names provider.sockets; an untrusted bundle reaches HTTPS destinations through the broker only"
        )));
    }
    if !manifest.manifest.devices.is_empty() {
        return Err(refuse(format!(
            "{reference} is untrusted and names devices {:?}; an untrusted bundle is given none",
            manifest.manifest.devices
        )));
    }
    Ok(())
}

/// Every bundle installed under `dir`, and the directories that did not load; a missing
/// `dir` holds none. An untrusted bundle is held to the default ceilings.
pub fn load(dir: &Path) -> (Vec<Installed>, Vec<ExtensionError>) {
    load_within(dir, &crate::scope::Ceilings::default())
}

/// Result of scanning one or more bundle store roots in precedence order.
#[derive(Debug, Clone, Default)]
pub struct LoadedBundles {
    /// Every valid installed bundle generation across all roots (deduped by generation digest).
    pub installed: Vec<Installed>,
    /// Active `.current` generation per bundle ID, respecting root precedence (earlier root wins).
    pub current: BTreeMap<String, Digest<BundleKind>>,
    /// Directories that failed validation or ceilings.
    pub problems: Vec<ExtensionError>,
}

/// Scans `roots` in precedence order (e.g. `[state/bundles, config/bundles]`), loading all
/// content-addressed and legacy-flat generations while recording each bundle ID's active
/// `.current` generation from the highest-precedence root that contains it.
pub fn load_from_roots(roots: &[&Path], ceilings: &crate::scope::Ceilings) -> LoadedBundles {
    let mut loaded = Vec::new();
    let mut current: BTreeMap<String, Digest<BundleKind>> = BTreeMap::new();
    let mut seen_generations = std::collections::BTreeSet::new();
    let mut problems = Vec::new();
    for root in roots {
        let Ok(entries) = std::fs::read_dir(root) else {
            continue;
        };
        let mut dirs: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                std::fs::symlink_metadata(p)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
                    && !p
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with('.'))
            })
            .collect();
        dirs.sort();
        for bundle_dir in dirs {
            recover_interrupted_generations(&bundle_dir);
            let mut push_one = |candidate: &Path| -> Option<(String, Digest<BundleKind>)> {
                match read(candidate) {
                    Ok(installed) => match installed.past(ceilings) {
                        Some(past) => {
                            problems.push(past);
                            None
                        }
                        None => {
                            let id = installed.manifest.id().to_owned();
                            let gen_id = installed.generation;
                            if seen_generations.insert(gen_id) {
                                loaded.push(installed);
                            }
                            Some((id, gen_id))
                        }
                    },
                    Err(e) => {
                        problems.push(e);
                        None
                    }
                }
            };
            let nested = digest_subdirs(&bundle_dir);
            let mut cur_for_dir = None;
            if let Some(cur_path) = current_dir(&bundle_dir)
                && let Ok(cur_inst) = read(&cur_path)
                && cur_inst.past(ceilings).is_none()
            {
                cur_for_dir = Some((cur_inst.manifest.id().to_owned(), cur_inst.generation));
            }
            if nested.is_empty() {
                if let Some((id, gen_id)) = push_one(&bundle_dir) {
                    current.entry(id).or_insert(gen_id);
                }
                continue;
            }
            for gen_dir in nested {
                push_one(&gen_dir);
            }
            if bundle_dir.join(MANIFEST).is_file() {
                push_one(&bundle_dir);
            }
            if let Some((id, gen_id)) = cur_for_dir {
                current.entry(id).or_insert(gen_id);
            } else if std::fs::symlink_metadata(bundle_dir.join(CURRENT)).is_ok() {
                problems.push(problem(
                    &bundle_dir.join(CURRENT),
                    "content-addressed bundle has an invalid or dangling .current pointer",
                ));
            }
        }
    }
    LoadedBundles {
        installed: loaded,
        current,
        problems,
    }
}

/// Every bundle installed under `dir`, an untrusted one only within the operator's
/// `ceilings`, and the directories that did not load.
///
/// Supports both the 2-level content-addressed layout `<bundles_dir>/<bundle_id>/<sha256>/`
/// (allowing multiple pinned generations of one bundle ID to coexist across Contexts) and the
/// legacy flat `<bundles_dir>/<bundle_id>/` layout. Hidden entries (such as `.previous` and
/// `.current`) are skipped.
pub fn load_within(
    dir: &Path,
    ceilings: &crate::scope::Ceilings,
) -> (Vec<Installed>, Vec<ExtensionError>) {
    let loaded = load_from_roots(&[dir], ceilings);
    (loaded.installed, loaded.problems)
}
