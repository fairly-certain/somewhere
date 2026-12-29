//! Content-addressed cache storage for prebuilt harness binaries and test passes.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::SystemTime;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sw_tools_core::atomic::{ensure_dir, write_atomic};
use sw_tools_core::time::now_utc;

use crate::LandError;
use crate::harness_key::{
    DEV_PROFILE, DIST_PROFILE, GATES_PROFILE, HarnessKey, HarnessKeys, HarnessSpec, sha256_hex,
};
use crate::lock::{Lock, take_lock, take_shared_lock, try_lock};

/// Number of binary keys retained by cache pruning.
pub const HARNESS_KEEP: usize = 5;

const MANIFEST_FILE: &str = "key.json";
const PASSES_FOLDER: &str = "tests";

/// On-disk `key.json` manifest stored inside each harness key directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct HarnessManifest {
    pub key: String,
    pub built_at: Timestamp,
    pub from: String,
    pub profile: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec: Option<HarnessSpec>,
    pub inputs: String,
    pub files: BTreeMap<String, String>,
}

/// On-disk record indicating harness tests passed with a given binary key.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct TestsPass {
    tests: String,
    binary: String,
    passed_at: Timestamp,
    from: String,
    inputs: String,
}

/// Cache directory holding prebuilt harness binaries keyed by 64-hex SHA-256 digests.
#[derive(Debug, Clone)]
pub struct HarnessCache {
    /// Root cache directory.
    pub root: PathBuf,
    /// Number of most-recently-used keys to retain during pruning.
    pub keep: usize,
}

impl HarnessCache {
    /// Resolves the default harness cache directory from environment variables.
    pub fn default_location() -> Result<Self, LandError> {
        let root = if let Some(r) =
            std::env::var_os("SOMEWHERE_HARNESS_CACHE").filter(|v| !v.is_empty())
        {
            PathBuf::from(r)
        } else if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
            PathBuf::from(xdg).join("somewhere").join("harness")
        } else {
            let home = std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .ok_or_else(|| LandError::Message("HOME is not set".to_owned()))?;
            PathBuf::from(home)
                .join(".cache")
                .join("somewhere")
                .join("harness")
        };
        Ok(Self {
            root,
            keep: HARNESS_KEEP,
        })
    }

    /// Returns the directory storing artefacts for `key`.
    pub fn key_dir(&self, key: &str) -> PathBuf {
        self.root.join(key)
    }

    pub(crate) fn lock_path(&self, name: &str) -> PathBuf {
        self.root.join("locks").join(format!("{name}.lock"))
    }

    fn complete(&self, key: &str) -> bool {
        self.key_dir(key).join(MANIFEST_FILE).exists()
    }

    /// Verifies `key.json` and every binary's executable bit and SHA-256 digest.
    pub fn verify(&self, key: &str) -> Result<(), LandError> {
        let dir = self.key_dir(key);
        let manifest_path = dir.join(MANIFEST_FILE);
        let data = fs::read(&manifest_path)
            .map_err(|e| LandError::Message(format!("{}: {e}", manifest_path.display())))?;
        let m: HarnessManifest = serde_json::from_slice(&data)
            .map_err(|e| LandError::Message(format!("key.json: {e}")))?;
        if m.key != key {
            let short = &m.key[..m.key.len().min(12)];
            return Err(LandError::Message(format!("key.json names key {short}")));
        }
        if m.profile != DEV_PROFILE && m.profile != GATES_PROFILE && m.profile != DIST_PROFILE {
            return Err(LandError::Message(format!(
                "key.json names the profile {:?}, not {DEV_PROFILE}, {GATES_PROFILE} or {DIST_PROFILE}",
                m.profile
            )));
        }
        let spec = m
            .spec
            .as_ref()
            .map_or_else(HarnessSpec::default, HarnessSpec::normalized);
        for bin in spec.binaries(&m.profile) {
            let Some(want) = m.files.get(&bin.dest) else {
                return Err(LandError::Message(format!(
                    "key.json records no {}",
                    bin.dest
                )));
            };
            let path = dir.join(&bin.dest);
            let meta = fs::metadata(&path)
                .map_err(|e| LandError::Message(format!("{}: {e}", path.display())))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                if meta.permissions().mode() & 0o111 == 0 {
                    return Err(LandError::Message(format!(
                        "{} is not executable",
                        bin.dest
                    )));
                }
            }
            #[cfg(not(unix))]
            let _ = meta;
            let got = file_sha256(&path)?;
            if &got != want {
                let gs = &got[..got.len().min(12)];
                let ws = &want[..want.len().min(12)];
                return Err(LandError::Message(format!(
                    "{}'s SHA-256 is {gs}, not the {ws} key.json records",
                    bin.dest
                )));
            }
        }
        Ok(())
    }

    pub(crate) fn use_key(
        &self,
        key: &str,
        out: &mut dyn Write,
        cancel: Option<&Arc<AtomicBool>>,
    ) -> Result<Option<(PathBuf, Lock)>, LandError> {
        let short = &key[..key.len().min(12)];
        let (lock, _) = take_shared_lock(&self.lock_path(key), cancel, || {
            let _ = writeln!(
                out,
                "harness: waiting for the build of key {short} that is running"
            );
        })?;
        if !self.complete(key) {
            let _ = lock.release();
            return Ok(None);
        }
        if let Err(err) = self.verify(key) {
            let _ = writeln!(
                out,
                "harness: key {short} fails its check, so it is built again: {err}"
            );
            let _ = lock.release();
            return Ok(None);
        }
        self.touch(key);
        Ok(Some((self.key_dir(key), lock)))
    }

    pub(crate) fn touch(&self, key: &str) {
        let manifest = self.key_dir(key).join(MANIFEST_FILE);
        if let Ok(file) = File::open(&manifest) {
            let now = now_utc();
            let secs = now.as_second();
            let nanos = now.subsec_nanosecond();
            let dur = std::time::Duration::new(
                u64::try_from(secs.max(0)).unwrap_or(0),
                u32::try_from(nanos.max(0)).unwrap_or(0),
            );
            let _ = file.set_modified(SystemTime::UNIX_EPOCH + dur);
        }
    }

    /// Ensures `key` exists and passes verification in the cache, building it via `build` if not.
    pub(crate) fn ensure(
        &self,
        key: &HarnessKey,
        out: &mut dyn Write,
        cancel: Option<&Arc<AtomicBool>>,
        waiting: impl FnOnce(&mut dyn Write),
        build: impl FnOnce(
            &Path,
            &mut dyn Write,
        ) -> Result<(String, BTreeMap<String, String>), LandError>,
    ) -> Result<(PathBuf, bool), LandError> {
        let (_lock, _) = take_lock(&self.lock_path(&key.hex), cancel, || waiting(&mut *out))?;
        let dir = self.key_dir(&key.hex);
        if self.complete(&key.hex) {
            match self.verify(&key.hex) {
                Ok(()) => {
                    self.touch(&key.hex);
                    return Ok((dir, false));
                }
                Err(err) => {
                    let _ = writeln!(
                        out,
                        "harness: key {} fails its check: building it again: {err}",
                        key.short()
                    );
                }
            }
        }
        remove_dir_all_if_exists(&dir)?;
        ensure_dir(&dir, 0o755)?;
        let (from, files) = match build(&dir, &mut *out) {
            Ok(res) => res,
            Err(err) => {
                let _ = remove_dir_all_if_exists(&dir);
                return Err(err);
            }
        };
        let norm = key.spec.normalized();
        let spec = if norm.is_default() { None } else { Some(norm) };
        let manifest = HarnessManifest {
            key: key.hex.clone(),
            built_at: now_utc(),
            from,
            profile: key.profile.clone(),
            spec,
            inputs: key.text.clone(),
            files,
        };
        let mut data = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| LandError::Message(format!("encode key.json: {e}")))?;
        data.push(b'\n');
        if let Err(err) = write_atomic(&dir.join(MANIFEST_FILE), &data, 0o644, 0o755) {
            let _ = remove_dir_all_if_exists(&dir);
            return Err(err.into());
        }
        self.touch(&key.hex);
        if let Err(err) = self.prune(out) {
            let _ = writeln!(out, "harness: prune the cache: {err}");
        }
        Ok((dir, true))
    }

    pub(crate) fn prune(&self, out: &mut dyn Write) -> Result<(), LandError> {
        let entries = match fs::read_dir(&self.root) {
            Ok(e) => e,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(LandError::Message(format!("{}: {e}", self.root.display()))),
        };
        let mut keys: Vec<(String, SystemTime)> = Vec::new();
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(_) => continue,
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            if !entry.file_type().is_ok_and(|t| t.is_dir()) || !is_hex_key(&name) {
                continue;
            }
            let manifest = self.root.join(&name).join(MANIFEST_FILE);
            match fs::metadata(&manifest).and_then(|m| m.modified()) {
                Ok(at) => keys.push((name, at)),
                Err(_) => {
                    let _ = self.remove_key(&name, "a build that did not finish", out);
                }
            }
        }
        keys.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        for (name, _) in keys.into_iter().skip(self.keep) {
            let why = format!("older than the {} keys used last", self.keep);
            let _ = self.remove_key(&name, &why, out);
        }
        Ok(())
    }

    fn remove_key(&self, key: &str, why: &str, out: &mut dyn Write) -> Result<(), LandError> {
        let Some(lock) = try_lock(&self.lock_path(key))? else {
            return Ok(());
        };
        remove_dir_all_if_exists(&self.key_dir(key))?;
        let short = &key[..key.len().min(12)];
        let _ = writeln!(out, "harness: removed key {short}: {why}");
        let _ = lock.release();
        Ok(())
    }

    pub(crate) fn lookup(&self, key: &str) -> Option<PathBuf> {
        if !self.complete(key) || self.verify(key).is_err() {
            return None;
        }
        self.touch(key);
        Some(self.key_dir(key))
    }

    fn pass_path(&self, keys: &HarnessKeys) -> PathBuf {
        self.key_dir(&keys.binary.hex)
            .join(PASSES_FOLDER)
            .join(format!("{}.json", keys.tests.hex))
    }

    pub(crate) fn passed(&self, keys: &HarnessKeys) -> bool {
        let Ok(data) = fs::read(self.pass_path(keys)) else {
            return false;
        };
        let Ok(p) = serde_json::from_slice::<TestsPass>(&data) else {
            return false;
        };
        p.tests == keys.tests.hex && p.binary == keys.binary.hex
    }

    pub(crate) fn record_pass(
        &self,
        keys: &HarnessKeys,
        from: &str,
        out: &mut dyn Write,
    ) -> Result<(), LandError> {
        let record = TestsPass {
            tests: keys.tests.hex.clone(),
            binary: keys.binary.hex.clone(),
            passed_at: now_utc(),
            from: from.to_owned(),
            inputs: keys.tests.text.clone(),
        };
        let mut data = serde_json::to_vec_pretty(&record)
            .map_err(|e| LandError::Message(format!("encode tests pass: {e}")))?;
        data.push(b'\n');
        write_atomic(&self.pass_path(keys), &data, 0o644, 0o755)?;
        let _ = writeln!(
            out,
            "harness: tests key {} passed with binary key {}: recorded",
            keys.tests.short(),
            keys.binary.short()
        );
        Ok(())
    }
}

fn is_hex_key(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn file_sha256(path: &Path) -> Result<String, LandError> {
    let data =
        fs::read(path).map_err(|e| LandError::Message(format!("{}: {e}", path.display())))?;
    Ok(sha256_hex(&data))
}

fn remove_dir_all_if_exists(dir: &Path) -> Result<(), LandError> {
    match fs::remove_dir_all(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(LandError::Message(format!("{}: {e}", dir.display()))),
    }
}
