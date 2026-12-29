//! Content- and metadata-fingerprinted cache for `cargo metadata --format-version 1 --no-deps --locked`.
//!
//! Stores cache files under `toolcache::tool_cache_dir()` (outside the repository/worktree)
//! as `<64-hex-sha256-fingerprint>\n<raw-cargo-metadata-json>`. Any uncertainty (unparseable
//! manifest, glob workspace members, missing cache dir, non-`NotFound` I/O error, or corrupt
//! payload) transparently skips the cache and runs `cargo metadata` live.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::time::UNIX_EPOCH;

use serde::Deserialize;
use sw_tools_core::atomic::write_atomic;
use sw_tools_core::hash::sha256_hex;
use sw_tools_core::time::monotonic_elapsed;

use crate::ChecksError;
use crate::metadata::parse_metadata_with_target;
use crate::tier::Crate;
use crate::trace::Tracer;

/// Environment variable that bypasses reading and writing the `cargo metadata` cache when set to `"1"`.
pub const NO_METADATA_CACHE_ENV: &str = "SW_CHECKS_NO_METADATA_CACHE";

/// Cache schema version embedded in both filename and fingerprint.
pub const CACHE_SCHEMA_VERSION: &str = "v1";

/// Environment variables that affect `cargo metadata --no-deps` output or `target_directory`.
pub const FINGERPRINT_ENV_VARS: &[&str] = &[
    "CARGO_TARGET_DIR",
    "CARGO_BUILD_TARGET_DIR",
    "CARGO_HOME",
    "RUSTUP_TOOLCHAIN",
];

#[derive(Debug, Deserialize)]
struct RootManifest {
    #[serde(default)]
    workspace: Option<WorkspaceTable>,
    #[serde(default)]
    package: Option<toml::Value>,
}

#[derive(Debug, Deserialize)]
struct WorkspaceTable {
    #[serde(default)]
    members: Option<Vec<String>>,
}

/// Returns the cache file path for `canonical_root` under `cache_dir`.
pub fn cache_path(cache_dir: &Path, canonical_root: &Path) -> PathBuf {
    let root_hash = sha256_hex(canonical_root.as_os_str().as_encoded_bytes());
    let short = &root_hash[..16];
    cache_dir.join(format!(
        "cargo-metadata-{CACHE_SCHEMA_VERSION}-{short}.json"
    ))
}

/// Parses a cache file into `(fingerprint_hex, raw_metadata_json_bytes)`.
pub fn parse_cache_payload(bytes: &[u8]) -> Option<(&str, &[u8])> {
    let newline = bytes.iter().position(|&b| b == b'\n')?;
    let fp = std::str::from_utf8(&bytes[..newline]).ok()?;
    if fp.len() != 64 || !fp.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let payload = &bytes[newline + 1..];
    if payload.is_empty() {
        return None;
    }
    Some((fp, payload))
}

/// Loads `(Vec<Crate>, target_directory)` using the on-disk metadata cache when safe.
///
/// Falls back cleanly to `run_live` on cache miss, bypass, fingerprint uncertainty,
/// corrupt/truncated cache data, or cache write failure.
pub fn load_crates_with_target_cached(
    root: &Path,
    tracer: &Tracer<'_>,
    cache_dir: Option<&Path>,
    disabled: bool,
    env_get: &dyn Fn(&str) -> Option<OsString>,
    run_live: &dyn Fn() -> Result<String, ChecksError>,
) -> Result<(Vec<Crate>, String), ChecksError> {
    let cache_target = if disabled {
        None
    } else if let Some(dir) = cache_dir {
        compute_fingerprint(root, env_get).map(|(canonical_root, fingerprint)| {
            let path = cache_path(dir, &canonical_root);
            (path, fingerprint)
        })
    } else {
        None
    };

    if let Some((ref path, ref expected_fp)) = cache_target {
        let began = monotonic_elapsed();
        if let Ok(bytes) = fs::read(path)
            && let Some((cached_fp, payload)) = parse_cache_payload(&bytes)
            && cached_fp == expected_fp.as_str()
            && let Ok(parsed) = parse_metadata_with_target(root, payload)
        {
            tracer.since("cache-hit: cargo metadata", began);
            return Ok(parsed);
        }
    }

    let text = run_live()?;
    let parsed = parse_metadata_with_target(root, text.as_bytes())?;

    if let Some((ref path, ref fp)) = cache_target
        && compute_fingerprint(root, env_get).is_some_and(|(_, after_fp)| after_fp == *fp)
    {
        let mut buf = Vec::with_capacity(fp.len() + 1 + text.len());
        buf.extend_from_slice(fp.as_bytes());
        buf.push(b'\n');
        buf.extend_from_slice(text.as_bytes());
        // Best-effort cache write: never fail checks when the cache directory is read-only.
        let _ = write_atomic(path, &buf, 0o600, 0o750);
    }

    Ok(parsed)
}

/// Computes `(canonical_root, sha256_hex_fingerprint)` for `root`, or `None` if caching
/// should be skipped safely.
pub fn compute_fingerprint(
    root: &Path,
    env_get: &dyn Fn(&str) -> Option<OsString>,
) -> Option<(PathBuf, String)> {
    let canonical_root = fs::canonicalize(root).ok()?;
    let root_manifest_bytes = fs::read(canonical_root.join("Cargo.toml")).ok()?;
    let members = parse_literal_members(&root_manifest_bytes)?;

    let mut buf = Vec::with_capacity(8192);
    feed_bytes(&mut buf, "schema", CACHE_SCHEMA_VERSION.as_bytes());
    feed_bytes(
        &mut buf,
        "root",
        canonical_root.as_os_str().as_encoded_bytes(),
    );

    for var in FINGERPRINT_ENV_VARS {
        let val = env_get(var);
        match val.as_ref() {
            Some(v) => feed_bytes(&mut buf, var, v.as_encoded_bytes()),
            None => feed_absent(&mut buf, var),
        }
    }

    feed_bytes(&mut buf, "root-manifest", &root_manifest_bytes);
    feed_meta(&mut buf, "cargo-lock", &canonical_root.join("Cargo.lock"))?;

    // Cargo reads `.cargo/config.toml` and `.cargo/config` in the repo and every ancestor dir.
    for ancestor in canonical_root.ancestors() {
        feed_bytes(
            &mut buf,
            "ancestor-dir",
            ancestor.as_os_str().as_encoded_bytes(),
        );
        feed_meta_and_bytes(
            &mut buf,
            "cargo-config-toml",
            &ancestor.join(".cargo").join("config.toml"),
        )?;
        feed_meta_and_bytes(
            &mut buf,
            "cargo-config",
            &ancestor.join(".cargo").join("config"),
        )?;
    }
    if let Some(cargo_home) = resolve_cargo_home(env_get) {
        feed_meta(
            &mut buf,
            "home-cargo-config-toml",
            &cargo_home.join("config.toml"),
        )?;
        feed_meta(&mut buf, "home-cargo-config", &cargo_home.join("config"))?;
    } else {
        feed_absent(&mut buf, "home-cargo-config");
    }

    for member in &members {
        feed_member(&mut buf, &canonical_root, member)?;
    }

    Some((canonical_root, sha256_hex(&buf)))
}

fn resolve_cargo_home(env_get: &dyn Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    if let Some(v) = env_get("CARGO_HOME")
        && !v.is_empty()
    {
        return Some(PathBuf::from(v));
    }
    let home = env_get("HOME")?;
    if home.is_empty() {
        return None;
    }
    Some(PathBuf::from(home).join(".cargo"))
}

fn parse_literal_members(manifest_bytes: &[u8]) -> Option<BTreeSet<String>> {
    let manifest: RootManifest = toml::from_slice(manifest_bytes).ok()?;
    let mut out = BTreeSet::new();
    let has_package = manifest.package.is_some();

    if let Some(ws) = manifest.workspace
        && let Some(members) = ws.members
    {
        for raw in members {
            let norm = normalize_literal_member(&raw)?;
            out.insert(norm);
        }
    }
    if has_package {
        out.insert(".".to_owned());
    }
    if out.is_empty() {
        return None;
    }
    Some(out)
}

fn normalize_literal_member(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.bytes().any(|b| matches!(b, b'*' | b'?' | b'[' | b']')) {
        return None;
    }
    let path = Path::new(raw);
    if path.is_absolute() {
        return None;
    }
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                parts.push(seg.to_str()?);
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if parts.is_empty() {
        Some(".".to_owned())
    } else {
        Some(parts.join("/"))
    }
}

fn feed_member(buf: &mut Vec<u8>, canonical_root: &Path, member: &str) -> Option<()> {
    feed_bytes(buf, "member", member.as_bytes());
    let dir = if member == "." {
        canonical_root.to_path_buf()
    } else {
        canonical_root.join(member)
    };

    // Include member Cargo.toml metadata (catches `touch`) and raw bytes (catches same-tick edits).
    feed_meta_and_bytes(buf, "member-manifest", &dir.join("Cargo.toml"))?;
    feed_meta(buf, "member-build-rs", &dir.join("build.rs"))?;

    let src_dir = dir.join("src");
    feed_meta(buf, "member-src", &src_dir)?;
    feed_exists(buf, "member-src-lib", &src_dir.join("lib.rs"))?;
    feed_exists(buf, "member-src-main", &src_dir.join("main.rs"))?;
    feed_dir_metadata_and_names(buf, "member-src-bin", &src_dir.join("bin"))?;

    feed_tests_dir(buf, &dir.join("tests"))?;
    Some(())
}

fn feed_tests_dir(buf: &mut Vec<u8>, tests_dir: &Path) -> Option<()> {
    let exists = feed_meta(buf, "member-tests", tests_dir)?;
    if !exists {
        return Some(());
    }
    let read_dir = match fs::read_dir(tests_dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            feed_absent(buf, "member-tests-entries");
            return Some(());
        }
        Err(_) => return None,
    };

    let mut entries = Vec::new();
    for item in read_dir {
        let entry = item.ok()?;
        let name = entry.file_name();
        let path = entry.path();
        entries.push((name, path));
    }
    entries.sort_by(|a, b| a.0.as_encoded_bytes().cmp(b.0.as_encoded_bytes()));

    feed_bytes(
        buf,
        "member-tests-count",
        entries.len().to_string().as_bytes(),
    );
    for (name, path) in entries {
        let name_bytes = name.as_encoded_bytes();
        let is_rs = name_bytes.ends_with(b".rs");
        match fs::metadata(&path) {
            Ok(meta) if meta.is_dir() => {
                feed_bytes(buf, "test-subdir", name_bytes);
                feed_meta_fields(buf, &meta)?;
                feed_dir_metadata_and_names(buf, "test-subdir-entries", &path)?;
            }
            Ok(_) if is_rs => {
                feed_bytes(buf, "test-rs", name_bytes);
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {
                if is_rs {
                    feed_bytes(buf, "test-dangling", name_bytes);
                }
            }
            Err(_) => return None,
        }
    }
    Some(())
}

fn feed_dir_metadata_and_names(buf: &mut Vec<u8>, tag: &str, dir: &Path) -> Option<()> {
    let exists = feed_meta(buf, tag, dir)?;
    if !exists {
        return Some(());
    }
    let read_dir = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            feed_absent(buf, tag);
            return Some(());
        }
        Err(_) => return None,
    };
    let mut names = Vec::new();
    for item in read_dir {
        let entry = item.ok()?;
        let name = entry.file_name();
        let ft = entry.file_type().ok()?;
        let kind = if ft.is_dir() {
            b'd'
        } else if ft.is_file() {
            b'f'
        } else {
            b'o'
        };
        names.push((name, kind));
    }
    names.sort_by(|a, b| a.0.as_encoded_bytes().cmp(b.0.as_encoded_bytes()));
    feed_bytes(buf, tag, names.len().to_string().as_bytes());
    for (name, kind) in names {
        buf.push(kind);
        feed_bytes(buf, "e", name.as_encoded_bytes());
    }
    Some(())
}

fn feed_exists(buf: &mut Vec<u8>, tag: &str, path: &Path) -> Option<()> {
    match fs::metadata(path) {
        Ok(meta) => {
            let kind: &[u8] = if meta.is_dir() {
                b"dir"
            } else if meta.is_file() {
                b"file"
            } else {
                b"other"
            };
            feed_bytes(buf, tag, kind);
            Some(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            feed_absent(buf, tag);
            Some(())
        }
        Err(_) => None,
    }
}

fn feed_meta(buf: &mut Vec<u8>, tag: &str, path: &Path) -> Option<bool> {
    match fs::metadata(path) {
        Ok(meta) => {
            feed_bytes(buf, tag, b"present");
            feed_meta_fields(buf, &meta)?;
            Some(true)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            feed_absent(buf, tag);
            Some(false)
        }
        Err(_) => None,
    }
}

fn feed_meta_and_bytes(buf: &mut Vec<u8>, tag: &str, path: &Path) -> Option<()> {
    let exists = feed_meta(buf, tag, path)?;
    if !exists {
        return Some(());
    }
    match fs::read(path) {
        Ok(bytes) => {
            feed_bytes(buf, tag, &bytes);
            Some(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            feed_absent(buf, tag);
            Some(())
        }
        Err(_) => None,
    }
}

fn feed_meta_fields(buf: &mut Vec<u8>, meta: &fs::Metadata) -> Option<()> {
    let kind = if meta.is_dir() {
        "d"
    } else if meta.is_file() {
        "f"
    } else {
        "o"
    };
    let mtime = meta.modified().ok()?;
    let (sign, secs, nanos) = match mtime.duration_since(UNIX_EPOCH) {
        Ok(dur) => ('+', dur.as_secs(), dur.subsec_nanos()),
        Err(err) => {
            let dur = err.duration();
            ('-', dur.as_secs(), dur.subsec_nanos())
        }
    };
    let summary = format!("{kind}:{}:{sign}{secs}.{nanos:09}", meta.len());
    feed_bytes(buf, "meta", summary.as_bytes());
    Some(())
}

fn feed_absent(buf: &mut Vec<u8>, tag: &str) {
    buf.extend_from_slice(tag.as_bytes());
    buf.extend_from_slice(b":absent\n");
}

fn feed_bytes(buf: &mut Vec<u8>, tag: &str, bytes: &[u8]) {
    buf.extend_from_slice(tag.as_bytes());
    buf.push(b':');
    buf.extend_from_slice(bytes.len().to_string().as_bytes());
    buf.push(b':');
    buf.extend_from_slice(bytes);
    buf.push(b'\n');
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    fn write_fixture_workspace(root: &Path) {
        fs::create_dir_all(root.join("crates/alpha/src")).unwrap();
        fs::create_dir_all(root.join("crates/alpha/tests")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nresolver = \"3\"\nmembers = [\"crates/alpha\"]\n",
        )
        .unwrap();
        fs::write(
            root.join("Cargo.lock"),
            "version = 4\n\n[[package]]\nname = \"alpha\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/alpha/Cargo.toml"),
            "[package]\nname = \"alpha\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(root.join("crates/alpha/src/lib.rs"), "pub fn a() {}\n").unwrap();
        fs::write(
            root.join("crates/alpha/tests/basic.rs"),
            "#[test] fn ok() {}\n",
        )
        .unwrap();
    }

    fn fixture_metadata_json(root: &Path, target_dir: &str) -> String {
        let canon = fs::canonicalize(root).unwrap();
        let manifest = canon.join("crates/alpha/Cargo.toml");
        let lib_src = canon.join("crates/alpha/src/lib.rs");
        let test_src = canon.join("crates/alpha/tests/basic.rs");
        serde_json::json!({
            "packages": [{
                "name": "alpha",
                "manifest_path": manifest.to_string_lossy(),
                "dependencies": [],
                "targets": [
                    {
                        "name": "alpha",
                        "kind": ["lib"],
                        "src_path": lib_src.to_string_lossy(),
                    },
                    {
                        "name": "basic",
                        "kind": ["test"],
                        "src_path": test_src.to_string_lossy(),
                    }
                ],
                "features": {}
            }],
            "target_directory": target_dir,
        })
        .to_string()
    }

    fn make_env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
        let map: HashMap<String, OsString> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), OsString::from(v)))
            .collect();
        move |key: &str| map.get(key).cloned()
    }

    fn bump_mtime(path: &Path, secs: u64) {
        let file = fs::OpenOptions::new().write(true).open(path).unwrap();
        let cur = file.metadata().unwrap().modified().unwrap();
        file.set_modified(cur + Duration::from_secs(secs)).unwrap();
    }

    #[test]
    fn cache_miss_writes_and_second_call_hits_without_invoking_live_loader() {
        let repo = tempfile::tempdir().unwrap();
        let cache = tempfile::tempdir().unwrap();
        write_fixture_workspace(repo.path());

        let expected_json = fixture_metadata_json(repo.path(), "/tmp/target-a");
        let calls = AtomicUsize::new(0);
        let env = make_env(&[("CARGO_TARGET_DIR", "/tmp/target-a")]);

        let mut trace1 = Vec::new();
        let tracer1 = Tracer::new(true, &mut trace1);
        let first = load_crates_with_target_cached(
            repo.path(),
            &tracer1,
            Some(cache.path()),
            false,
            &env,
            &|| {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(expected_json.clone())
            },
        )
        .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let canon = fs::canonicalize(repo.path()).unwrap();
        let path = cache_path(cache.path(), &canon);
        assert!(path.is_file(), "expected cache file at {}", path.display());
        assert!(
            !path.starts_with(&canon),
            "cache file must not live inside repo"
        );

        let mut trace2 = Vec::new();
        let tracer2 = Tracer::new(true, &mut trace2);
        let second = load_crates_with_target_cached(
            repo.path(),
            &tracer2,
            Some(cache.path()),
            false,
            &env,
            &|| {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(expected_json.clone())
            },
        )
        .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(first, second);

        let trace_text = String::from_utf8(trace2).unwrap();
        assert!(
            trace_text.contains("cache-hit: cargo metadata"),
            "expected cache-hit trace line, got: {trace_text}"
        );
    }

    #[test]
    fn touching_or_modifying_member_manifest_invalidates_cache() {
        let repo = tempfile::tempdir().unwrap();
        let cache = tempfile::tempdir().unwrap();
        write_fixture_workspace(repo.path());

        let json = fixture_metadata_json(repo.path(), "/tmp/target-a");
        let calls = AtomicUsize::new(0);
        let env = make_env(&[]);
        let tracer = Tracer::disabled();

        let loader = || {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(json.clone())
        };

        load_crates_with_target_cached(
            repo.path(),
            &tracer,
            Some(cache.path()),
            false,
            &env,
            &loader,
        )
        .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Touch member Cargo.toml (mtime changes, bytes identical).
        let member_toml = repo.path().join("crates/alpha/Cargo.toml");
        bump_mtime(&member_toml, 2);
        load_crates_with_target_cached(
            repo.path(),
            &tracer,
            Some(cache.path()),
            false,
            &env,
            &loader,
        )
        .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // Modify member Cargo.toml bytes (same length replacement).
        let orig = fs::read_to_string(&member_toml).unwrap();
        let modified = orig.replace("0.1.0", "0.1.1");
        assert_eq!(orig.len(), modified.len());
        fs::write(&member_toml, modified).unwrap();
        load_crates_with_target_cached(
            repo.path(),
            &tracer,
            Some(cache.path()),
            false,
            &env,
            &loader,
        )
        .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn adding_new_integration_test_file_or_subdir_invalidates_cache() {
        let repo = tempfile::tempdir().unwrap();
        let cache = tempfile::tempdir().unwrap();
        write_fixture_workspace(repo.path());

        let json = fixture_metadata_json(repo.path(), "/tmp/target-a");
        let calls = AtomicUsize::new(0);
        let env = make_env(&[]);
        let tracer = Tracer::disabled();
        let loader = || {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(json.clone())
        };

        load_crates_with_target_cached(
            repo.path(),
            &tracer,
            Some(cache.path()),
            false,
            &env,
            &loader,
        )
        .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        fs::write(
            repo.path().join("crates/alpha/tests/extra.rs"),
            "#[test] fn extra() {}\n",
        )
        .unwrap();
        load_crates_with_target_cached(
            repo.path(),
            &tracer,
            Some(cache.path()),
            false,
            &env,
            &loader,
        )
        .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        fs::create_dir_all(repo.path().join("crates/alpha/tests/sub")).unwrap();
        fs::write(
            repo.path().join("crates/alpha/tests/sub/main.rs"),
            "#[test] fn sub() {}\n",
        )
        .unwrap();
        load_crates_with_target_cached(
            repo.path(),
            &tracer,
            Some(cache.path()),
            false,
            &env,
            &loader,
        )
        .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn changing_cargo_target_dir_or_config_or_lock_invalidates_cache() {
        let repo = tempfile::tempdir().unwrap();
        let cache = tempfile::tempdir().unwrap();
        write_fixture_workspace(repo.path());

        let json_a = fixture_metadata_json(repo.path(), "/tmp/target-a");
        let json_b = fixture_metadata_json(repo.path(), "/tmp/target-b");
        let calls = AtomicUsize::new(0);
        let tracer = Tracer::disabled();

        let env_a = make_env(&[("CARGO_TARGET_DIR", "/tmp/target-a")]);
        let env_b = make_env(&[("CARGO_TARGET_DIR", "/tmp/target-b")]);

        let (_, t1) = load_crates_with_target_cached(
            repo.path(),
            &tracer,
            Some(cache.path()),
            false,
            &env_a,
            &|| {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(json_a.clone())
            },
        )
        .unwrap();
        assert_eq!(t1, "/tmp/target-a");
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let (_, t2) = load_crates_with_target_cached(
            repo.path(),
            &tracer,
            Some(cache.path()),
            false,
            &env_b,
            &|| {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(json_b.clone())
            },
        )
        .unwrap();
        assert_eq!(t2, "/tmp/target-b");
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // Adding .cargo/config.toml invalidates cache.
        fs::create_dir_all(repo.path().join(".cargo")).unwrap();
        fs::write(
            repo.path().join(".cargo/config.toml"),
            "[build]\ntarget-dir = \"custom\"\n",
        )
        .unwrap();
        load_crates_with_target_cached(
            repo.path(),
            &tracer,
            Some(cache.path()),
            false,
            &env_b,
            &|| {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(json_b.clone())
            },
        )
        .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        // Touching Cargo.lock invalidates cache.
        bump_mtime(&repo.path().join("Cargo.lock"), 2);
        load_crates_with_target_cached(
            repo.path(),
            &tracer,
            Some(cache.path()),
            false,
            &env_b,
            &|| {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(json_b.clone())
            },
        )
        .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn corrupt_or_truncated_cache_falls_back_cleanly() {
        let repo = tempfile::tempdir().unwrap();
        let cache = tempfile::tempdir().unwrap();
        write_fixture_workspace(repo.path());

        let env = make_env(&[]);
        let (canon, fp) = compute_fingerprint(repo.path(), &env).unwrap();
        let path = cache_path(cache.path(), &canon);
        let json = fixture_metadata_json(repo.path(), "/tmp/target-a");
        let tracer = Tracer::disabled();

        let bad_payloads = vec![
            b"".to_vec(),
            b"not-a-fingerprint".to_vec(),
            format!("{fp}\n").into_bytes(),
            format!("{fp}\n{{truncated-json").into_bytes(),
        ];

        for (idx, bad) in bad_payloads.into_iter().enumerate() {
            fs::write(&path, bad).unwrap();
            let calls = AtomicUsize::new(0);
            let (_, target_dir) = load_crates_with_target_cached(
                repo.path(),
                &tracer,
                Some(cache.path()),
                false,
                &env,
                &|| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(json.clone())
                },
            )
            .unwrap();
            assert_eq!(
                calls.load(Ordering::SeqCst),
                1,
                "corrupt payload case {idx} must fall back to live loader"
            );
            assert_eq!(target_dir, "/tmp/target-a");
        }
    }

    #[test]
    fn opt_out_flag_bypasses_reading_and_writing_cache() {
        let repo = tempfile::tempdir().unwrap();
        let cache = tempfile::tempdir().unwrap();
        write_fixture_workspace(repo.path());

        let json = fixture_metadata_json(repo.path(), "/tmp/target-a");
        let calls = AtomicUsize::new(0);
        let env = make_env(&[]);
        let tracer = Tracer::disabled();
        let loader = || {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(json.clone())
        };

        load_crates_with_target_cached(
            repo.path(),
            &tracer,
            Some(cache.path()),
            true,
            &env,
            &loader,
        )
        .unwrap();
        load_crates_with_target_cached(
            repo.path(),
            &tracer,
            Some(cache.path()),
            true,
            &env,
            &loader,
        )
        .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        let canon = fs::canonicalize(repo.path()).unwrap();
        assert!(!cache_path(cache.path(), &canon).exists());
    }

    #[test]
    fn glob_workspace_members_skip_cache_safely() {
        let repo = tempfile::tempdir().unwrap();
        let cache = tempfile::tempdir().unwrap();
        write_fixture_workspace(repo.path());
        fs::write(
            repo.path().join("Cargo.toml"),
            "[workspace]\nresolver = \"3\"\nmembers = [\"crates/*\"]\n",
        )
        .unwrap();

        let env = make_env(&[]);
        assert!(compute_fingerprint(repo.path(), &env).is_none());

        let json = fixture_metadata_json(repo.path(), "/tmp/target-a");
        let calls = AtomicUsize::new(0);
        let tracer = Tracer::disabled();
        let loader = || {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(json.clone())
        };
        load_crates_with_target_cached(
            repo.path(),
            &tracer,
            Some(cache.path()),
            false,
            &env,
            &loader,
        )
        .unwrap();
        load_crates_with_target_cached(
            repo.path(),
            &tracer,
            Some(cache.path()),
            false,
            &env,
            &loader,
        )
        .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn unwritable_cache_dir_does_not_fail_load() {
        let repo = tempfile::tempdir().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        write_fixture_workspace(repo.path());
        // Make cache_dir point at an existing regular file so creating children fails.
        let fake_dir = tmp.path().join("not-a-dir");
        fs::write(&fake_dir, b"blocker").unwrap();

        let json = fixture_metadata_json(repo.path(), "/tmp/target-a");
        let env = make_env(&[]);
        let tracer = Tracer::disabled();
        let (crates, target_dir) = load_crates_with_target_cached(
            repo.path(),
            &tracer,
            Some(&fake_dir),
            false,
            &env,
            &|| Ok(json.clone()),
        )
        .unwrap();
        assert_eq!(crates.len(), 1);
        assert_eq!(target_dir, "/tmp/target-a");
    }

    #[test]
    fn adding_build_rs_or_src_bin_invalidates_cache() {
        let repo = tempfile::tempdir().unwrap();
        let cache = tempfile::tempdir().unwrap();
        write_fixture_workspace(repo.path());

        let json = fixture_metadata_json(repo.path(), "/tmp/target-a");
        let calls = AtomicUsize::new(0);
        let env = make_env(&[]);
        let tracer = Tracer::disabled();
        let loader = || {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(json.clone())
        };

        load_crates_with_target_cached(
            repo.path(),
            &tracer,
            Some(cache.path()),
            false,
            &env,
            &loader,
        )
        .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        fs::write(repo.path().join("crates/alpha/build.rs"), "fn main() {}\n").unwrap();
        load_crates_with_target_cached(
            repo.path(),
            &tracer,
            Some(cache.path()),
            false,
            &env,
            &loader,
        )
        .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        fs::create_dir_all(repo.path().join("crates/alpha/src/bin")).unwrap();
        fs::write(
            repo.path().join("crates/alpha/src/bin/tool.rs"),
            "fn main() {}\n",
        )
        .unwrap();
        load_crates_with_target_cached(
            repo.path(),
            &tracer,
            Some(cache.path()),
            false,
            &env,
            &loader,
        )
        .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn ancestor_cargo_config_invalidates_cache() {
        let parent = tempfile::tempdir().unwrap();
        let repo = parent.path().join("nested/repo");
        let cache = tempfile::tempdir().unwrap();
        write_fixture_workspace(&repo);

        let json = fixture_metadata_json(&repo, "/tmp/target-a");
        let calls = AtomicUsize::new(0);
        let env = make_env(&[]);
        let tracer = Tracer::disabled();
        let loader = || {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(json.clone())
        };

        load_crates_with_target_cached(&repo, &tracer, Some(cache.path()), false, &env, &loader)
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        fs::create_dir_all(parent.path().join(".cargo")).unwrap();
        fs::write(
            parent.path().join(".cargo/config.toml"),
            "[build]\ntarget-dir = \"from-parent\"\n",
        )
        .unwrap();
        load_crates_with_target_cached(&repo, &tracer, Some(cache.path()), false, &env, &loader)
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn concurrent_manifest_change_during_live_load_skips_stale_publish() {
        let repo = tempfile::tempdir().unwrap();
        let cache = tempfile::tempdir().unwrap();
        write_fixture_workspace(repo.path());

        let member_toml = repo.path().join("crates/alpha/Cargo.toml");
        let orig_manifest = fs::read_to_string(&member_toml).unwrap();
        let json_b = fixture_metadata_json(repo.path(), "/tmp/target-b");
        let json_a = fixture_metadata_json(repo.path(), "/tmp/target-a");
        let env = make_env(&[]);
        let tracer = Tracer::disabled();

        // Mutate the member manifest while `run_live` is executing (A -> B): cache write must skip.
        let (_, target) = load_crates_with_target_cached(
            repo.path(),
            &tracer,
            Some(cache.path()),
            false,
            &env,
            &|| {
                fs::write(&member_toml, orig_manifest.replace("0.1.0", "0.2.0")).unwrap();
                Ok(json_b.clone())
            },
        )
        .unwrap();
        assert_eq!(target, "/tmp/target-b");

        // Restore manifest A: must NOT serve B from cache under A's fingerprint.
        fs::write(&member_toml, &orig_manifest).unwrap();
        let calls = AtomicUsize::new(0);
        let (_, target_after) = load_crates_with_target_cached(
            repo.path(),
            &tracer,
            Some(cache.path()),
            false,
            &env,
            &|| {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(json_a.clone())
            },
        )
        .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(target_after, "/tmp/target-a");
    }
}
