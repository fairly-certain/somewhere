//! Host toolchain snapshot and temporary-index git tree computation for harness keys.

use std::collections::BTreeMap;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use sw_tools_core::atomic::write_atomic;
use sw_tools_core::process::{CommandSpec, run_captured};

use crate::LandError;
use crate::git::{git, git_with};
use crate::harness_key::{CARGO_ENV_UNSET, harness_profile};
use crate::harness_meta::{
    Crate, cargo_config, cargo_config_files, key_env, parse_metadata, rustc_command,
};

fn tool_output(dir: &Path, program: &str, args: &[&str]) -> Result<Vec<u8>, LandError> {
    let mut spec = CommandSpec::new(program)
        .cwd(dir)
        .args(args.iter().copied());
    for var in CARGO_ENV_UNSET {
        spec = spec.env_remove(*var);
    }
    let out = run_captured(&spec)?;
    if !out.success {
        return Err(LandError::Message(format!(
            "{program} {}: exit {}: {}",
            args.join(" "),
            out.code,
            out.stderr_trimmed()
        )));
    }
    Ok(out.stdout)
}

#[derive(Debug, Clone)]
pub(crate) struct HostSnapshot {
    pub profile: String,
    pub config: Vec<String>,
    pub crates: Vec<Crate>,
    pub target: String,
    pub toolchain: String,
    pub env: Vec<String>,
}

pub(crate) fn load_host_snapshot(root: &Path) -> Result<HostSnapshot, LandError> {
    if std::env::var_os("CARGO_BUILD_TARGET").is_some_and(|v| !v.is_empty()) {
        return Err(LandError::Message(
            "a build target is set (CARGO_BUILD_TARGET or [build] target in a Cargo configuration): the harness cache serves only host builds; unset it to run forged-rust".to_owned(),
        ));
    }
    let profile = harness_profile()?;
    let config = cargo_config(&cargo_config_files(root))?;

    let (meta_res, ver_res) = std::thread::scope(|s| {
        let m = s.spawn(|| {
            let data = tool_output(
                root,
                "cargo",
                &["metadata", "--format-version", "1", "--no-deps", "--locked"],
            )?;
            parse_metadata(root, &data)
        });
        let v = s.spawn(|| toolchain_versions(root));
        (m.join(), v.join())
    });
    let (crates, target) = meta_res.unwrap_or_else(|_| {
        Err(LandError::Message(
            "cargo metadata worker panicked".to_owned(),
        ))
    })?;
    let toolchain = ver_res
        .unwrap_or_else(|_| Err(LandError::Message("toolchain probe panicked".to_owned())))?;
    let env_pairs: Vec<(String, String)> = std::env::vars().collect();
    let env = key_env(&env_pairs);

    Ok(HostSnapshot {
        profile,
        config,
        crates,
        target,
        toolchain,
        env,
    })
}

fn toolchain_versions(root: &Path) -> Result<String, LandError> {
    let cc = std::env::var("CC")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "cc".to_owned());
    let rustc = rustc_command();
    let (r_res, c_res, cc_res, m_res) = std::thread::scope(|s| {
        let r = s.spawn(|| tool_output(root, &rustc, &["-vV"]));
        let c = s.spawn(|| tool_output(root, "cargo", &["-V"]));
        let cc_h = s.spawn(|| tool_output(root, &cc, &["--version"]));
        let m = s.spawn(|| tool_output(root, "mold", &["--version"]));
        (r.join(), c.join(), cc_h.join(), m.join())
    });
    let rustc_out =
        r_res.unwrap_or_else(|_| Err(LandError::Message("rustc probe panicked".to_owned())))?;
    let cargo_out =
        c_res.unwrap_or_else(|_| Err(LandError::Message("cargo probe panicked".to_owned())))?;
    let cc_out =
        match cc_res.unwrap_or_else(|_| Err(LandError::Message("cc probe panicked".to_owned()))) {
            Ok(b) => String::from_utf8_lossy(&b).into_owned(),
            Err(e) => format!("cc: none: {e}"),
        };
    let mold_out =
        match m_res.unwrap_or_else(|_| Err(LandError::Message("mold probe panicked".to_owned()))) {
            Ok(b) => String::from_utf8_lossy(&b).into_owned(),
            Err(_) => "none".to_owned(),
        };
    Ok(format!(
        "{}{}cc {cc_out}\nmold {mold_out}",
        String::from_utf8_lossy(&rustc_out),
        String::from_utf8_lossy(&cargo_out),
    ))
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn create(prefix: &str) -> Result<Self, LandError> {
        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        let base = std::env::temp_dir();
        for _ in 0..64 {
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let dir = base.join(format!("{prefix}-{}-{id}", std::process::id()));
            match std::fs::create_dir(&dir) {
                Ok(()) => return Ok(Self(dir)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(LandError::Message(format!(
                        "create temp index dir {}: {e}",
                        dir.display()
                    )));
                }
            }
        }
        Err(LandError::Message(
            "could not create unique temp index dir".to_owned(),
        ))
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn tree_of(root: &Path, rev: &str, paths: &[String]) -> Result<String, LandError> {
    if !rev.is_empty() {
        return Ok(git(root, &["rev-parse", &format!("{rev}^{{tree}}")])?);
    }
    let index = git(
        root,
        &["rev-parse", "--path-format=absolute", "--git-path", "index"],
    )?;
    let tmp = TempDirGuard::create("sw-harness-index")?;
    let copied = tmp.0.join("index");
    let index_path = Path::new(&index);
    match std::fs::read(index_path) {
        Ok(data) => {
            let meta = std::fs::metadata(index_path)
                .map_err(|e| LandError::Message(format!("{index}: {e}")))?;
            write_atomic(&copied, &data, 0o600, 0o700)?;
            if let Ok(mtime) = meta.modified()
                && let Ok(f) = File::open(&copied)
            {
                let _ = f.set_modified(mtime);
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(LandError::Message(format!("{index}: {e}"))),
    }
    let copied_str = copied.to_string_lossy().into_owned();
    let env = [("GIT_INDEX_FILE", copied_str.as_str())];
    let _ = git_with(root, &env, &["update-index", "-q", "--really-refresh"]);

    let mut all_args = vec!["add", "--all", "--"];
    all_args.extend(paths.iter().map(String::as_str));
    if git_with(root, &env, &all_args).is_err() {
        let present: Vec<&str> = paths
            .iter()
            .filter(|p| std::fs::symlink_metadata(root.join(p)).is_ok())
            .map(String::as_str)
            .collect();
        let mut p_args = vec!["add", "--all", "--"];
        p_args.extend(present);
        git_with(root, &env, &p_args)?;
    }
    Ok(git_with(root, &env, &["write-tree"])?)
}

pub(crate) fn tree_ids(
    root: &Path,
    tree: &str,
    paths: &[String],
) -> Result<BTreeMap<String, String>, LandError> {
    if paths.is_empty() {
        return Ok(BTreeMap::new());
    }
    let mut args = vec!["ls-tree", "--full-tree", tree, "--"];
    args.extend(paths.iter().map(String::as_str));
    let out = git(root, &args)?;
    let mut ids = BTreeMap::new();
    for line in out.lines() {
        let Some((meta, path)) = line.split_once('\t') else {
            continue;
        };
        let fields: Vec<&str> = meta.split_whitespace().collect();
        if fields.len() == 3 {
            ids.insert(path.to_owned(), fields[2].to_owned());
        }
    }
    Ok(ids)
}
