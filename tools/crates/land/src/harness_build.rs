//! Prebuilt daemon harness compilation, verification, execution, and cache population.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use serde::{Deserialize, Serialize};
use sw_tools_core::atomic::write_atomic;
use sw_tools_core::process::{CommandSpec, run_captured};

use crate::LandError;
use crate::git::{git, git_paths};
use crate::harness::HarnessCache;
use crate::harness_key::{
    CARGO_ENV_UNSET, DEV_PROFILE, HARNESS_FILES, HARNESS_FOLDERS, HARNESS_PROFILE_ENV,
    HarnessBinary, HarnessKey, HarnessKeys, harness_key_with_snapshot, harness_stamp, sha256_hex,
};
use crate::harness_meta::{Crate, cargo_home, rustc_command};
pub use crate::harness_populate::populate_harness;
use crate::harness_preflight::{check_deps_inside, linker_preflight, wrapper_preflight};
use crate::harness_snapshot::load_host_snapshot;

/// Harness build outcome values.
pub const HARNESS_BUILT: &str = "built";
/// Cached harness hit.
pub const HARNESS_CACHED: &str = "cached";
/// Harness build or test failure.
pub const HARNESS_FAILED: &str = "failed";
/// Harness tests ran and passed.
pub const HARNESS_TESTS_RAN: &str = "ran";
/// Environment variable disabling parallel profile lanes during harness build.
pub const HARNESS_SERIAL_ENV: &str = "SOMEWHERE_HARNESS_SERIAL";

/// Outcome recorded on `harness` lines in `lands.jsonl`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessOutcome {
    /// Binary cache key.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key: String,
    /// `"built"`, `"cached"`, or `"failed"`.
    pub result: String,
    /// Tests cache key.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tests: String,
    /// `"ran"`, `"cached"`, or `"failed"`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tests_result: String,
    /// Total elapsed time in milliseconds.
    pub ms: i64,
    /// Time waiting for cache checkout lock.
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub wait_ms: i64,
    /// Time spent building binaries.
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub build_ms: i64,
    /// Time spent running harness tests.
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub tests_ms: i64,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

fn profile_dir(profile: &str) -> &str {
    if profile == DEV_PROFILE {
        "debug"
    } else {
        profile
    }
}

fn harness_serial() -> bool {
    std::env::var(HARNESS_SERIAL_ENV).is_ok_and(|v| !v.is_empty() && v != "0")
}

struct BuildLane<'a> {
    dir: &'a str,
    bins: Vec<HarnessBinary>,
}

fn lanes_of(bins: &[HarnessBinary]) -> Vec<BuildLane<'_>> {
    let mut lanes: Vec<BuildLane<'_>> = Vec::new();
    for bin in bins {
        let dir = profile_dir(&bin.profile);
        if let Some(existing) = lanes.iter_mut().find(|l| l.dir == dir) {
            existing.bins.push(bin.clone());
        } else {
            lanes.push(BuildLane {
                dir,
                bins: vec![bin.clone()],
            });
        }
    }
    lanes
}

pub(crate) struct HarnessBuilder<'a> {
    pub root: PathBuf,
    pub target: PathBuf,
    pub target_arg: Option<PathBuf>,
    pub key: HarnessKey,
    pub tree: String,
    pub closure: Vec<Crate>,
    pub from: String,
    pub cancel: Option<&'a Arc<AtomicBool>>,
}

impl HarnessBuilder<'_> {
    fn built(&self, bin: &HarnessBinary) -> PathBuf {
        self.target.join(profile_dir(&bin.profile)).join(&bin.bin)
    }

    fn build_env(&self, bin: &HarnessBinary) -> BTreeMap<String, String> {
        let mut env = if bin.stamped {
            harness_stamp(&self.key)
        } else {
            BTreeMap::new()
        };
        if bin.profile == crate::harness_key::DIST_PROFILE {
            env.insert("RUSTC_WRAPPER".to_owned(), String::new());
        }
        env
    }

    fn run_cargo(
        &self,
        env: &BTreeMap<String, String>,
        raw_args: &[String],
        out: &mut dyn Write,
    ) -> Result<(), LandError> {
        let mut args = raw_args.to_vec();
        if let Some(ref td) = self.target_arg
            && !args.is_empty()
        {
            args.insert(1, "--target-dir".to_owned());
            args.insert(2, td.to_string_lossy().into_owned());
        }
        let _ = writeln!(out, "harness: cargo {}", args.join(" "));
        let mut spec = CommandSpec::new("cargo")
            .cwd(&self.root)
            .args(args.iter().map(String::as_str));
        for var in CARGO_ENV_UNSET {
            if !env.contains_key(*var) {
                spec = spec.env_remove(*var);
            }
        }
        for (k, v) in env {
            spec = spec.env(k, v);
        }
        if let Some(c) = self.cancel {
            spec = spec.cancel(Arc::clone(c));
        }
        let res = run_captured(&spec)?;
        let _ = out.write_all(&res.stdout);
        let _ = out.write_all(&res.stderr);
        if !res.success {
            return Err(LandError::Message(format!(
                "cargo {}: exit {}",
                args.join(" "),
                res.code
            )));
        }
        Ok(())
    }

    pub(crate) fn compile(&self, out: &mut dyn Write) -> Result<(), LandError> {
        linker_preflight(&self.root)?;
        wrapper_preflight(&self.root)?;
        let bins = self.key.binaries();
        let lanes = lanes_of(&bins);
        let at_once = lanes.len() > 1 && !harness_serial();
        let tests_dir = profile_dir(DEV_PROFILE);

        if !at_once {
            for lane in &lanes {
                for bin in &lane.bins {
                    self.run_cargo(&self.build_env(bin), &bin.cargo_args(), out)?;
                }
            }
        } else {
            let mut results: Vec<Result<Vec<u8>, LandError>> = Vec::with_capacity(lanes.len());
            std::thread::scope(|s| {
                let handles: Vec<_> = lanes
                    .iter()
                    .map(|lane| {
                        s.spawn(move || -> Result<Vec<u8>, LandError> {
                            let mut buf = Vec::new();
                            if lane.dir == tests_dir {
                                let mut test_args = self.key.spec.normalized().test_args();
                                test_args.push("--no-run".to_owned());
                                if let Err(e) = self.run_cargo(&BTreeMap::new(), &test_args, &mut buf) {
                                    let _ = writeln!(
                                        buf,
                                        "harness: the harness's tests did not build ahead of their run, which will say why: {e}"
                                    );
                                }
                            }
                            for bin in &lane.bins {
                                self.run_cargo(&self.build_env(bin), &bin.cargo_args(), &mut buf)?;
                            }
                            Ok(buf)
                        })
                    })
                    .collect();
                for h in handles {
                    let res = h.join().unwrap_or_else(|_| {
                        Err(LandError::Message("build lane panicked".to_owned()))
                    });
                    results.push(res);
                }
            });
            let mut errs = Vec::new();
            for (lane, res) in lanes.iter().zip(results) {
                match res {
                    Ok(buf) => {
                        for line in String::from_utf8_lossy(&buf).lines() {
                            let _ = writeln!(out, "[{}] {line}", lane.dir);
                        }
                    }
                    Err(e) => errs.push(e.to_string()),
                }
            }
            if !errs.is_empty() {
                return Err(LandError::Message(errs.join("; ")));
            }
        }

        let allowed = self.source_roots()?;
        let tracked = self.tracked_files()?;
        for bin in &bins {
            let dep_file = PathBuf::from(format!("{}.d", self.built(bin).display()));
            check_deps_inside(
                &dep_file,
                &self.root,
                &self.target,
                &allowed,
                &self.closure,
                &tracked,
            )?;
            if bin.stamped {
                self.check_stamp(&self.built(bin))?;
            }
        }
        Ok(())
    }

    pub(crate) fn run_tests(&self, out: &mut dyn Write) -> Result<(), LandError> {
        let args = self.key.spec.normalized().test_args();
        self.run_cargo(&BTreeMap::new(), &args, out)
    }

    fn check_stamp(&self, binary: &Path) -> Result<(), LandError> {
        let spec = CommandSpec::new(binary.to_string_lossy().into_owned())
            .cwd(&self.root)
            .arg("--version");
        let res = run_captured(&spec)?;
        if !res.success {
            return Err(LandError::Message(format!(
                "{} --version: exit {}",
                binary.display(),
                res.code
            )));
        }
        #[derive(Deserialize)]
        struct VersionInfo {
            version: String,
            commit: String,
        }
        let v: VersionInfo = serde_json::from_slice(&res.stdout).map_err(|e| {
            LandError::Message(format!(
                "{} --version printed {:?}: {e}",
                binary.display(),
                String::from_utf8_lossy(&res.stdout)
            ))
        })?;
        let want = harness_stamp(&self.key);
        let want_ver = want.get("SOMEWHERE_VERSION").map_or("", String::as_str);
        let want_commit = want.get("SOMEWHERE_COMMIT").map_or("", String::as_str);
        if v.version != want_ver || v.commit != want_commit {
            return Err(LandError::Message(format!(
                "{} --version reports version {:?} and commit {:?}, not the stamp {:?} it was built with",
                binary.display(),
                v.version,
                v.commit,
                want_ver
            )));
        }
        Ok(())
    }

    pub(crate) fn store(&self, dir: &Path) -> Result<BTreeMap<String, String>, LandError> {
        let mut files = BTreeMap::new();
        for bin in self.key.binaries() {
            let src = self.built(&bin);
            let data = std::fs::read(&src)
                .map_err(|e| LandError::Message(format!("{}: {e}", src.display())))?;
            write_atomic(&dir.join(&bin.dest), &data, 0o755, 0o755)?;
            files.insert(bin.dest, sha256_hex(&data));
        }
        Ok(files)
    }

    fn source_roots(&self) -> Result<Vec<PathBuf>, LandError> {
        let rustc = rustc_command();
        let mut spec = CommandSpec::new(&rustc)
            .cwd(&self.root)
            .args(["--print", "sysroot"]);
        for v in CARGO_ENV_UNSET {
            spec = spec.env_remove(*v);
        }
        let res = run_captured(&spec)?;
        if !res.success {
            return Err(LandError::Message(format!(
                "{rustc} --print sysroot: exit {}",
                res.code
            )));
        }
        let mut roots = vec![PathBuf::from(res.stdout_trimmed()?)];
        if let Some(home) = cargo_home() {
            roots.push(home.join("registry"));
            roots.push(home.join("git"));
        }
        Ok(roots)
    }

    fn tracked_files(&self) -> Result<BTreeSet<String>, LandError> {
        if self.tree.is_empty() {
            return Err(LandError::Message(
                "the harness build has no tree to check its sources against".to_owned(),
            ));
        }
        let mut args = vec![
            "ls-tree".to_owned(),
            "-r".to_owned(),
            "--name-only".to_owned(),
            "--full-tree".to_owned(),
            "-z".to_owned(),
            self.tree.clone(),
            "--".to_owned(),
        ];
        for c in &self.closure {
            args.push(format!("{}/", c.dir));
        }
        for f in HARNESS_FILES {
            args.push((*f).to_owned());
        }
        for f in HARNESS_FOLDERS {
            args.push(format!("{f}/"));
        }
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let names = git_paths(&self.root, &refs)?;
        Ok(names.into_iter().collect())
    }
}

fn binary_env(
    key: &HarnessKey,
    path_of: impl Fn(&HarnessBinary) -> PathBuf,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::from([
        ("SOMEWHERE_HARNESS_KEY".to_owned(), key.hex.clone()),
        (HARNESS_PROFILE_ENV.to_owned(), key.profile.clone()),
    ]);
    for bin in key.binaries() {
        if !bin.env.is_empty() {
            env.insert(
                bin.env.clone(),
                path_of(&bin).to_string_lossy().into_owned(),
            );
        }
    }
    env
}

/// Computes working-tree and `HEAD` harness keys without compiling anything.
pub fn checkout_keys(dir: &Path) -> Result<(HarnessKeys, HarnessKeys), LandError> {
    let root = PathBuf::from(git(dir, &["rev-parse", "--show-toplevel"])?);
    let snap = load_host_snapshot(&root)?;
    let (working, _) = harness_key_with_snapshot(&root, "", &snap)?;
    let (head, _) = harness_key_with_snapshot(&root, "HEAD", &snap)?;
    Ok((working, head))
}

/// Runs `command` with the checkout's harness binaries in environment variables.
pub fn harness_run(
    dir: &Path,
    command: &[String],
    out: &mut dyn Write,
    err: &mut dyn Write,
    cancel: Option<&Arc<AtomicBool>>,
) -> Result<(), LandError> {
    if command.is_empty() {
        return Err(LandError::Message("missing command after --".to_owned()));
    }
    let cache = HarnessCache::default_location()?;
    let cwd = std::env::current_dir().map_err(|e| LandError::Message(format!("getwd: {e}")))?;
    let root = PathBuf::from(git(dir, &["rev-parse", "--show-toplevel"])?);
    let snap = load_host_snapshot(&root)?;
    let (keys, closure) = harness_key_with_snapshot(&root, "", &snap)?;
    let (head, _) = harness_key_with_snapshot(&root, "HEAD", &snap)?;
    let key = keys.binary.clone();
    let clean = head.binary.hex == key.hex;
    let builder = HarnessBuilder {
        root: root.clone(),
        target: PathBuf::from(&snap.target),
        target_arg: None,
        key: key.clone(),
        tree: keys.tree.clone(),
        closure,
        from: format!("the checkout {}", root.display()),
        cancel,
    };

    let run_cmd = |env: BTreeMap<String, String>,
                   out_w: &mut dyn Write,
                   err_w: &mut dyn Write|
     -> Result<(), LandError> {
        let mut spec = CommandSpec::new(&command[0])
            .cwd(&cwd)
            .args(command[1..].iter().map(String::as_str));
        for v in crate::git::MAKE_VARS {
            spec = spec.env_remove(*v);
        }
        for (k, v) in env {
            spec = spec.env(k, v);
        }
        if let Some(c) = cancel {
            spec = spec.cancel(Arc::clone(c));
        }
        let res = run_captured(&spec)?;
        let _ = out_w.write_all(&res.stdout);
        let _ = err_w.write_all(&res.stderr);
        if !res.success {
            return Err(LandError::Message(format!(
                "{}: exit {}",
                command.join(" "),
                res.code
            )));
        }
        Ok(())
    };

    for _ in 0..2 {
        if let Some((found, _lock)) = cache.use_key(&key.hex, err, cancel)? {
            let _ = writeln!(
                err,
                "harness: key {} is in the cache: the gates run against {}, forged built with the {} profile, and no binary is built",
                key.short(),
                found.display(),
                key.profile
            );
            run_harness_tests(
                &cache,
                &builder,
                &root,
                &keys,
                head.tests.hex == keys.tests.hex,
                err,
            )?;
            let env = binary_env(&key, |bin| found.join(&bin.dest));
            return run_cmd(env, out, err);
        }
        if !clean {
            let _ = writeln!(
                err,
                "harness: key {} is not in the cache and the checkout has changes the binaries build from: building here, forged with the {} profile, not storing",
                key.short(),
                key.profile
            );
            builder.compile(err)?;
            builder.run_tests(err)?;
            let env = binary_env(&key, |bin| builder.built(bin));
            return run_cmd(env, out, err);
        }
        let _ = writeln!(
            err,
            "harness: key {} is not in the cache: building the binaries in {}, forged with the {} profile, and storing them",
            key.short(),
            root.display(),
            key.profile
        );
        cache.ensure(
            &key,
            err,
            cancel,
            |w| {
                let _ = writeln!(
                    w,
                    "harness: waiting for another build of key {}",
                    key.short()
                );
            },
            |into, w| {
                builder.compile(w)?;
                let snap_again = load_host_snapshot(&root)?;
                let (again, _) = harness_key_with_snapshot(&root, "", &snap_again)?;
                if again.binary.hex != key.hex {
                    return Err(LandError::Message(
                        "the binaries' sources changed during the build; run it again".to_owned(),
                    ));
                }
                let files = builder.store(into)?;
                Ok((builder.from.clone(), files))
            },
        )?;
    }
    Err(LandError::Message(format!(
        "key {} was stored but fails its check",
        key.short()
    )))
}

fn run_harness_tests(
    cache: &HarnessCache,
    builder: &HarnessBuilder<'_>,
    root: &Path,
    keys: &HarnessKeys,
    clean: bool,
    out: &mut dyn Write,
) -> Result<(), LandError> {
    if cache.passed(keys) {
        let _ = writeln!(
            out,
            "harness: tests key {} passed with these binaries: forged's harness tests do not run again",
            keys.tests.short()
        );
        return Ok(());
    }
    let _ = writeln!(
        out,
        "harness: tests key {} has no pass with these binaries: running forged's harness tests",
        keys.tests.short()
    );
    builder.run_tests(out)?;
    if !clean {
        let _ = writeln!(
            out,
            "harness: the checkout has changes the harness's tests read: their pass is not recorded"
        );
        return Ok(());
    }
    let snap = load_host_snapshot(root)?;
    let (again, _) = harness_key_with_snapshot(root, "", &snap)?;
    if again.tests.hex != keys.tests.hex {
        let _ = writeln!(
            out,
            "harness: the harness's tests changed during their run: their pass is not recorded"
        );
        return Ok(());
    }
    cache.record_pass(keys, &builder.from, out)
}
