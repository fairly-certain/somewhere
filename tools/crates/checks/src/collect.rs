//! Parallel repository metadata collection (`git`, `cargo metadata`, `go list`, ratchet).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use sw_scorecard::{SKIP_RATCHET_ENV, check_working_tree_ratchet};
use sw_tools_core::process::{CommandSpec, run_captured};
use sw_tools_core::time::monotonic_elapsed;
use walkdir::WalkDir;

use crate::ChecksError;
use crate::metadata_cache::{NO_METADATA_CACHE_ENV, load_crates_with_target_cached};
use crate::narrow::{DepInfo, LockChange, diff_lock, parse_resolve, tests_changed};
use crate::tier::{
    Crate, GoModule, Package, Tier, Tools, affected_go_modules, direct_go_modules, needs_crates,
};
use crate::toolcache::tool_cache_dir;
use crate::trace::Tracer;

/// Empty Git tree SHA used for initial pushes.
pub const EMPTY_TREE_SHA: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

/// Collected repository state passed into planning and preflight checks.
#[derive(Debug)]
pub struct Collected {
    /// Human-readable merge-base description.
    pub base_label: String,
    /// Resolved merge-base commit SHA.
    pub merge_base: String,
    /// Changed repo-relative paths.
    pub changed: Vec<String>,
    /// Workspace crates from `cargo metadata`.
    pub crates: Vec<Crate>,
    /// Go packages from `go list`.
    pub packages: Vec<Package>,
    /// Dep-info snapshot (only populated in `targeted` when `tests/` changed).
    pub dep_info: Option<DepInfo>,
    /// `Cargo.lock` change info (only populated in `targeted` when `Cargo.lock` changed).
    pub lock: Option<LockChange>,
    /// Reason `Cargo.lock` could not be narrowed.
    pub lock_why: String,
    /// Buffered stdout emitted by concurrent working-tree ratchet preflight.
    pub ratchet_output: Vec<u8>,
    /// Error returned by concurrent working-tree ratchet preflight, if any.
    pub ratchet_err: Option<String>,
    /// True when the ratchet preflight ran concurrently during collection.
    pub ratchet_ran: bool,
}

/// Resolves the repository root, change set, crate/package metadata, and optional ratchet.
pub fn collect(
    root: &Path,
    base: &str,
    tier: Tier,
    plan_only: bool,
    tracer: &Tracer<'_>,
) -> Result<Collected, ChecksError> {
    let (ref_name, ref_why) = base_ref(root, base, tracer)?;
    let (merge_base, base_label) = if ref_name == EMPTY_TREE_SHA {
        (
            EMPTY_TREE_SHA.to_owned(),
            "4b825dc6, the empty tree (initial push), in commits and in the working tree"
                .to_owned(),
        )
    } else {
        let mb = output(root, "git", &["merge-base", "HEAD", &ref_name], tracer)
            .map_err(|e| ChecksError::Message(format!("the merge base with {ref_name}: {e}")))?;
        let short = mb.chars().take(8).collect::<String>();
        let label =
            format!("{short}, the merge base with {ref_why}, in commits and in the working tree");
        (mb, label)
    };
    let changed = changed_files(root, &merge_base, tracer)?;

    let mods = if tier == Tier::Check {
        direct_go_modules(&changed)
    } else {
        affected_go_modules(&changed)
    };
    let need_crates = needs_crates(root, &changed);
    let run_ratchet = !plan_only
        && !merge_base.is_empty()
        && matches!(tier, Tier::Smoke | Tier::Targeted)
        && std::env::var(SKIP_RATCHET_ENV).as_deref() != Ok("1");

    let mut pkg_res: Result<Vec<Package>, ChecksError> = Ok(Vec::new());
    let mut crate_res: Result<(Vec<Crate>, String), ChecksError> = Ok((Vec::new(), String::new()));
    let mut ratchet_buf = Vec::new();
    let mut ratchet_err: Option<String> = None;

    std::thread::scope(|scope| {
        let pkg_handle = if !mods.is_empty() {
            Some(scope.spawn(|| packages(root, &mods, tracer)))
        } else {
            None
        };
        let crate_handle = if need_crates {
            Some(scope.spawn(|| crates_with_target(root, tracer)))
        } else {
            None
        };
        let ratchet_handle = if run_ratchet {
            let mb = merge_base.as_str();
            Some(scope.spawn(move || {
                let mut buf = Vec::new();
                let began = monotonic_elapsed();
                let res = check_working_tree_ratchet(root, mb, &mut buf);
                tracer.since("preflight: static-debt ratchet", began);
                (buf, res.err().map(|e| e.to_string()))
            }))
        } else {
            None
        };

        if let Some(h) = pkg_handle {
            pkg_res = h.join().unwrap_or_else(|_| {
                Err(ChecksError::Message("go list thread panicked".to_owned()))
            });
        }
        if let Some(h) = crate_handle {
            crate_res = h.join().unwrap_or_else(|_| {
                Err(ChecksError::Message(
                    "cargo metadata thread panicked".to_owned(),
                ))
            });
        }
        if let Some(h) = ratchet_handle {
            let (buf, err) = h
                .join()
                .unwrap_or_else(|_| (Vec::new(), Some("ratchet thread panicked".to_owned())));
            ratchet_buf = buf;
            ratchet_err = err;
        }
    });

    let (crates, target_dir) = crate_res?;
    let packages = pkg_res?;
    let mut dep_info_opt = None;
    let mut lock_opt = None;
    let mut lock_why = String::new();
    if tier == Tier::Targeted {
        if tests_changed(&crates, &changed) {
            dep_info_opt = Some(dep_info(root, Path::new(&target_dir), &crates));
        }
        if changed.iter().any(|f| f == "Cargo.lock") {
            let (lock, why) = lock_change(root, &merge_base, tracer);
            lock_opt = lock;
            lock_why = why;
        }
    }

    Ok(Collected {
        base_label,
        merge_base,
        changed,
        crates,
        packages,
        dep_info: dep_info_opt,
        lock: lock_opt,
        lock_why,
        ratchet_output: ratchet_buf,
        ratchet_err,
        ratchet_ran: run_ratchet,
    })
}

/// Resolves the comparison ref and its description.
pub fn base_ref(
    root: &Path,
    base: &str,
    tracer: &Tracer<'_>,
) -> Result<(String, String), ChecksError> {
    if !base.is_empty() {
        return Ok((base.to_owned(), base.to_owned()));
    }
    let git_dir = output(root, "git", &["rev-parse", "--absolute-git-dir"], tracer)?;
    if Path::new(&git_dir).join("sw-lane").exists() {
        return Ok((
            "main".to_owned(),
            "the local main, as this worktree has a sw-lane file".to_owned(),
        ));
    }
    if output(
        root,
        "git",
        &["rev-parse", "--verify", "--quiet", "origin/main"],
        tracer,
    )
    .is_ok()
    {
        return Ok(("origin/main".to_owned(), "origin/main".to_owned()));
    }
    Ok(("main".to_owned(), "main".to_owned()))
}

/// Lists sorted changed paths (committed, staged, unstaged, and regular untracked files) with `--no-renames`.
pub fn changed_files(
    root: &Path,
    merge_base: &str,
    tracer: &Tracer<'_>,
) -> Result<Vec<String>, ChecksError> {
    let (diff_res, untracked_res) = std::thread::scope(|scope| {
        let h_diff = scope.spawn(|| {
            output(
                root,
                "git",
                &["diff", "--no-renames", "--name-only", merge_base],
                tracer,
            )
        });
        let h_un = scope.spawn(|| {
            output(
                root,
                "git",
                &["ls-files", "--others", "--exclude-standard"],
                tracer,
            )
        });
        let d = h_diff
            .join()
            .unwrap_or_else(|_| Err(ChecksError::Message("git diff panicked".to_owned())));
        let u = h_un
            .join()
            .unwrap_or_else(|_| Err(ChecksError::Message("git ls-files panicked".to_owned())));
        (d, u)
    });
    let diff = diff_res?;
    let untracked = untracked_res?;
    let mut seen = BTreeSet::new();
    for line in diff.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            seen.insert(trimmed.to_owned());
        }
    }
    for line in untracked.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || seen.contains(trimmed) {
            continue;
        }
        if let Ok(meta) = std::fs::symlink_metadata(root.join(trimmed))
            && meta.file_type().is_file()
        {
            seen.insert(trimmed.to_owned());
        }
    }
    Ok(seen.into_iter().collect())
}

fn crates_with_target(
    root: &Path,
    tracer: &Tracer<'_>,
) -> Result<(Vec<Crate>, String), ChecksError> {
    let disabled = std::env::var(NO_METADATA_CACHE_ENV).as_deref() == Ok("1");
    let cache_dir = tool_cache_dir();
    let env_get = |key: &str| std::env::var_os(key);
    let run_live = || {
        output(
            root,
            "cargo",
            &["metadata", "--format-version", "1", "--no-deps", "--locked"],
            tracer,
        )
    };
    load_crates_with_target_cached(
        root,
        tracer,
        cache_dir.as_deref(),
        disabled,
        &env_get,
        &run_live,
    )
}

#[derive(Debug, Deserialize)]
struct GoListPackage {
    #[serde(default, rename = "ImportPath")]
    import_path: String,
    #[serde(default, rename = "Dir")]
    dir: String,
    #[serde(default, rename = "Imports")]
    imports: Vec<String>,
    #[serde(default, rename = "TestImports")]
    test_imports: Vec<String>,
    #[serde(default, rename = "XTestImports")]
    xtest_imports: Vec<String>,
    #[serde(default, rename = "Deps")]
    deps: Vec<String>,
}

fn packages(
    root: &Path,
    mods: &[GoModule],
    tracer: &Tracer<'_>,
) -> Result<Vec<Package>, ChecksError> {
    let results: Vec<Result<Vec<Package>, ChecksError>> = std::thread::scope(|scope| {
        let handles: Vec<_> = mods
            .iter()
            .map(|m| {
                scope.spawn(move || -> Result<Vec<Package>, ChecksError> {
                    let mod_root = root.join(m.dir);
                    let text = output(
                        &mod_root,
                        "go",
                        &[
                            "list",
                            "-e",
                            "-json=ImportPath,Dir,Imports,TestImports,XTestImports,Deps",
                            "./...",
                        ],
                        tracer,
                    )?;
                    let mut mod_pkgs = Vec::new();
                    let stream =
                        serde_json::Deserializer::from_str(&text).into_iter::<GoListPackage>();
                    for item in stream {
                        let p = item.map_err(|e| {
                            ChecksError::Message(format!("go list ({}): {e}", m.dir))
                        })?;
                        let dir = crate::metadata::relative_slash(root, Path::new(&p.dir));
                        let mut imports = p.imports;
                        imports.extend(p.test_imports);
                        imports.extend(p.xtest_imports);
                        mod_pkgs.push(Package {
                            path: p.import_path,
                            dir,
                            imports,
                            deps: p.deps,
                        });
                    }
                    Ok(mod_pkgs)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join().unwrap_or_else(|_| {
                    Err(ChecksError::Message("go list worker panicked".to_owned()))
                })
            })
            .collect()
    });
    let mut out = Vec::new();
    for res in results {
        out.extend(res?);
    }
    Ok(out)
}

fn dep_info(root: &Path, target: &Path, crates: &[Crate]) -> DepInfo {
    let mut info = DepInfo::default();
    for c in crates {
        let mut mark = |path: &Path| {
            if let Ok(meta) = std::fs::metadata(path)
                && let Ok(mtime) = meta.modified()
            {
                let replace = info.sources.get(&c.name).is_none_or(|old| mtime > *old);
                if replace {
                    info.sources.insert(c.name.clone(), mtime);
                }
            }
        };
        let dir = root.join(&c.dir);
        mark(&dir.join("Cargo.toml"));
        mark(&dir.join("build.rs"));
        let src_dir = dir.join("src");
        if src_dir.exists() {
            for entry in WalkDir::new(src_dir).into_iter().flatten() {
                mark(entry.path());
            }
        }
    }
    let pattern = target
        .join("debug")
        .join("build")
        .join("*")
        .join("*")
        .join("out")
        .join("*.d");
    if let Ok(paths) = glob::glob(&pattern.to_string_lossy()) {
        for path in paths.flatten() {
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            let Some(pkg_dir) = path
                .parent()
                .and_then(Path::parent)
                .and_then(Path::parent)
                .and_then(Path::file_name)
                .and_then(|n| n.to_str())
            else {
                continue;
            };
            let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let stem = file_name.strip_suffix(".d").unwrap_or(file_name);
            let unit = match stem.rfind('-') {
                Some(i) if i > 0 => &stem[..i],
                _ => stem,
            };
            let key = format!("{pkg_dir}/{unit}");
            let entry = info.units.entry(key.clone()).or_default();
            entry.push_str(&text);
            entry.push('\n');
            if let Ok(meta) = std::fs::metadata(&path)
                && let Ok(mtime) = meta.modified()
            {
                let replace = info.built.get(&key).is_none_or(|old| mtime > *old);
                if replace {
                    info.built.insert(key, mtime);
                }
            }
        }
    }
    info
}

fn lock_change(root: &Path, merge_base: &str, tracer: &Tracer<'_>) -> (Option<LockChange>, String) {
    let spec_arg = format!("{merge_base}:Cargo.lock");
    let Ok(base) = output(root, "git", &["show", &spec_arg], tracer) else {
        return (None, "the base has no Cargo.lock to compare".to_owned());
    };
    let now = match std::fs::read_to_string(root.join("Cargo.lock")) {
        Ok(s) => s,
        Err(e) => return (None, format!("Cargo.lock cannot be read: {e}")),
    };
    let changed = match diff_lock(&base, &now) {
        Ok(c) => c,
        Err(e) => return (None, e.to_string()),
    };
    let Ok(meta) = output(
        root,
        "cargo",
        &[
            "metadata",
            "--format-version",
            "1",
            "--locked",
            "--offline",
            "--all-features",
        ],
        tracer,
    ) else {
        return (None, "cargo metadata --all-features failed".to_owned());
    };
    match parse_resolve(meta.as_bytes()) {
        Ok((graph, members)) => (
            Some(LockChange {
                changed,
                graph,
                members,
            }),
            String::new(),
        ),
        Err(e) => (None, e.to_string()),
    }
}

/// Reads a pinned variable (`NAME ?= value`) from the root `Makefile`.
pub fn make_variable(root: &Path, name: &str) -> Result<String, ChecksError> {
    let text = std::fs::read_to_string(root.join("Makefile"))
        .map_err(|e| ChecksError::Message(format!("read Makefile: {e}")))?;
    let prefix = format!("{name} ?= ");
    for line in text.lines() {
        if let Some(val) = line.strip_prefix(&prefix) {
            return Ok(val.trim().to_owned());
        }
    }
    Err(ChecksError::Message(format!("makefile pins no {name}")))
}

/// Resolves pinned tool versions and host tool presence.
pub fn resolve_tools(
    root: &Path,
    mut golangci: String,
    mut typos: String,
    mut ast_grep: String,
) -> Result<Tools, ChecksError> {
    if golangci.is_empty() {
        golangci = make_variable(root, "GOLANGCI_LINT_VERSION")?;
    }
    if typos.is_empty() {
        typos = make_variable(root, "TYPOS_VERSION")?;
    }
    if ast_grep.is_empty() {
        ast_grep = make_variable(root, "AST_GREP_VERSION")?;
    }
    let shellcheck = sw_tools_core::process::look_path("shellcheck").is_some();
    let mut bun = sw_tools_core::process::look_path("bun")
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    if bun.is_empty()
        && let Some(home) = std::env::var_os("HOME")
    {
        let candidate = PathBuf::from(home).join(".bun").join("bin").join("bun");
        if candidate.is_file() {
            bun = candidate.to_string_lossy().into_owned();
        }
    }
    Ok(Tools {
        golangci_lint: golangci,
        typos,
        ast_grep,
        shellcheck,
        bun,
    })
}

/// Runs a command in `dir`, returning trimmed stdout or a detailed error.
pub fn output(
    dir: &Path,
    name: &str,
    args: &[&str],
    tracer: &Tracer<'_>,
) -> Result<String, ChecksError> {
    let began = monotonic_elapsed();
    let mut spec = CommandSpec::new(name).args(args.iter().copied());
    if !dir.as_os_str().is_empty() {
        spec = spec.cwd(dir);
    }
    let out = run_captured(&spec)?;
    tracer.command(began, name, args);
    if !out.success {
        return Err(ChecksError::Message(format!(
            "{name} {}: exit status {}: {}",
            args.join(" "),
            out.code,
            out.stderr_trimmed()
        )));
    }
    Ok(out.stdout_trimmed()?)
}
