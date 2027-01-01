//! Canonical source-aware context binding resolver shared by the CLI and daemon.

use std::path::{Component, Path, PathBuf};

use crate::contexts::{
    ContextSource, ResolvedContext, active_context_path, non_empty, read_active_context_file,
    valid_context_name,
};
use crate::{Config, ConfigError};

fn lexical_clean(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp);
                }
            }
            _ => out.push(comp),
        }
    }
    out
}

fn finish_resolved(
    name: String,
    source: ContextSource,
    blueprint_path: Option<PathBuf>,
    cfg: &Config,
) -> Result<ResolvedContext, ConfigError> {
    if !valid_context_name(&name) {
        return Err(ConfigError::validation(format!(
            "invalid context name {name:?} (must match ^[a-z][a-z0-9-]{{0,62}}$)"
        )));
    }
    let ctx_cfg = if cfg.contexts.is_empty() {
        None
    } else {
        let Some(found) = cfg.contexts.get(&name).cloned() else {
            return Err(ConfigError::validation(format!(
                "context {name:?} is not defined in config.toml"
            )));
        };
        Some(found)
    };
    let resolved_bp = blueprint_path.or_else(|| {
        ctx_cfg
            .as_ref()
            .and_then(|c| c.blueprint.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
    });
    Ok(ResolvedContext {
        name,
        source,
        config: ctx_cfg,
        blueprint_path: resolved_bp,
    })
}

fn expand_home_path(raw: &str, home: Option<&Path>) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/") {
        if let Some(home) = home {
            return home.join(rest);
        }
    } else if raw == "~"
        && let Some(home) = home
    {
        return home.to_path_buf();
    }
    PathBuf::from(raw)
}

fn clean_abs(path: &Path) -> PathBuf {
    if let Ok(real) = std::fs::canonicalize(path) {
        return real;
    }
    if path.is_absolute() {
        lexical_clean(path)
    } else if let Ok(cur) = std::env::current_dir() {
        lexical_clean(&cur.join(path))
    } else {
        lexical_clean(path)
    }
}

fn regular_or_missing(path: &Path) -> Result<bool, ConfigError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(ConfigError::validation(format!(
                    "{}: refusing symlink for context binding",
                    path.display()
                )));
            }
            Ok(meta.is_file())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(ConfigError::validation(format!("{}: {e}", path.display()))),
    }
}

fn read_project_context(
    cwd: &Path,
    home: Option<&Path>,
) -> Result<Option<String>, ConfigError> {
    let start = if cwd.is_file() {
        cwd.parent().unwrap_or(cwd)
    } else {
        cwd
    };
    let home_clean = home.map(clean_abs);
    let mut current = clean_abs(start);
    loop {
        let some_dir = current.join(".somewhere");
        if let Ok(meta) = std::fs::symlink_metadata(&some_dir)
            && meta.file_type().is_symlink()
        {
            return Err(ConfigError::validation(format!(
                "{}: refusing symlink for context binding",
                some_dir.display()
            )));
        }
        let ctx_file = some_dir.join("context");
        if regular_or_missing(&ctx_file)? {
            let text = std::fs::read_to_string(&ctx_file)
                .map_err(|e| ConfigError::validation(format!("{}: {e}", ctx_file.display())))?;
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                if !valid_context_name(trimmed) {
                    return Err(ConfigError::validation(format!(
                        "{}: invalid project context name {trimmed:?}",
                        ctx_file.display()
                    )));
                }
                return Ok(Some(trimmed.to_owned()));
            }
        }
        let toml_file = current.join("somewhere.toml");
        if regular_or_missing(&toml_file)? {
            let text = std::fs::read_to_string(&toml_file)
                .map_err(|e| ConfigError::validation(format!("{}: {e}", toml_file.display())))?;
            let doc: toml::Value = toml::from_str(&text)
                .map_err(|e| ConfigError::validation(format!("{}: {e}", toml_file.display())))?;
            if let Some(raw) = doc.get("context") {
                let Some(name) = raw.as_str() else {
                    return Err(ConfigError::validation(format!(
                        "{}: context must be a string",
                        toml_file.display()
                    )));
                };
                let trimmed = name.trim();
                if !trimmed.is_empty() {
                    if !valid_context_name(trimmed) {
                        return Err(ConfigError::validation(format!(
                            "{}: invalid project context name {trimmed:?}",
                            toml_file.display()
                        )));
                    }
                    return Ok(Some(trimmed.to_owned()));
                }
            }
        }
        if let Some(home) = &home_clean
            && &current == home
        {
            break;
        }
        if !current.pop() {
            break;
        }
    }
    Ok(None)
}

fn match_context_directory(
    cwd: &Path,
    cfg: &Config,
    home: Option<&Path>,
) -> Option<(String, Option<PathBuf>)> {
    let target = clean_abs(cwd);
    let mut best: Option<(usize, &str, Option<PathBuf>)> = None;
    for (name, ctx) in &cfg.contexts {
        let dirs = ctx
            .directory
            .iter()
            .chain(ctx.directories.iter())
            .filter_map(|raw| non_empty(Some(raw.as_str())));
        for dir in dirs {
            let mapped = clean_abs(&expand_home_path(dir, home));
            if !target.starts_with(&mapped) {
                continue;
            }
            let depth = mapped.components().count();
            let better = match &best {
                None => true,
                Some((best_depth, best_name, _)) => {
                    depth > *best_depth || (depth == *best_depth && name.as_str() < *best_name)
                }
            };
            if better {
                best = Some((
                    depth,
                    name.as_str(),
                    non_empty(ctx.blueprint.as_deref()).map(PathBuf::from),
                ));
            }
        }
    }
    best.map(|(_, name, bp)| (name.to_owned(), bp))
}

/// Canonical source-aware context resolver shared by the CLI and daemon.
///
/// Precedence:
/// 1) explicit `--context` flag
/// 2) `SOMEWHERE_CONTEXT` env var
/// 3) nearest ancestor `.somewhere/context` or `somewhere.toml` (`context = "..."`),
///    stopping at `home` or the filesystem root and refusing symlinks
/// 4) matching `contexts.<name>.directory` / `directories` walking up from `cwd`
/// 5) persisted active-context file
/// 6) `default_context` in config
/// 7) implicit `"default"`
pub fn resolve_context_with(
    flag: Option<&str>,
    env_val: Option<&str>,
    cwd: Option<&Path>,
    home: Option<&Path>,
    active_file: &Path,
    cfg: &Config,
) -> Result<ResolvedContext, ConfigError> {
    if let Some(name) = flag.map(str::trim).filter(|s| !s.is_empty()) {
        return finish_resolved(name.to_owned(), ContextSource::Flag, None, cfg);
    }
    if let Some(name) = env_val.map(str::trim).filter(|s| !s.is_empty()) {
        return finish_resolved(name.to_owned(), ContextSource::Env, None, cfg);
    }
    if let Some(start) = cwd {
        if let Some(name) = read_project_context(start, home)? {
            return finish_resolved(name, ContextSource::ProjectFile, None, cfg);
        }
        if let Some((name, bp)) = match_context_directory(start, cfg, home) {
            return finish_resolved(name, ContextSource::Directory, bp, cfg);
        }
    }
    if let Some(active) = read_active_context_file(active_file)? {
        return finish_resolved(active, ContextSource::ActiveFile, None, cfg);
    }
    if let Some(default_name) = non_empty(cfg.default_context.as_deref()) {
        return finish_resolved(
            default_name.to_owned(),
            ContextSource::DefaultConfig,
            None,
            cfg,
        );
    }
    Ok(ResolvedContext {
        name: "default".to_owned(),
        source: ContextSource::ImplicitDefault,
        config: cfg.contexts.get("default").cloned(),
        blueprint_path: None,
    })
}

/// Resolves the active context from a CLI config file path, using the same canonical
/// resolver as the daemon.
pub fn resolve_context_from_path(
    flag: Option<&str>,
    env_val: Option<&str>,
    cwd: Option<&Path>,
    home: Option<&Path>,
    config_path: Option<&Path>,
    active_file: &Path,
) -> Result<ResolvedContext, ConfigError> {
    let cfg = match config_path {
        Some(path) => crate::load(path)?,
        None => Config::default(),
    };
    resolve_context_with(flag, env_val, cwd, home, active_file, &cfg)
}

/// Resolves the active context using Contract #2's deterministic precedence order.
pub fn resolve_context(
    flag: Option<&str>,
    env_val: Option<&str>,
    cwd: Option<&Path>,
    config_dir: &Path,
    cfg: &Config,
) -> Result<ResolvedContext, ConfigError> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    resolve_context_with(
        flag,
        env_val,
        cwd,
        home.as_deref(),
        &active_context_path(config_dir),
        cfg,
    )
}

