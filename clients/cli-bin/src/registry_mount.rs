//! Startup context resolution and dynamic registry command loading helpers.

use std::collections::BTreeMap;
#[cfg(test)]
use std::collections::HashSet;
use std::path::Path;

use clap::{ArgMatches, Command};
use sw_client_cli_core::config::{ACTIVE_CONTEXT_FILE, global_path};
use sw_client_cli_core::context::{
    DaemonPaths, default_active_context_file, resolve_context_at_dir,
};
use sw_client_cli_core::error::CliResult;
use sw_client_cli_core::daemon::DaemonClient;
use sw_client_cli_core::registry::{
    RegistryEntry, load_cache, mount_dynamic_commands, refresh_cache, registry_cache_path,
};

/// Loads or refreshes context-scoped dynamic entries from `swd`'s registry View or cache and
/// mounts them onto `root`, merging dynamic leaves under static parent groups (such as
/// `network verify` under `network`) while skipping exact command collisions.
pub(crate) fn mount_dynamic_registry(
    root: Command,
    daemon: &DaemonPaths,
    cache_override: Option<&Path>,
) -> (Command, BTreeMap<Vec<String>, RegistryEntry>) {
    let cache_path = cache_override
        .map(Path::to_path_buf)
        .unwrap_or_else(|| registry_cache_path(&daemon.state_dir, daemon.effective_context()));
    let entries = match DaemonClient::open(daemon) {
        Ok(client) => refresh_cache(&client, &cache_path, daemon.effective_context())
            .map(|c| c.entries)
            .unwrap_or_default(),
        Err(_) => load_cache(&cache_path, daemon.effective_context()).entries,
    };
    if entries.is_empty() {
        return (root, BTreeMap::new());
    }
    mount_dynamic_commands(root, &entries)
}

/// Collects every static top-level command name and alias mounted on `root`.
#[cfg(test)]
pub(crate) fn collect_static_names(root: &Command) -> HashSet<String> {
    let mut names = HashSet::new();
    names.insert("help".to_owned());
    for sub in root.get_subcommands() {
        names.insert(sub.get_name().to_owned());
        for alias in sub.get_all_aliases() {
            names.insert(alias.to_owned());
        }
    }
    names
}

/// Walks nested subcommand matches to recover the full command path and leaf [`ArgMatches`].
pub(crate) fn walk_subcommand_path<'a>(
    first: &str,
    matches: &'a ArgMatches,
) -> (Vec<String>, &'a ArgMatches) {
    let mut path = vec![first.to_owned()];
    let mut cur = matches;
    while let Some((name, next)) = cur.subcommand() {
        path.push(name.to_owned());
        cur = next;
    }
    (path, cur)
}

/// Formats the full matched command path (e.g. `"sw machine list"`).
pub(crate) fn collect_command_path(binary_name: &str, matches: &ArgMatches) -> String {
    let mut parts = vec![binary_name.to_owned()];
    let mut cur = matches;
    while let Some((name, next)) = cur.subcommand() {
        parts.push(name.to_owned());
        cur = next;
    }
    parts.join(" ")
}

/// Resolves the active workspace context at startup from explicit flags, env, config, and cwd.
pub(crate) fn resolve_startup_context(
    explicit_ctx: Option<&str>,
    env_ctx: Option<&str>,
    config_flag: Option<&Path>,
    home_dir: Option<&Path>,
    cwd: &Path,
) -> CliResult<String> {
    let (cfg_path, active_file) = if let Some(cfg) = config_flag {
        let dir = cfg
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        (Some(cfg.to_path_buf()), dir.join(ACTIVE_CONTEXT_FILE))
    } else if let Some(home) = home_dir {
        let cfg = global_path(home);
        let active = cfg
            .parent()
            .map(|p| p.join(ACTIVE_CONTEXT_FILE))
            .unwrap_or_else(default_active_context_file);
        (Some(cfg), active)
    } else {
        (None, default_active_context_file())
    };
    resolve_context_at_dir(
        explicit_ctx.unwrap_or(""),
        env_ctx,
        cwd,
        cfg_path.as_deref(),
        &active_file,
    )
}
