//! Zero-clap version fast paths and lazy single-command clap tree assembly.

use std::io::Write;
use std::sync::{LazyLock, OnceLock};

use clap::Command;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::output::{Format, encode};
use sw_client_cli_core::version;

use crate::app::build_root_shell;
use crate::registry::{TOP_LEVEL_COMMANDS, top_level_command_for};

/// Every static top-level command name and alias, derived from [`TOP_LEVEL_COMMANDS`].
pub(crate) static STATIC_TOP_LEVEL_NAMES: LazyLock<Vec<&'static str>> = LazyLock::new(|| {
    let mut names = Vec::new();
    names.push("help");
    for spec in TOP_LEVEL_COMMANDS {
        names.push(spec.name);
        names.extend(spec.aliases.iter().copied());
    }
    names
});

/// Returns the canonical static binary name for clap and `--version`.
pub(crate) fn static_bin_name(binary_name: &str) -> &'static str {
    match binary_name {
        "somewhere" => "somewhere",
        _ => "sw",
    }
}

/// Returns the compiled CLI version string cached in a [`OnceLock`] (no `Box::leak`).
pub(crate) fn cli_version_str() -> &'static str {
    static VER: OnceLock<String> = OnceLock::new();
    VER.get_or_init(|| version::current().version).as_str()
}

/// Writes the `version` subcommand output in the requested [`Format`].
pub(crate) fn write_version(
    out: &mut dyn Write,
    binary_name: &str,
    format: Format,
) -> CliResult<()> {
    let info = version::current();
    match format {
        Format::Json | Format::Yaml | Format::Jsonl => encode(out, format, &info),
        Format::Quiet => {
            writeln!(out, "{}", info.version).map_err(|e| CliError::new("SW_IO", e.to_string()))
        }
        Format::Table => writeln!(
            out,
            "{} {} (commit: {}, built: {}, {}/{}, {})",
            binary_name,
            info.version,
            info.commit,
            info.build_date,
            info.os,
            info.arch,
            info.go_version
        )
        .map_err(|e| CliError::new("SW_IO", e.to_string())),
    }
}

/// Builds a minimal root [`Command`] containing only the single targeted static subcommand,
/// avoiding constructing the entire multicall tree on hot invocations. Returns `None` for
/// `"help"`, `"completion"`, and unknown targets so callers fall back to `build_root_command`.
pub(crate) fn build_root_command_for(binary_name: &str, target: &str) -> Option<Command> {
    let spec = top_level_command_for(target)?;
    if spec.name == "completion" {
        return None;
    }
    Some(build_root_shell(binary_name).subcommand(spec.build()))
}

/// Extracts the first positional subcommand token before `--`, returning `None` if a root
/// help/version flag, clustered short flag, or ambiguous value flag appears first.
pub(crate) fn extract_first_subcommand_token(args: &[String]) -> Option<&str> {
    let mut i = 0;
    while i < args.len() {
        let s = args[i].as_str();
        if s == "--" {
            return None;
        }
        if matches!(s, "-h" | "--help" | "-V" | "--version") {
            return None;
        }
        if matches!(
            s,
            "--config" | "--context" | "--backend" | "--output" | "-o"
        ) {
            if args.get(i + 1).is_none_or(|v| v.starts_with('-')) {
                return None;
            }
            i += 2;
            continue;
        }
        if s.starts_with('-') && !s.starts_with("--") && s.len() > 2 && !s.starts_with("-o") {
            // Clustered short flags (such as `-qh` or `-vh`) may trigger root help/version.
            return None;
        }
        if s.starts_with('-') {
            i += 1;
            continue;
        }
        if !s.is_empty() {
            return Some(s);
        }
        i += 1;
    }
    None
}

/// Returns `Some((output_raw, quiet))` when `args` invokes `version` with only unambiguous
/// non-duplicate global flags, non-flag values, and no extra args; ambiguous forms fall
/// through to clap so errors and exit codes stay identical.
pub(crate) fn try_fast_version(args: &[String]) -> Option<(String, bool)> {
    let mut saw_version = false;
    let mut output: Option<String> = None;
    let mut saw_config = false;
    let mut saw_context = false;
    let mut saw_backend = false;
    let mut saw_quiet = false;
    let mut saw_verbose = false;
    let mut saw_no_color = false;
    let mut saw_non_interactive = false;

    let mut i = 0;
    while i < args.len() {
        let s = args[i].as_str();
        if s == "--" {
            return None;
        }
        if let Some(v) = s.strip_prefix("--output=") {
            if output.replace(v.to_owned()).is_some() {
                return None;
            }
        } else if let Some(v) = s.strip_prefix("-o").filter(|v| !v.is_empty()) {
            let val = v.strip_prefix('=').unwrap_or(v);
            if output.replace(val.to_owned()).is_some() {
                return None;
            }
        } else if s == "--output" || s == "-o" {
            let next = args.get(i + 1)?;
            if next.starts_with('-') || output.replace(next.clone()).is_some() {
                return None;
            }
            i += 2;
            continue;
        } else if s.starts_with("--config=") {
            if saw_config {
                return None;
            }
            saw_config = true;
        } else if s == "--config" {
            let next = args.get(i + 1)?;
            if saw_config || next.starts_with('-') {
                return None;
            }
            saw_config = true;
            i += 2;
            continue;
        } else if s.starts_with("--context=") {
            if saw_context {
                return None;
            }
            saw_context = true;
        } else if s == "--context" {
            let next = args.get(i + 1)?;
            if saw_context || next.starts_with('-') {
                return None;
            }
            saw_context = true;
            i += 2;
            continue;
        } else if s.starts_with("--backend=") {
            if saw_backend {
                return None;
            }
            saw_backend = true;
        } else if s == "--backend" {
            let next = args.get(i + 1)?;
            if saw_backend || next.starts_with('-') {
                return None;
            }
            saw_backend = true;
            i += 2;
            continue;
        } else if s == "-q" || s == "--quiet" {
            if saw_quiet {
                return None;
            }
            saw_quiet = true;
        } else if s == "-v" || s == "--verbose" {
            if saw_verbose {
                return None;
            }
            saw_verbose = true;
        } else if s == "--no-color" {
            if saw_no_color {
                return None;
            }
            saw_no_color = true;
        } else if s == "--non-interactive" {
            if saw_non_interactive {
                return None;
            }
            saw_non_interactive = true;
        } else if s == "version" && !saw_version {
            saw_version = true;
        } else {
            return None;
        }
        i += 1;
    }

    saw_version.then_some((output.unwrap_or_default(), saw_quiet))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{STATIC_TOP_LEVEL_NAMES, build_root_command_for, extract_first_subcommand_token};
    use crate::app::{build_root_command, build_root_shell};
    use crate::registry::{TOP_LEVEL_COMMANDS, TopLevelBuild, top_level_command_for};

    #[derive(Debug, PartialEq, Eq)]
    struct CommandShape {
        name: String,
        visible_aliases: Vec<String>,
        all_aliases: Vec<String>,
        arg_ids: Vec<String>,
        subcommands: Vec<CommandShape>,
    }

    fn sorted(mut values: Vec<String>) -> Vec<String> {
        values.sort();
        values
    }

    fn command_fingerprint(cmd: &clap::Command) -> CommandShape {
        CommandShape {
            name: cmd.get_name().to_owned(),
            visible_aliases: sorted(cmd.get_visible_aliases().map(str::to_owned).collect()),
            all_aliases: sorted(cmd.get_all_aliases().map(str::to_owned).collect()),
            arg_ids: sorted(
                cmd.get_arguments()
                    .map(|arg| arg.get_id().as_str().to_owned())
                    .collect(),
            ),
            subcommands: cmd.get_subcommands().map(command_fingerprint).collect(),
        }
    }

    #[test]
    fn every_root_subcommand_and_alias_is_recognised_and_built_identically_by_fast_path() {
        let root = build_root_command("sw", Vec::new());
        let static_names: BTreeSet<&str> = STATIC_TOP_LEVEL_NAMES.iter().copied().collect();
        assert!(static_names.contains("help"));

        for sub in root.get_subcommands() {
            let name = sub.get_name();
            for token in std::iter::once(name).chain(sub.get_all_aliases()) {
                assert!(
                    top_level_command_for(token).is_some(),
                    "fast-path lookup missed static token {token:?}"
                );
                assert!(
                    static_names.contains(token),
                    "STATIC_TOP_LEVEL_NAMES missed static token {token:?}"
                );

                let Some(fast_root) = build_root_command_for("sw", token) else {
                    assert_eq!(
                        token, "completion",
                        "unexpected fallback to full root for static token {token:?}"
                    );
                    continue;
                };
                let fast_sub = fast_root
                    .find_subcommand(name)
                    .unwrap_or_else(|| panic!("fast path for {token:?} lacked {name:?}"));
                assert_eq!(
                    command_fingerprint(sub),
                    command_fingerprint(fast_sub),
                    "fast path tree for {token:?} differs from root subcommand {name:?}"
                );
            }
        }

        assert!(build_root_command_for("sw", "help").is_none());
        assert!(build_root_command_for("sw", "completion").is_none());
        assert!(build_root_command_for("sw", "not-a-command").is_none());
    }

    #[test]
    fn every_upstream_cli_crate_command_is_registered_and_recognised_by_fast_path() {
        let mut upstream = Vec::new();
        upstream.extend(sw_client_cli_workspace::core_commands());
        upstream.extend(sw_client_cli_workspace::plumbing_commands());
        upstream.extend(sw_client_cli_workspace::legacy_commands());
        upstream.extend(sw_client_cli_compute::core_commands());
        upstream.extend(sw_client_cli_compute::plumbing_commands());
        upstream.extend(sw_client_cli_compute::legacy_commands());
        upstream.extend(sw_client_cli_admin::plumbing_commands());
        upstream.extend(sw_client_cli_admin::legacy_commands());
        upstream.push(sw_client_cli_updater::update_command());
        upstream.push(sw_client_cli_updater::rollback_command());

        assert!(!upstream.is_empty(), "upstream command oracle is empty");
        let registry_names: BTreeSet<&str> =
            TOP_LEVEL_COMMANDS.iter().map(|spec| spec.name).collect();
        let static_names: BTreeSet<&str> = STATIC_TOP_LEVEL_NAMES.iter().copied().collect();

        for cmd in &upstream {
            let name = cmd.get_name();
            assert!(
                registry_names.contains(name),
                "TOP_LEVEL_COMMANDS is missing upstream CLI command {name:?}"
            );
            assert!(
                top_level_command_for(name).is_some(),
                "fast-path lookup missed upstream CLI command {name:?}"
            );
            assert!(
                static_names.contains(name),
                "STATIC_TOP_LEVEL_NAMES missed upstream CLI command {name:?}"
            );
            let fast_root = build_root_command_for("sw", name).unwrap_or_else(|| {
                panic!("fast path unexpectedly fell back for upstream CLI command {name:?}")
            });
            assert!(
                fast_root.find_subcommand(name).is_some(),
                "fast path tree for upstream CLI command {name:?} lacked its subcommand"
            );

            for alias in cmd.get_all_aliases() {
                assert!(
                    top_level_command_for(alias).is_some(),
                    "fast-path lookup missed upstream CLI alias {alias:?} for {name:?}"
                );
                assert!(
                    static_names.contains(alias),
                    "STATIC_TOP_LEVEL_NAMES missed upstream CLI alias {alias:?} for {name:?}"
                );
                let alias_root = build_root_command_for("sw", alias).unwrap_or_else(|| {
                    panic!("fast path unexpectedly fell back for alias {alias:?} of {name:?}")
                });
                assert!(
                    alias_root.find_subcommand(name).is_some(),
                    "fast path tree for alias {alias:?} lacked canonical command {name:?}"
                );
            }
        }

        let upstream_names: BTreeSet<String> = upstream
            .iter()
            .map(|cmd| cmd.get_name().to_owned())
            .collect();
        let mut expected_names = upstream_names;
        for builtin in ["version", "completion", "internal"] {
            expected_names.insert(builtin.to_owned());
        }
        let actual_names: BTreeSet<String> = TOP_LEVEL_COMMANDS
            .iter()
            .map(|spec| spec.name.to_owned())
            .collect();
        assert_eq!(
            actual_names, expected_names,
            "TOP_LEVEL_COMMANDS drifted from the upstream CLI command builders"
        );
    }

    #[test]
    fn every_admin_legacy_entry_resolves_and_every_builder_names_its_spec() {
        let mut admin_legacy = 0usize;
        let mut fn_builders = 0usize;
        for spec in TOP_LEVEL_COMMANDS {
            match spec.build {
                // A missing name in `cli-admin`'s legacy set panics inside the cached lookup.
                TopLevelBuild::AdminLegacy(_) => {
                    admin_legacy += 1;
                    let cmd = spec.build();
                    assert_eq!(
                        cmd.get_name(),
                        spec.name,
                        "admin legacy entry {:?} resolved to a different command",
                        spec.name
                    );
                }
                TopLevelBuild::Fn(_) => {
                    fn_builders += 1;
                    assert_eq!(
                        spec.build().get_name(),
                        spec.name,
                        "builder for {:?} named a different command",
                        spec.name
                    );
                }
            }
        }
        assert!(admin_legacy > 0, "no admin legacy entries left to cover");
        assert!(fn_builders > 0, "no dedicated builders left to cover");
    }

    /// The hardcoded value-taking global flags in `extract_first_subcommand_token` must match
    /// the value-taking global args the root shell actually declares, in both directions:
    /// every value-taking global consumes its value, and every boolean global is skipped.
    #[test]
    fn value_taking_global_flags_match_the_root_shell() {
        let root = build_root_shell("sw");
        let mut value_flags = Vec::new();
        let mut boolean_flags = Vec::new();
        for arg in root.get_arguments().filter(|arg| arg.is_global_set()) {
            let tokens: Vec<String> = arg
                .get_long()
                .map(|long| format!("--{long}"))
                .into_iter()
                .chain(arg.get_short().map(|short| format!("-{short}")))
                .collect();
            assert!(
                !tokens.is_empty(),
                "global arg {:?} has no flag",
                arg.get_id()
            );
            if arg.get_action().takes_values() {
                value_flags.extend(tokens);
            } else {
                boolean_flags.extend(tokens);
            }
        }
        assert!(
            value_flags.len() >= 4,
            "root shell lost its value-taking globals"
        );
        assert!(
            boolean_flags.len() >= 4,
            "root shell lost its boolean globals"
        );

        for flag in &value_flags {
            let args: Vec<String> = [flag.as_str(), "a-value", "deploy"]
                .iter()
                .map(|token| (*token).to_owned())
                .collect();
            assert_eq!(
                extract_first_subcommand_token(&args),
                Some("deploy"),
                "value-taking global {flag:?} is not consumed by the fast path"
            );
            let trailing = vec![flag.clone()];
            assert_eq!(
                extract_first_subcommand_token(&trailing),
                None,
                "a trailing value-taking global {flag:?} must not be treated as a subcommand"
            );
        }

        for flag in &boolean_flags {
            let args = vec![flag.clone(), "deploy".to_owned()];
            assert_eq!(
                extract_first_subcommand_token(&args),
                Some("deploy"),
                "boolean global {flag:?} must be skipped without consuming the next token"
            );
        }
    }

    #[test]
    fn top_level_table_has_zero_drift_from_root_command_tree() {
        let root = build_root_command("sw", Vec::new());
        assert_eq!(
            root.get_subcommands().count(),
            TOP_LEVEL_COMMANDS.len(),
            "root subcommand count drifted from TOP_LEVEL_COMMANDS"
        );

        let mut seen_names = BTreeSet::new();
        for (spec, cmd) in TOP_LEVEL_COMMANDS.iter().zip(root.get_subcommands()) {
            assert_eq!(spec.name, cmd.get_name(), "root subcommand order drifted");
            assert!(
                seen_names.insert(spec.name),
                "duplicate top-level table name {:?}",
                spec.name
            );

            let expected_aliases: BTreeSet<&str> = spec.aliases.iter().copied().collect();
            let actual_aliases: BTreeSet<&str> = cmd.get_all_aliases().collect();
            assert_eq!(
                expected_aliases, actual_aliases,
                "alias drift for top-level command {:?}",
                spec.name
            );
            assert_eq!(
                command_fingerprint(&spec.build()),
                command_fingerprint(cmd),
                "table builder drift for top-level command {:?}",
                spec.name
            );
        }

        let mut expected_static = BTreeSet::new();
        expected_static.insert("help");
        for spec in TOP_LEVEL_COMMANDS {
            assert!(
                expected_static.insert(spec.name),
                "duplicate top-level static token {:?}",
                spec.name
            );
            for alias in spec.aliases {
                assert!(
                    expected_static.insert(*alias),
                    "duplicate top-level static alias {alias:?}"
                );
            }
        }
        let actual_static: BTreeSet<&str> = STATIC_TOP_LEVEL_NAMES.iter().copied().collect();
        assert_eq!(
            expected_static, actual_static,
            "STATIC_TOP_LEVEL_NAMES drifted from TOP_LEVEL_COMMANDS"
        );
        assert_eq!(
            STATIC_TOP_LEVEL_NAMES.len(),
            actual_static.len(),
            "STATIC_TOP_LEVEL_NAMES contains duplicate entries"
        );
    }
}
