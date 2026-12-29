//! Fast-path detection to skip dialing `swd` for the registry View on static invocations.

use crate::shorthand::rewrite_shorthand;

/// Reports whether startup can skip mounting dynamic registry commands because `args`
/// targets a built-in static command or static root flag (`-h`, `--help`, `--version`,
/// `completion`, `help`, `help <static>`, `network setup`).
///
/// Never skips `__complete*` or non-`setup` `network` subcommands (e.g. `network verify`).
pub fn should_skip_registry_mount(args: &[String], static_commands: &[&str]) -> bool {
    let rewritten = rewrite_shorthand(args);
    if rewritten.is_empty() {
        return false;
    }

    let mut positionals: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < rewritten.len() {
        let s = rewritten[i].as_str();
        if s == "--" {
            break;
        }
        if positionals.is_empty() && matches!(s, "-h" | "--help" | "--version") {
            return true;
        }
        if takes_separate_global_value(s) {
            i += 2;
            continue;
        }
        if s.starts_with('-') {
            i += 1;
            continue;
        }
        if !s.is_empty() {
            positionals.push(s);
        }
        i += 1;
    }

    let Some(&first) = positionals.first() else {
        return false;
    };
    if first.starts_with("__complete") {
        return false;
    }
    if first == "network" {
        return positionals.get(1).copied() == Some("setup");
    }
    if first == "help" && positionals.get(1).copied() == Some("network") {
        return positionals.get(2).copied() == Some("setup");
    }
    if first == "completion" {
        return true;
    }
    if first == "help" {
        return match positionals.get(1).copied() {
            None => true,
            Some(target) => static_commands.contains(&target),
        };
    }
    static_commands.contains(&first)
}

fn takes_separate_global_value(flag: &str) -> bool {
    matches!(
        flag,
        "--config" | "--context" | "--backend" | "--output" | "-o"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_owned()).collect()
    }

    #[test]
    fn skips_static_flags_and_commands_but_never_completions_or_network_verify() {
        let statics = &["init", "up", "down", "status", "run", "admin", "network"];

        assert!(should_skip_registry_mount(&s(&["--help"]), statics));
        assert!(should_skip_registry_mount(&s(&["-h"]), statics));
        assert!(should_skip_registry_mount(&s(&["--version"]), statics));
        assert!(should_skip_registry_mount(
            &s(&["--context", "work", "--help"]),
            statics
        ));
        assert!(should_skip_registry_mount(
            &s(&["completion", "zsh"]),
            statics
        ));
        assert!(should_skip_registry_mount(&s(&["help"]), statics));
        assert!(should_skip_registry_mount(&s(&["help", "status"]), statics));
        assert!(should_skip_registry_mount(
            &s(&["network", "setup"]),
            statics
        ));
        assert!(should_skip_registry_mount(
            &s(&["help", "network", "setup"]),
            statics
        ));
        assert!(should_skip_registry_mount(&s(&["status"]), statics));
        // Shorthand rewrites to `run`, which is static.
        assert!(should_skip_registry_mount(
            &s(&["8920", "frontend", "dev"]),
            statics
        ));

        // Must NOT skip:
        assert!(!should_skip_registry_mount(&s(&[]), statics));
        assert!(!should_skip_registry_mount(
            &s(&["__complete", "sta"]),
            statics
        ));
        assert!(!should_skip_registry_mount(
            &s(&["__completeNoDesc", ""]),
            statics
        ));
        assert!(!should_skip_registry_mount(
            &s(&["network", "verify"]),
            statics
        ));
        assert!(!should_skip_registry_mount(&s(&["network"]), statics));
        assert!(!should_skip_registry_mount(
            &s(&["help", "network", "verify"]),
            statics
        ));
        assert!(!should_skip_registry_mount(
            &s(&["help", "widget"]),
            statics
        ));
        assert!(!should_skip_registry_mount(
            &s(&["widget", "deploy"]),
            statics
        ));
        assert!(!should_skip_registry_mount(
            &s(&["--context", "status"]),
            statics
        ));
        // Flag after positional does not trigger root help skip for dynamic command.
        assert!(!should_skip_registry_mount(
            &s(&["widget", "--help"]),
            statics
        ));
    }
}
