//! Recursive mounting of dynamic registry commands onto an existing `clap::Command` tree.

use std::collections::{BTreeMap, HashMap};

use clap::Command;

use super::RegistryEntry;
use super::dynamic::{CommandNode, build_entry_tree, build_leaf_command, intern_clap_str};

/// Mounts non-suppressed highest-version dynamic registry entries onto `root`.
///
/// Exact full-path collisions (including aliases) with existing commands are skipped,
/// while new dynamic leaves whose prefix already exists as a static command group
/// (for example `network.verify.v1` alongside static `network setup`) are attached
/// under that existing parent command. Returns the updated root and a map from each
/// mounted canonical command path to its [`RegistryEntry`].
pub fn mount_dynamic_commands(
    root: Command,
    entries: &[RegistryEntry],
) -> (Command, BTreeMap<Vec<String>, RegistryEntry>) {
    let roots = build_entry_tree(entries, None);
    let mut mounted = BTreeMap::new();
    let updated = merge_children(root, roots, &[], &mut mounted);
    (updated, mounted)
}

fn merge_children(
    mut parent: Command,
    children: BTreeMap<String, CommandNode>,
    prefix: &[String],
    mounted: &mut BTreeMap<Vec<String>, RegistryEntry>,
) -> Command {
    let mut existing: HashMap<String, (String, bool)> = HashMap::new();
    for sub in parent.get_subcommands() {
        let canon = sub.get_name().to_owned();
        let is_group = sub.has_subcommands() || sub.is_subcommand_required_set();
        existing.insert(canon.clone(), (canon.clone(), is_group));
        for alias in sub.get_all_aliases() {
            existing.insert(alias.to_owned(), (canon.clone(), is_group));
        }
    }

    let mut to_merge: BTreeMap<String, BTreeMap<String, CommandNode>> = BTreeMap::new();
    for (seg, node) in children {
        if let Some((canon, is_group)) = existing.get(&seg).cloned() {
            if is_group && !node.children.is_empty() {
                let entry_map = to_merge.entry(canon).or_default();
                for (k, v) in node.children {
                    entry_map.entry(k).or_insert(v);
                }
            }
            // Exact path collisions (leaf matches an existing command or alias) are skipped.
            continue;
        }
        let mut child_path = prefix.to_vec();
        child_path.push(seg.clone());
        let cmd = build_node_recording(seg, node, &child_path, mounted);
        parent = parent.subcommand(cmd);
    }

    for (canon, sub_children) in to_merge {
        let mut child_path = prefix.to_vec();
        child_path.push(canon.clone());
        parent = parent.mut_subcommand(canon, |sub| {
            merge_children(sub, sub_children, &child_path, mounted)
        });
    }
    parent
}

fn build_node_recording(
    name: String,
    node: CommandNode,
    path: &[String],
    mounted: &mut BTreeMap<Vec<String>, RegistryEntry>,
) -> Command {
    if node.children.is_empty()
        && let Some(entry) = node.leaf
    {
        mounted.insert(path.to_vec(), entry.clone());
        return build_leaf_command(name, &entry);
    }
    let mut cmd = Command::new(intern_clap_str(name.clone()))
        .about(format!("Commands for {name}"))
        .arg_required_else_help(node.leaf.is_none());
    if let Some(entry) = node.leaf {
        mounted.insert(path.to_vec(), entry.clone());
        cmd = build_leaf_command(name, &entry);
    }
    for (child_name, child_node) in node.children {
        let mut child_path = path.to_vec();
        child_path.push(child_name.clone());
        cmd = cmd.subcommand(build_node_recording(
            child_name,
            child_node,
            &child_path,
            mounted,
        ));
    }
    cmd
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_dynamic_commands_attaches_under_static_groups_and_skips_exact_collisions() {
        let root = Command::new("sw").subcommand(
            Command::new("network")
                .alias("net")
                .subcommand(Command::new("setup").about("Static setup")),
        );
        let entries = vec![
            RegistryEntry {
                capability: "network.setup.v1".to_owned(),
                summary: "Dynamic setup collision".to_owned(),
                effect: "write".to_owned(),
                use_when: None,
                avoid_when: None,
                schema_in: "sha256:a".to_owned(),
                cli_path: vec!["network".to_owned(), "setup".to_owned()],
                positional: vec![],
                columns: vec![],
                schema: None,
            },
            RegistryEntry {
                capability: "network.verify.v1".to_owned(),
                summary: "Verify network".to_owned(),
                effect: "read".to_owned(),
                use_when: None,
                avoid_when: None,
                schema_in: "sha256:b".to_owned(),
                cli_path: vec!["network".to_owned(), "verify".to_owned()],
                positional: vec![],
                columns: vec![],
                schema: None,
            },
            RegistryEntry {
                capability: "widget.list.v1".to_owned(),
                summary: "List widgets".to_owned(),
                effect: "read".to_owned(),
                use_when: None,
                avoid_when: None,
                schema_in: "sha256:c".to_owned(),
                cli_path: vec!["widget".to_owned(), "list".to_owned()],
                positional: vec![],
                columns: vec![],
                schema: None,
            },
        ];

        let (mounted_root, map) = mount_dynamic_commands(root, &entries);
        let network = mounted_root.find_subcommand("network").expect("network");
        let setup = network.find_subcommand("setup").expect("setup");
        assert_eq!(
            setup.get_about().map(ToString::to_string).as_deref(),
            Some("Static setup")
        );
        let verify = network.find_subcommand("verify").expect("verify");
        assert_eq!(
            verify.get_about().map(ToString::to_string).as_deref(),
            Some("Verify network")
        );
        assert!(mounted_root.find_subcommand("widget").is_some());

        assert!(
            !map.contains_key(&vec!["network".to_owned(), "setup".to_owned()]),
            "exact collision must be skipped"
        );
        assert_eq!(
            map.get(&vec!["network".to_owned(), "verify".to_owned()])
                .map(|e| e.capability.as_str()),
            Some("network.verify.v1")
        );
        assert_eq!(
            map.get(&vec!["widget".to_owned(), "list".to_owned()])
                .map(|e| e.capability.as_str()),
            Some("widget.list.v1")
        );
    }
}
