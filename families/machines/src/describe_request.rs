//! Helper functions for `describe.rs`.

use sw_kernel_types::describe::{CliHint, arguments};

pub(super) fn machine_cli(verb: &str) -> Option<CliHint> {
    Some(CliHint {
        path: Some(vec!["machine".into(), verb.into()]),
        positional: vec!["machine".into()],
        columns: Vec::new(),
    })
}

pub(super) fn machine_gen_args(
    machine: &str,
    instance: &str,
    generation: &str,
) -> std::collections::BTreeMap<String, String> {
    arguments(&[
        ("machine", machine),
        ("instance", instance),
        ("resource_generation", generation),
    ])
}

pub(super) fn with_request(
    request: &[(&'static str, &'static str)],
    extra: &[(&'static str, &'static str)],
) -> Vec<(&'static str, &'static str)> {
    request.iter().chain(extra).copied().collect()
}
