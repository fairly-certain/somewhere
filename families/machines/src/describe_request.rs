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

pub(super) const CREATE_TTL: &[(&str, &str)] = &[
    (
        "ttl_seconds",
        "Optional lease lifetime in seconds (60..=2592000), mutually exclusive with lease_until.",
    ),
    (
        "ttl_mode",
        "Lease expiry mode when ttl_seconds is set: sliding (default) or fixed.",
    ),
];

pub(super) fn with_request(
    request: &[(&'static str, &'static str)],
    extra: &[(&'static str, &'static str)],
) -> Vec<(&'static str, &'static str)> {
    request.iter().chain(extra).copied().collect()
}

pub(super) fn with_create(
    request: &[(&'static str, &'static str)],
    extra: &[(&'static str, &'static str)],
) -> Vec<(&'static str, &'static str)> {
    request
        .iter()
        .chain(CREATE_TTL)
        .chain(extra)
        .copied()
        .collect()
}

pub(super) fn stage_args(
    request: &[(&'static str, &'static str)],
    stage_meaning: &'static str,
) -> Vec<(&'static str, &'static str)> {
    let mut out: Vec<(&'static str, &'static str)> = request
        .iter()
        .map(|&(name, meaning)| {
            (
                name,
                if name == "machine" {
                    meaning
                } else {
                    stage_meaning
                },
            )
        })
        .collect();
    out.push(("ttl_seconds", stage_meaning));
    out.push(("ttl_mode", stage_meaning));
    out.push(("operation", "The lifecycle the stage runs for."));
    out
}
