//! Canonical `routes` declaration validation matching `daemon/swd/src/web_proxy/routes.rs`.
//!
//! Each non-empty declaration (after stripping `#` comments) has the form:
//! `<service> <port> [host=localhost|host=preserve]`
//! with at most 32 routes, at most 16 KiB total, ports in `1024..=65535`, unique service names,
//! and service labels matching `[a-z][a-z0-9-]{0,30}` with no `--` substring (so
//! `<service>--<machine>` always splits unambiguously on the first `--`).

use std::collections::BTreeSet;

use sw_compute::{Action, ProviderError, ProviderRefusal, reason};

/// Maximum number of route declarations allowed for one enrolled machine.
pub(crate) const MAX_ROUTES: usize = 32;

/// Maximum serialized byte size allowed for an explicit route file.
pub(crate) const MAX_FILE_BYTES: usize = 16 << 10;

/// Minimum allowed unprivileged port number (matches `web_proxy::routes::parse`).
const MIN_PORT: u16 = 1024;

/// Formats a route slice into canonical file bytes with a trailing newline.
/// Returns `None` when `routes` is empty.
pub(crate) fn format_routes(routes: &[String]) -> Option<String> {
    if routes.is_empty() {
        return None;
    }
    let mut body = routes.join("\n");
    if !body.ends_with('\n') {
        body.push('\n');
    }
    Some(body)
}

/// Validates whether `name` is a legal service label: `[a-z][a-z0-9-]{0,30}` without `--`.
pub(crate) fn is_valid_service_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=31).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        && !name.contains("--")
}

/// Validates the full route declaration list before any state or file is written.
pub(crate) fn validate_routes(machine: &str, routes: &[String]) -> Result<(), ProviderError> {
    if routes.is_empty() {
        return Ok(());
    }
    let Some(body) = format_routes(routes) else {
        return Ok(());
    };
    if body.len() > MAX_FILE_BYTES {
        return Err(refuse(
            machine,
            format!(
                "routes file exceeds {MAX_FILE_BYTES} bytes ({} bytes)",
                body.len()
            ),
        ));
    }

    let mut seen: BTreeSet<String> = BTreeSet::new();
    for (idx, raw_line) in body.lines().enumerate() {
        let number = idx + 1;
        let line = raw_line
            .split_once('#')
            .map_or(raw_line, |(before, _)| before);
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (name, port_str) = match fields.as_slice() {
            [] => continue,
            [name, port] => (*name, *port),
            [name, port, "host=localhost"] | [name, port, "host=preserve"] => (*name, *port),
            _ => {
                return Err(refuse(
                    machine,
                    format!(
                        "invalid route declaration line {number} ({raw_line:?}): want \"<service> <port> [host=localhost|host=preserve]\""
                    ),
                ));
            }
        };
        if !is_valid_service_name(name) {
            return Err(refuse(
                machine,
                format!(
                    "invalid route declaration line {number} ({raw_line:?}): service name {name:?} must match [a-z][a-z0-9-]{{0,30}} and must not contain \"--\""
                ),
            ));
        }
        let port_ok = port_str.parse::<u16>().ok().filter(|p| *p >= MIN_PORT);
        if port_ok.is_none() {
            return Err(refuse(
                machine,
                format!(
                    "invalid route declaration line {number} ({raw_line:?}): port {port_str:?} must be {MIN_PORT}-65535"
                ),
            ));
        }
        if !seen.insert(name.to_owned()) {
            return Err(refuse(
                machine,
                format!(
                    "invalid route declaration line {number} ({raw_line:?}): duplicate service name {name:?}"
                ),
            ));
        }
        if seen.len() > MAX_ROUTES {
            return Err(refuse(
                machine,
                format!(
                    "invalid route declaration line {number} ({raw_line:?}): more than {MAX_ROUTES} routes"
                ),
            ));
        }
    }
    Ok(())
}

fn refuse(machine: &str, message: String) -> ProviderError {
    ProviderRefusal::new(reason::SW_PROVIDER_CONFIGURATION, message)
        .action(Action::CREATE)
        .resource(machine)
        .into()
}
