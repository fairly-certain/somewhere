//! The routes file a guest declares its web services in (machine-web-proxy-plan.md, contract
//! item 2). It is the file Apple machines already used: one `<service> <port>` per line, `#`
//! starts a comment. A bad line is skipped and reported, so one typo does not take down a
//! machine's other routes.

use serde::Serialize;

/// The neutral guest routes file under the guest user's home (F200 resolved).
pub(crate) const GUEST_PATH: &str = ".config/somewhere/routes";

/// Only this much of the file is read, so a guest cannot make the host proxy do unbounded work.
pub(crate) const MAX_FILE_BYTES: usize = 16 << 10;

/// At most this many routes a machine.
pub(crate) const MAX_ROUTES: usize = 32;

/// How the proxy forwards `Host` (and matching `Origin` / `Location`) headers to the guest.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum HostRewrite {
    /// Forward the browser's `Host` header unchanged (default).
    #[default]
    Preserve,
    /// Rewrite upstream `Host` to `localhost:<port>` and translate matching `Origin` and
    /// `Location` headers so strict `localhost`-only dev servers work under `*.sw.localhost`.
    Localhost,
}

impl HostRewrite {
    fn is_preserve(&self) -> bool {
        matches!(self, Self::Preserve)
    }
}

/// One web service a guest declares: a label, the guest port it listens on, and optional host
/// rewrite behaviour.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Route {
    pub(crate) name: String,
    pub(crate) port: u16,
    #[serde(skip_serializing_if = "HostRewrite::is_preserve")]
    pub(crate) host_rewrite: HostRewrite,
}

/// Whether `name` is a service name: `[a-z][a-z0-9-]{0,30}`.
pub(crate) fn service_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=31).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Whether `name` is a machine name the proxy routes: `[a-z0-9][a-z0-9-]{0,62}`.
pub(crate) fn machine_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=63).contains(&bytes.len())
        && bytes[0] != b'-'
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// The routes in `data`, sorted by name, and a problem for each line skipped. Ports below 1024
/// are refused: they are system services, not development servers.
pub(crate) fn parse(data: &[u8]) -> (Vec<Route>, Vec<String>) {
    let data = &data[..data.len().min(MAX_FILE_BYTES)];
    let text = String::from_utf8_lossy(data);
    let mut routes: Vec<Route> = Vec::new();
    let mut problems = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        let line = line.split_once('#').map_or(line, |(before, _)| before);
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (name, port, host_rewrite) = match fields.as_slice() {
            [] => continue,
            [name, port] => (*name, *port, HostRewrite::Preserve),
            [name, port, "host=localhost"] => (*name, *port, HostRewrite::Localhost),
            [name, port, "host=preserve"] => (*name, *port, HostRewrite::Preserve),
            _ => {
                problems.push(format!(
                    "line {number}: want \"<service> <port> [host=localhost]\""
                ));
                continue;
            }
        };
        let parsed = port.parse::<u16>().ok().filter(|p| *p >= 1024);
        if !service_name(name) {
            problems.push(format!(
                "line {number}: service name {name:?} must match [a-z][a-z0-9-]{{0,30}}"
            ));
        } else if parsed.is_none() {
            problems.push(format!("line {number}: port {port:?} must be 1024-65535"));
        } else if routes.iter().any(|r| r.name == name) {
            problems.push(format!(
                "line {number}: service {name:?} is already declared"
            ));
        } else if routes.len() == MAX_ROUTES {
            problems.push(format!("line {number}: more than {MAX_ROUTES} routes"));
        } else if let Some(port) = parsed {
            routes.push(Route {
                name: name.to_owned(),
                port,
                host_rewrite,
            });
        }
    }
    routes.sort_by(|a, b| a.name.cmp(&b.name));
    (routes, problems)
}
