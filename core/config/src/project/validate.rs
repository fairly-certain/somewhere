//! Semantic validation, env hygiene, service DAG cycle detection, path safety, and
//! deterministic POSIX-like command word splitting for [`crate::project::ProjectManifest`].

use std::collections::{BTreeMap, BTreeSet};

use crate::ConfigError;

use super::{
    ProjectManifest, ProjectRequires, ProjectService, ProjectVpnRequirement, ProjectWorkload,
    ProjectWorkspace, ServiceReady, WorkloadWhere, validate_binding,
};

/// Reason code returned when both a TOML project manifest and a TypeScript blueprint (or two
/// conflicting project manifests) exist in the same project root directory.
pub const REASON_AMBIGUOUS_PROJECT_MANIFEST: &str = "SW_CONFIG_AMBIGUOUS_PROJECT_MANIFEST";

const SECRET_ENV_SUFFIXES: &[&str] = &[
    "_TOKEN",
    "_SECRET",
    "_PASSWORD",
    "_PASSWD",
    "_API_KEY",
    "_PRIVATE_KEY",
    "_ACCESS_KEY",
    "_SECRET_KEY",
    "_CREDENTIAL",
    "_CREDENTIALS",
    "_AUTH_KEY",
];

const SECRET_ENV_EXACT: &[&str] = &[
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "API_KEY",
    "PRIVATE_KEY",
    "ACCESS_KEY",
    "SECRET_KEY",
    "AUTH_TOKEN",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "NPM_TOKEN",
    "GITHUB_TOKEN",
    "GITLAB_TOKEN",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "DATABASE_PASSWORD",
];

const SECRET_VALUE_PREFIXES: &[&str] = &[
    "ghp_",
    "gho_",
    "ghs_",
    "ghu_",
    "github_pat_",
    "glpat-",
    "sk-",
    "sk-ant-",
    "AKIA",
    "ASIA",
    "xoxb-",
    "xoxp-",
    "npm_",
    "-----BEGIN ",
];

pub(super) fn validate_manifest(m: &ProjectManifest) -> Result<(), ConfigError> {
    validate_workspace(&m.workspace)?;
    for (name, svc) in &m.services {
        validate_ident(&format!("services.{name}"), name)?;
        validate_service(name, svc, &m.services)?;
    }
    let _ = topological_service_order(&m.services)?;
    for (name, workload) in &m.workloads {
        validate_ident(&format!("workloads.{name}"), name)?;
        validate_workload(name, workload, &m.services)?;
    }
    let mut listen_ports = BTreeMap::new();
    for (name, binding) in &m.bindings {
        validate_ident(&format!("bindings.{name}"), name)?;
        validate_binding(name, binding, &mut listen_ports)?;
    }
    validate_requires(&m.requires)?;
    Ok(())
}

fn validate_workspace(ws: &ProjectWorkspace) -> Result<(), ConfigError> {
    if let Some(cpu) = ws.cpu
        && (cpu == 0 || cpu > 256)
    {
        return Err(ConfigError::validation(
            "workspace.cpu must be between 1 and 256".into(),
        ));
    }
    if let Some(mem) = ws.memory_mib
        && mem == 0
    {
        return Err(ConfigError::validation(
            "workspace.memory_mib must be greater than 0".into(),
        ));
    }
    if let Some(dir) = &ws.workdir {
        validate_guest_dir("workspace.workdir", dir)?;
    }
    for (idx, argv) in ws.setup.iter().enumerate() {
        if argv.first().is_none_or(|a| a.trim().is_empty()) {
            return Err(ConfigError::validation(format!(
                "workspace.setup[{idx}] must have a non-empty executable"
            )));
        }
    }
    validate_env_map("workspace.env", &ws.env)?;
    Ok(())
}

fn validate_service(
    name: &str,
    svc: &ProjectService,
    all: &BTreeMap<String, ProjectService>,
) -> Result<(), ConfigError> {
    let prefix = format!("services.{name}");
    if svc.cmd.is_empty() && svc.uses.is_none() {
        return Err(ConfigError::validation(format!(
            "{prefix}: must specify cmd (or run) or uses"
        )));
    }
    if let Some(cwd) = &svc.cwd {
        validate_guest_dir(&format!("{prefix}.cwd"), cwd)?;
    }
    validate_env_map(&format!("{prefix}.env"), &svc.env)?;
    if svc.ports.contains(&0) {
        return Err(ConfigError::validation(format!(
            "{prefix}.ports must be between 1 and 65535"
        )));
    }
    if let Some(mem) = svc.memory_ceiling_mib
        && mem == 0
    {
        return Err(ConfigError::validation(format!(
            "{prefix}.memory_ceiling_mib must be greater than 0"
        )));
    }
    if let Some(ready) = &svc.ready {
        validate_ready(&format!("{prefix}.ready"), ready)?;
    }
    for dep in &svc.needs {
        if dep == name {
            return Err(ConfigError::validation(format!(
                "{prefix}.needs: service {name:?} cannot depend on itself"
            )));
        }
        if !all.contains_key(dep) {
            return Err(ConfigError::validation(format!(
                "{prefix}.needs: references unknown service {dep:?}"
            )));
        }
    }
    Ok(())
}

fn validate_ready(field: &str, ready: &ServiceReady) -> Result<(), ConfigError> {
    match (&ready.http, ready.cmd.is_empty()) {
        (Some(_), false) => {
            return Err(ConfigError::validation(format!(
                "{field}: cannot specify both http and cmd"
            )));
        }
        (None, true) => {
            return Err(ConfigError::validation(format!(
                "{field}: must specify either http or cmd"
            )));
        }
        (Some(http), true) => {
            if !http.starts_with('/') && !is_loopback_http_url(http) {
                return Err(ConfigError::validation(format!(
                    "{field}.http {http:?} must be a relative path (/...) or loopback URL (127.0.0.1/localhost/[::1])"
                )));
            }
        }
        (None, false) => {}
    }
    if let Some(t) = ready.timeout_seconds
        && t == 0
    {
        return Err(ConfigError::validation(format!(
            "{field}.timeout_seconds must be greater than 0"
        )));
    }
    Ok(())
}

fn validate_workload(
    name: &str,
    w: &ProjectWorkload,
    services: &BTreeMap<String, ProjectService>,
) -> Result<(), ConfigError> {
    let prefix = format!("workloads.{name}");
    if w.cmd.first().is_none_or(|a| a.trim().is_empty()) {
        return Err(ConfigError::validation(format!(
            "{prefix}.cmd must have a non-empty executable"
        )));
    }
    if let Some(cwd) = &w.cwd {
        validate_guest_dir(&format!("{prefix}.cwd"), cwd)?;
    }
    validate_env_map(&format!("{prefix}.env"), &w.env)?;
    for dep in &w.needs {
        if !services.contains_key(dep) {
            return Err(ConfigError::validation(format!(
                "{prefix}.needs: references unknown service {dep:?}"
            )));
        }
    }
    if let Some(mem) = w.memory_mib
        && mem == 0
    {
        return Err(ConfigError::validation(format!(
            "{prefix}.memory_mib must be greater than 0"
        )));
    }
    if let Some(shards) = w.shards {
        if shards == 0 || shards > 64 {
            return Err(ConfigError::validation(format!(
                "{prefix}.shards must be between 1 and 64"
            )));
        }
        if shards > 1 && w.locality == WorkloadWhere::Inplace {
            return Err(ConfigError::validation(format!(
                "{prefix}.shards > 1 is not allowed when where = \"inplace\""
            )));
        }
    }
    if let Some(t) = w.timeout_seconds
        && (t == 0 || t > 86_400)
    {
        return Err(ConfigError::validation(format!(
            "{prefix}.timeout_seconds must be between 1 and 86400"
        )));
    }
    for (idx, artifact) in w.artifacts.iter().enumerate() {
        validate_relative_artifact(&format!("{prefix}.artifacts[{idx}]"), artifact)?;
    }
    Ok(())
}

fn is_loopback_http_url(raw: &str) -> bool {
    if raw.chars().any(char::is_control) {
        return false;
    }
    let Some(rest) = raw
        .get(..7)
        .filter(|p| p.eq_ignore_ascii_case("http://"))
        .map(|_| &raw[7..])
        .or_else(|| {
            raw.get(..8)
                .filter(|p| p.eq_ignore_ascii_case("https://"))
                .map(|_| &raw[8..])
        })
    else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((inside, tail)) = after_open.split_once(']') else {
            return false;
        };
        let port = match tail {
            "" => None,
            t => match t.strip_prefix(':') {
                Some(p) if !p.is_empty() => Some(p),
                _ => return false,
            },
        };
        (format!("[{inside}]"), port)
    } else if let Some((h, p)) = authority.split_once(':') {
        if p.is_empty() || p.contains(':') {
            return false;
        }
        (h.to_owned(), Some(p))
    } else {
        (authority.to_owned(), None)
    };
    if let Some(p) = port
        && p.parse::<u16>().ok().filter(|&n| n > 0).is_none()
    {
        return false;
    }
    matches!(
        host.to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "[::1]"
    )
}

fn validate_requires(req: &ProjectRequires) -> Result<(), ConfigError> {
    for (idx, dest) in req.destinations.iter().enumerate() {
        if dest.chars().any(char::is_control)
            || dest.contains(char::is_whitespace)
            || dest.contains('*')
            || dest.contains('@')
        {
            return Err(ConfigError::validation(format!(
                "requires.destinations[{idx}] {dest:?} must be a hostname/destination without control chars, whitespace, wildcards, or credentials"
            )));
        }
    }
    for (idx, secret) in req.secrets.iter().enumerate() {
        let valid = !secret.is_empty()
            && !secret.chars().any(char::is_control)
            && !secret.contains('=')
            && !secret.contains(char::is_whitespace)
            && !secret.contains('*')
            && secret
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            && secret
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_');
        if !valid || looks_like_secret_value(secret) {
            return Err(ConfigError::validation(format!(
                "requires.secrets[{idx}] {secret:?} must be a logical secret name, never a secret value"
            )));
        }
    }
    if let Some(ProjectVpnRequirement::Profile(p)) = &req.vpn
        && (p.is_empty()
            || p.chars().any(char::is_control)
            || p.contains(char::is_whitespace)
            || p.contains('*'))
    {
        return Err(ConfigError::validation(format!(
            "requires.vpn profile {p:?} must be a valid profile name"
        )));
    }
    for (label, list) in [
        ("requires.network", &req.network),
        ("requires.providers", &req.providers),
        ("requires.bundles", &req.bundles),
    ] {
        for (idx, item) in list.iter().enumerate() {
            if item.chars().any(char::is_control)
                || item.contains(char::is_whitespace)
                || item.contains('*')
            {
                return Err(ConfigError::validation(format!(
                    "{label}[{idx}] {item:?} must not contain control characters, whitespace, or wildcards"
                )));
            }
        }
    }
    Ok(())
}

/// Computes a deterministic topological order of `services` using Kahn's algorithm, rejecting
/// any dependency cycle.
pub fn topological_service_order(
    services: &BTreeMap<String, ProjectService>,
) -> Result<Vec<String>, ConfigError> {
    let mut indegree: BTreeMap<&str, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for name in services.keys() {
        indegree.insert(name.as_str(), 0);
        dependents.insert(name.as_str(), Vec::new());
    }
    for (name, svc) in services {
        let mut seen = BTreeSet::new();
        for dep in &svc.needs {
            if !services.contains_key(dep) {
                return Err(ConfigError::validation(format!(
                    "services.{name}.needs: references unknown service {dep:?}"
                )));
            }
            if seen.insert(dep.as_str()) {
                if let Some(d) = indegree.get_mut(name.as_str()) {
                    *d += 1;
                }
                if let Some(list) = dependents.get_mut(dep.as_str()) {
                    list.push(name.as_str());
                }
            }
        }
    }

    let mut ready: BTreeSet<&str> = indegree
        .iter()
        .filter_map(|(&name, &deg)| (deg == 0).then_some(name))
        .collect();
    let mut order = Vec::with_capacity(services.len());
    while let Some(u) = ready.pop_first() {
        order.push(u.to_owned());
        if let Some(children) = dependents.get(u) {
            for &v in children {
                if let Some(deg) = indegree.get_mut(v) {
                    *deg -= 1;
                    if *deg == 0 {
                        ready.insert(v);
                    }
                }
            }
        }
    }
    if order.len() != services.len() {
        let cycle: Vec<&str> = indegree
            .into_iter()
            .filter_map(|(name, deg)| (deg > 0).then_some(name))
            .collect();
        return Err(ConfigError::validation(format!(
            "services dependency cycle involving: {}",
            cycle.join(", ")
        )));
    }
    Ok(order)
}

fn validate_ident(field: &str, name: &str) -> Result<(), ConfigError> {
    let bytes = name.as_bytes();
    let ok = (1..=63).contains(&bytes.len())
        && bytes
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_');
    if !ok {
        return Err(ConfigError::validation(format!(
            "{field}: invalid name {name:?} (must match ^[a-z0-9][a-z0-9_-]{{0,62}}$)"
        )));
    }
    Ok(())
}

fn validate_env_map(field: &str, env: &BTreeMap<String, String>) -> Result<(), ConfigError> {
    for (key, value) in env {
        let valid_key = !key.is_empty()
            && key
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if !valid_key {
            return Err(ConfigError::validation(format!(
                "{field}.{key}: invalid environment variable name"
            )));
        }
        let upper = key.to_ascii_uppercase();
        if SECRET_ENV_EXACT.contains(&upper.as_str())
            || SECRET_ENV_SUFFIXES.iter().any(|s| upper.ends_with(s))
            || looks_like_secret_value(value)
        {
            return Err(ConfigError::validation(format!(
                "{field}.{key}: inline secrets are forbidden in committed project manifests; declare logical secret names in [requires].secrets instead"
            )));
        }
        if has_host_path_traversal(value) {
            return Err(ConfigError::validation(format!(
                "{field}.{key}: host path traversal or host home paths are forbidden in project env values"
            )));
        }
    }
    Ok(())
}

fn looks_like_secret_value(value: &str) -> bool {
    let trimmed = value.trim();
    SECRET_VALUE_PREFIXES
        .iter()
        .any(|prefix| trimmed.starts_with(prefix))
}

fn has_host_path_traversal(value: &str) -> bool {
    if value.contains('\0') {
        return true;
    }
    let trimmed = value.trim();
    if trimmed == "~"
        || trimmed.starts_with("~/")
        || trimmed.starts_with("/Users/")
        || trimmed.starts_with("/home/")
        || trimmed.starts_with("/root/")
        || trimmed.starts_with("/etc/shadow")
        || trimmed.starts_with("/etc/passwd")
    {
        return true;
    }
    trimmed.split(['/', '\\']).any(|seg| seg == "..")
}

fn validate_guest_dir(field: &str, dir: &str) -> Result<(), ConfigError> {
    if dir.trim().is_empty() || has_host_path_traversal(dir) {
        return Err(ConfigError::validation(format!(
            "{field} {dir:?}: invalid directory (must not contain path traversal or host home paths)"
        )));
    }
    Ok(())
}

fn validate_relative_artifact(field: &str, artifact: &str) -> Result<(), ConfigError> {
    if artifact.is_empty()
        || artifact.contains('\0')
        || artifact.starts_with('/')
        || artifact.starts_with('\\')
        || artifact.starts_with('~')
        || (artifact.len() >= 2 && artifact.as_bytes()[1] == b':')
        || artifact.split(['/', '\\']).any(|seg| seg == "..")
    {
        return Err(ConfigError::validation(format!(
            "{field} {artifact:?}: artifact path must be a relative path without '..' traversal"
        )));
    }
    Ok(())
}

/// Deterministic POSIX-like command string word splitter (handles single quotes, double quotes,
/// and backslash escapes without invoking a shell).
pub fn split_command_words(input: &str) -> Result<Vec<String>, String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_word = false;
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            c if c.is_whitespace() => {
                if in_word {
                    words.push(std::mem::take(&mut current));
                    in_word = false;
                }
            }
            '\'' => {
                in_word = true;
                let mut closed = false;
                for c in chars.by_ref() {
                    if c == '\'' {
                        closed = true;
                        break;
                    }
                    current.push(c);
                }
                if !closed {
                    return Err("unterminated single quote in command string".into());
                }
            }
            '"' => {
                in_word = true;
                let mut closed = false;
                while let Some(c) = chars.next() {
                    if c == '"' {
                        closed = true;
                        break;
                    }
                    if c == '\\'
                        && let Some(&next) = chars.peek()
                        && matches!(next, '"' | '\\' | '$' | '`')
                    {
                        current.push(next);
                        chars.next();
                        continue;
                    }
                    current.push(c);
                }
                if !closed {
                    return Err("unterminated double quote in command string".into());
                }
            }
            '\\' => {
                in_word = true;
                match chars.next() {
                    Some(next) => current.push(next),
                    None => return Err("trailing backslash in command string".into()),
                }
            }
            other => {
                in_word = true;
                current.push(other);
            }
        }
    }
    if in_word {
        words.push(current);
    }
    Ok(words)
}
