//! Strict TOML decoding and unknown-key checking for [`crate::project::ProjectManifest`].

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::ConfigError;

use super::validate::split_command_words;
use super::{
    PROJECT_SECTIONS, ProjectManifest, ProjectRequires, ProjectService, ProjectVpnRequirement,
    ProjectWorkload, ProjectWorkspace, ServiceReady, ServiceRestart, WorkloadWhere, parse_bindings,
};

const WORKSPACE_KEYS: &[&str] = &[
    "name",
    "image",
    "base",
    "provider",
    "cpu",
    "memory_mib",
    "workdir",
    "toolchains",
    "setup",
    "env",
];

const SERVICE_KEYS: &[&str] = &[
    "uses",
    "cmd",
    "run",
    "cwd",
    "env",
    "port",
    "ports",
    "ready",
    "needs",
    "memory_ceiling_mib",
    "restart",
];

const READY_KEYS: &[&str] = &["http", "cmd", "timeout_seconds"];

const WORKLOAD_KEYS: &[&str] = &[
    "cmd",
    "run",
    "cwd",
    "env",
    "where",
    "needs",
    "memory_mib",
    "shards",
    "timeout_seconds",
    "artifacts",
];

const REQUIRES_KEYS: &[&str] = &[
    "destinations",
    "secrets",
    "vpn",
    "network",
    "providers",
    "bundles",
];

pub(super) fn parse_table(
    path: &Path,
    table: &toml::map::Map<String, toml::Value>,
) -> Result<ProjectManifest, ConfigError> {
    check_known_keys(path, "", table, PROJECT_SECTIONS)?;
    let context = opt_string(path, "context", table, "context")?;
    let workspace = match table.get("workspace") {
        Some(v) => parse_workspace(path, v)?,
        None => ProjectWorkspace::default(),
    };
    let services = match table.get("services") {
        Some(v) => parse_services(path, v)?,
        None => BTreeMap::new(),
    };
    let workloads = match table.get("workloads") {
        Some(v) => parse_workloads(path, v)?,
        None => BTreeMap::new(),
    };
    let bindings = match table.get("bindings") {
        Some(v) => parse_bindings(path, v)?,
        None => BTreeMap::new(),
    };
    let requires = match table.get("requires") {
        Some(v) => parse_requires(path, v)?,
        None => ProjectRequires::default(),
    };
    Ok(ProjectManifest {
        root: None,
        context,
        workspace,
        services,
        workloads,
        bindings,
        requires,
    })
}

pub(super) fn check_known_keys(
    path: &Path,
    prefix: &str,
    table: &toml::map::Map<String, toml::Value>,
    allowed: &[&str],
) -> Result<(), ConfigError> {
    for key in table.keys() {
        if !allowed.contains(&key.as_str()) {
            let dotted = if prefix.is_empty() {
                key.clone()
            } else {
                format!("{prefix}.{key}")
            };
            return Err(ConfigError::unknown_key(format!(
                "{}: unknown project manifest key {dotted}; known keys: {}",
                path.display(),
                allowed.join(", ")
            )));
        }
    }
    Ok(())
}

pub(super) fn as_table<'a>(
    path: &Path,
    section: &str,
    value: &'a toml::Value,
) -> Result<&'a toml::map::Map<String, toml::Value>, ConfigError> {
    value.as_table().ok_or_else(|| {
        ConfigError::validation(format!("{}: {section} must be a table", path.display()))
    })
}

pub(super) fn opt_string(
    path: &Path,
    field: &str,
    table: &toml::map::Map<String, toml::Value>,
    key: &str,
) -> Result<Option<String>, ConfigError> {
    let Some(val) = table.get(key) else {
        return Ok(None);
    };
    let s = val.as_str().ok_or_else(|| {
        ConfigError::validation(format!("{}: {field} must be a string", path.display()))
    })?;
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err(ConfigError::validation(format!(
            "{}: {field} must not be empty",
            path.display()
        )));
    }
    Ok(Some(trimmed.to_owned()))
}

pub(super) fn opt_u64(
    path: &Path,
    field: &str,
    table: &toml::map::Map<String, toml::Value>,
    key: &str,
) -> Result<Option<u64>, ConfigError> {
    let Some(val) = table.get(key) else {
        return Ok(None);
    };
    let n = val.as_integer().ok_or_else(|| {
        ConfigError::validation(format!("{}: {field} must be an integer", path.display()))
    })?;
    u64::try_from(n).map(Some).map_err(|_| {
        ConfigError::validation(format!(
            "{}: {field} must be a non-negative integer",
            path.display()
        ))
    })
}

fn opt_u32(
    path: &Path,
    field: &str,
    table: &toml::map::Map<String, toml::Value>,
    key: &str,
) -> Result<Option<u32>, ConfigError> {
    let Some(n) = opt_u64(path, field, table, key)? else {
        return Ok(None);
    };
    u32::try_from(n).map(Some).map_err(|_| {
        ConfigError::validation(format!("{}: {field} is out of range", path.display()))
    })
}

fn parse_cmd_or_run(
    path: &Path,
    prefix: &str,
    tbl: &toml::map::Map<String, toml::Value>,
    required: bool,
) -> Result<Vec<String>, ConfigError> {
    if tbl.contains_key("cmd") && tbl.contains_key("run") {
        return Err(ConfigError::validation(format!(
            "{}: {prefix} cannot set both cmd and run",
            path.display()
        )));
    }
    if let Some(c) = tbl.get("cmd") {
        parse_cmd_value(path, &format!("{prefix}.cmd"), c)
    } else if let Some(r) = tbl.get("run") {
        parse_cmd_value(path, &format!("{prefix}.run"), r)
    } else if required {
        Err(ConfigError::validation(format!(
            "{}: {prefix} must specify cmd (or run)",
            path.display()
        )))
    } else {
        Ok(Vec::new())
    }
}

fn string_list(
    path: &Path,
    field: &str,
    table: &toml::map::Map<String, toml::Value>,
    key: &str,
) -> Result<Vec<String>, ConfigError> {
    let Some(val) = table.get(key) else {
        return Ok(Vec::new());
    };
    let arr = val.as_array().ok_or_else(|| {
        ConfigError::validation(format!(
            "{}: {field} must be an array of strings",
            path.display()
        ))
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let s = item.as_str().ok_or_else(|| {
            ConfigError::validation(format!(
                "{}: {field}[{idx}] must be a string",
                path.display()
            ))
        })?;
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err(ConfigError::validation(format!(
                "{}: {field}[{idx}] must not be empty",
                path.display()
            )));
        }
        out.push(trimmed.to_owned());
    }
    Ok(out)
}

fn env_map(
    path: &Path,
    field: &str,
    table: &toml::map::Map<String, toml::Value>,
    key: &str,
) -> Result<BTreeMap<String, String>, ConfigError> {
    let Some(val) = table.get(key) else {
        return Ok(BTreeMap::new());
    };
    let env_tbl = as_table(path, field, val)?;
    let mut out = BTreeMap::new();
    for (k, v) in env_tbl {
        let s = v.as_str().ok_or_else(|| {
            ConfigError::validation(format!(
                "{}: {field}.{k} must be a literal string",
                path.display()
            ))
        })?;
        out.insert(k.clone(), s.to_owned());
    }
    Ok(out)
}

fn parse_cmd_value(
    path: &Path,
    field: &str,
    val: &toml::Value,
) -> Result<Vec<String>, ConfigError> {
    if let Some(s) = val.as_str() {
        let words = split_command_words(s)
            .map_err(|e| ConfigError::validation(format!("{}: {field}: {e}", path.display())))?;
        if words.is_empty() {
            return Err(ConfigError::validation(format!(
                "{}: {field} must not be empty",
                path.display()
            )));
        }
        return Ok(words);
    }
    if let Some(arr) = val.as_array() {
        if arr.is_empty() {
            return Err(ConfigError::validation(format!(
                "{}: {field} must not be empty",
                path.display()
            )));
        }
        let mut out = Vec::with_capacity(arr.len());
        for (idx, item) in arr.iter().enumerate() {
            let s = item.as_str().ok_or_else(|| {
                ConfigError::validation(format!(
                    "{}: {field}[{idx}] must be a string",
                    path.display()
                ))
            })?;
            if idx == 0 && s.trim().is_empty() {
                return Err(ConfigError::validation(format!(
                    "{}: {field}[0] executable must not be empty",
                    path.display()
                )));
            }
            out.push(s.to_owned());
        }
        return Ok(out);
    }
    Err(ConfigError::validation(format!(
        "{}: {field} must be a command string or argv string array",
        path.display()
    )))
}

fn parse_setup(
    path: &Path,
    table: &toml::map::Map<String, toml::Value>,
) -> Result<Vec<Vec<String>>, ConfigError> {
    let Some(val) = table.get("setup") else {
        return Ok(Vec::new());
    };
    if val.is_str() {
        let argv = parse_cmd_value(path, "workspace.setup", val)?;
        return Ok(vec![argv]);
    }
    if let Some(arr) = val.as_array() {
        let mut steps = Vec::with_capacity(arr.len());
        for (idx, item) in arr.iter().enumerate() {
            let step = parse_cmd_value(path, &format!("workspace.setup[{idx}]"), item)?;
            steps.push(step);
        }
        return Ok(steps);
    }
    Err(ConfigError::validation(format!(
        "{}: workspace.setup must be a command string or array of commands",
        path.display()
    )))
}

fn parse_workspace(path: &Path, val: &toml::Value) -> Result<ProjectWorkspace, ConfigError> {
    let tbl = as_table(path, "workspace", val)?;
    check_known_keys(path, "workspace", tbl, WORKSPACE_KEYS)?;
    Ok(ProjectWorkspace {
        name: opt_string(path, "workspace.name", tbl, "name")?,
        image: opt_string(path, "workspace.image", tbl, "image")?,
        base: opt_string(path, "workspace.base", tbl, "base")?,
        provider: opt_string(path, "workspace.provider", tbl, "provider")?,
        cpu: opt_u32(path, "workspace.cpu", tbl, "cpu")?,
        memory_mib: opt_u64(path, "workspace.memory_mib", tbl, "memory_mib")?,
        workdir: opt_string(path, "workspace.workdir", tbl, "workdir")?,
        toolchains: string_list(path, "workspace.toolchains", tbl, "toolchains")?,
        setup: parse_setup(path, tbl)?,
        env: env_map(path, "workspace.env", tbl, "env")?,
    })
}

fn parse_services(
    path: &Path,
    val: &toml::Value,
) -> Result<BTreeMap<String, ProjectService>, ConfigError> {
    let tbl = as_table(path, "services", val)?;
    let mut out = BTreeMap::new();
    for (name, svc_val) in tbl {
        let prefix = format!("services.{name}");
        let svc_tbl = as_table(path, &prefix, svc_val)?;
        check_known_keys(path, &prefix, svc_tbl, SERVICE_KEYS)?;

        let cmd = parse_cmd_or_run(path, &prefix, svc_tbl, false)?;

        if svc_tbl.contains_key("port") && svc_tbl.contains_key("ports") {
            return Err(ConfigError::validation(format!(
                "{}: {prefix} cannot set both port and ports",
                path.display()
            )));
        }
        let ports = parse_ports(path, &prefix, svc_tbl)?;
        let ready = match svc_tbl.get("ready") {
            Some(r) => Some(parse_ready(path, &format!("{prefix}.ready"), r)?),
            None => None,
        };
        let restart = match opt_string(path, &format!("{prefix}.restart"), svc_tbl, "restart")? {
            None => None,
            Some(s) => Some(match s.as_str() {
                "no" | "never" => ServiceRestart::No,
                "on-failure" => ServiceRestart::OnFailure,
                "always" => ServiceRestart::Always,
                other => {
                    return Err(ConfigError::validation(format!(
                        "{}: {prefix}.restart {other:?} must be no, on-failure, or always",
                        path.display()
                    )));
                }
            }),
        };

        out.insert(
            name.clone(),
            ProjectService {
                uses: opt_string(path, &format!("{prefix}.uses"), svc_tbl, "uses")?,
                cmd,
                cwd: opt_string(path, &format!("{prefix}.cwd"), svc_tbl, "cwd")?,
                env: env_map(path, &format!("{prefix}.env"), svc_tbl, "env")?,
                ports,
                ready,
                needs: string_list(path, &format!("{prefix}.needs"), svc_tbl, "needs")?,
                memory_ceiling_mib: opt_u64(
                    path,
                    &format!("{prefix}.memory_ceiling_mib"),
                    svc_tbl,
                    "memory_ceiling_mib",
                )?,
                restart,
            },
        );
    }
    Ok(out)
}

fn parse_ports(
    path: &Path,
    prefix: &str,
    tbl: &toml::map::Map<String, toml::Value>,
) -> Result<Vec<u16>, ConfigError> {
    if let Some(p) = tbl.get("port") {
        let port = parse_one_port(path, &format!("{prefix}.port"), p)?;
        return Ok(vec![port]);
    }
    let Some(list) = tbl.get("ports") else {
        return Ok(Vec::new());
    };
    let arr = list.as_array().ok_or_else(|| {
        ConfigError::validation(format!(
            "{}: {prefix}.ports must be an array of integers",
            path.display()
        ))
    })?;
    let mut ports = Vec::with_capacity(arr.len());
    let mut seen = BTreeSet::new();
    for (idx, item) in arr.iter().enumerate() {
        let port = parse_one_port(path, &format!("{prefix}.ports[{idx}]"), item)?;
        if seen.insert(port) {
            ports.push(port);
        }
    }
    Ok(ports)
}

pub(super) fn parse_one_port(
    path: &Path,
    field: &str,
    val: &toml::Value,
) -> Result<u16, ConfigError> {
    let n = val.as_integer().ok_or_else(|| {
        ConfigError::validation(format!("{}: {field} must be an integer", path.display()))
    })?;
    let port = u16::try_from(n).map_err(|_| {
        ConfigError::validation(format!(
            "{}: {field} must be between 1 and 65535",
            path.display()
        ))
    })?;
    if port == 0 {
        return Err(ConfigError::validation(format!(
            "{}: {field} must be between 1 and 65535",
            path.display()
        )));
    }
    Ok(port)
}

fn parse_ready(path: &Path, field: &str, val: &toml::Value) -> Result<ServiceReady, ConfigError> {
    if let Some(s) = val.as_str() {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err(ConfigError::validation(format!(
                "{}: {field} must not be empty",
                path.display()
            )));
        }
        if trimmed.starts_with('/')
            || trimmed.starts_with("http://")
            || trimmed.starts_with("https://")
        {
            return Ok(ServiceReady {
                http: Some(trimmed.to_owned()),
                cmd: Vec::new(),
                timeout_seconds: None,
            });
        }
        let cmd = parse_cmd_value(path, field, val)?;
        return Ok(ServiceReady {
            http: None,
            cmd,
            timeout_seconds: None,
        });
    }
    if val.is_array() {
        let cmd = parse_cmd_value(path, field, val)?;
        return Ok(ServiceReady {
            http: None,
            cmd,
            timeout_seconds: None,
        });
    }
    let tbl = as_table(path, field, val)?;
    check_known_keys(path, field, tbl, READY_KEYS)?;
    let http = opt_string(path, &format!("{field}.http"), tbl, "http")?;
    let cmd = match tbl.get("cmd") {
        Some(c) => parse_cmd_value(path, &format!("{field}.cmd"), c)?,
        None => Vec::new(),
    };
    let timeout_seconds = opt_u32(
        path,
        &format!("{field}.timeout_seconds"),
        tbl,
        "timeout_seconds",
    )?;
    Ok(ServiceReady {
        http,
        cmd,
        timeout_seconds,
    })
}

fn parse_workloads(
    path: &Path,
    val: &toml::Value,
) -> Result<BTreeMap<String, ProjectWorkload>, ConfigError> {
    let tbl = as_table(path, "workloads", val)?;
    let mut out = BTreeMap::new();
    for (name, w_val) in tbl {
        let prefix = format!("workloads.{name}");
        let w_tbl = as_table(path, &prefix, w_val)?;
        check_known_keys(path, &prefix, w_tbl, WORKLOAD_KEYS)?;

        let cmd = parse_cmd_or_run(path, &prefix, w_tbl, true)?;
        let locality = match opt_string(path, &format!("{prefix}.where"), w_tbl, "where")? {
            None => WorkloadWhere::Inplace,
            Some(s) => match s.as_str() {
                "inplace" | "local" => WorkloadWhere::Inplace,
                "auto" => WorkloadWhere::Auto,
                "remote" => WorkloadWhere::Remote,
                other => {
                    return Err(ConfigError::validation(format!(
                        "{}: {prefix}.where {other:?} must be inplace, auto, or remote",
                        path.display()
                    )));
                }
            },
        };
        out.insert(
            name.clone(),
            ProjectWorkload {
                cmd,
                cwd: opt_string(path, &format!("{prefix}.cwd"), w_tbl, "cwd")?,
                env: env_map(path, &format!("{prefix}.env"), w_tbl, "env")?,
                locality,
                needs: string_list(path, &format!("{prefix}.needs"), w_tbl, "needs")?,
                memory_mib: opt_u64(path, &format!("{prefix}.memory_mib"), w_tbl, "memory_mib")?,
                shards: opt_u32(path, &format!("{prefix}.shards"), w_tbl, "shards")?,
                timeout_seconds: opt_u32(
                    path,
                    &format!("{prefix}.timeout_seconds"),
                    w_tbl,
                    "timeout_seconds",
                )?,
                artifacts: string_list(path, &format!("{prefix}.artifacts"), w_tbl, "artifacts")?,
            },
        );
    }
    Ok(out)
}

fn parse_requires(path: &Path, val: &toml::Value) -> Result<ProjectRequires, ConfigError> {
    let tbl = as_table(path, "requires", val)?;
    check_known_keys(path, "requires", tbl, REQUIRES_KEYS)?;
    let vpn = match tbl.get("vpn") {
        None => None,
        Some(v) => {
            if let Some(b) = v.as_bool() {
                b.then_some(ProjectVpnRequirement::Enabled(true))
            } else if let Some(s) = v.as_str() {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    return Err(ConfigError::validation(format!(
                        "{}: requires.vpn profile name must not be empty",
                        path.display()
                    )));
                }
                Some(ProjectVpnRequirement::Profile(trimmed.to_owned()))
            } else {
                return Err(ConfigError::validation(format!(
                    "{}: requires.vpn must be a boolean or profile name string",
                    path.display()
                )));
            }
        }
    };
    let req = ProjectRequires {
        destinations: string_list(path, "requires.destinations", tbl, "destinations")?,
        secrets: string_list(path, "requires.secrets", tbl, "secrets")?,
        vpn,
        network: string_list(path, "requires.network", tbl, "network")?,
        providers: string_list(path, "requires.providers", tbl, "providers")?,
        bundles: string_list(path, "requires.bundles", tbl, "bundles")?,
    };
    Ok(req.normalized())
}
