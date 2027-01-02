//! Apple memory resizer (`machine.resize.v1`) and host guest-profile assembly, wired in
//! the composition root so `forge-family-machines` touches neither the host filesystem nor
//! provider-specific CLI commands.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::Value;
use sw_compute::{Clock, InstanceId, ProcessRequest, ProcessRunner};
use sw_family_machines::{GuestProfile, MemoryResizer, ProvisionFlow};
use sw_kernel::{Code, EffectError, EffectFuture, Reason};

const RESIZE_FAILED: Reason = Reason::new("SW_MACHINE_MEMORY_CAP_FAILED");
const RESERVED_NAME: Reason = Reason::new("SW_MACHINE_RESERVED");
const CONTAINER_BIN: &str = "/usr/local/bin/container";
const DEFAULT_CONFIG_YAML: &str = include_str!("../../../clients/assets/default-config.yaml");
const MAX_GIT_INCLUDE_DEPTH: u8 = 4;

fn parse_git_config_value(raw: &str) -> String {
    let mut out = String::new();
    let mut in_quotes = false;
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '\\' if in_quotes => match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('b') => out.push('\x08'),
                Some(other) => out.push(other),
                None => break,
            },
            '#' | ';' if !in_quotes => break,
            _ => out.push(ch),
        }
    }
    if in_quotes {
        out
    } else {
        out.trim().to_owned()
    }
}

fn read_git_config_file(
    path: &Path,
    home: &Path,
    depth: u8,
    name: &mut Option<String>,
    email: &mut Option<String>,
) {
    if depth >= MAX_GIT_INCLUDE_DEPTH {
        return;
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if !meta.file_type().is_file() || meta.len() > 65_536 {
        return;
    }
    let Ok(file) = std::fs::File::open(path) else {
        return;
    };
    let mut text = String::new();
    if std::io::Read::read_to_string(&mut std::io::Read::take(file, 65_536), &mut text).is_err() {
        return;
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        Other,
        User,
        Include,
    }
    let mut section = Section::Other;
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with(['#', ';']) {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix('[') {
            if let Some((header, _)) = rest.split_once(']') {
                let header = header.trim();
                section = if header.eq_ignore_ascii_case("user") {
                    Section::User
                } else if header.eq_ignore_ascii_case("include") {
                    Section::Include
                } else {
                    Section::Other
                };
            }
            continue;
        }
        let Some((key, raw_value)) = trimmed.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = parse_git_config_value(raw_value);
        if value.is_empty() {
            continue;
        }
        match section {
            Section::User if key.eq_ignore_ascii_case("name") => *name = Some(value),
            Section::User if key.eq_ignore_ascii_case("email") => *email = Some(value),
            Section::Include if key.eq_ignore_ascii_case("path") => {
                let included = if let Some(rest) = value.strip_prefix("~/") {
                    home.join(rest)
                } else {
                    let candidate = PathBuf::from(&value);
                    if candidate.is_absolute() {
                        candidate
                    } else {
                        path.parent().unwrap_or(home).join(candidate)
                    }
                };
                read_git_config_file(&included, home, depth + 1, name, email);
            }
            _ => {}
        }
    }
}

fn read_host_git_identity(home: &Path) -> (Option<String>, Option<String>) {
    let mut name = None;
    let mut email = None;
    for candidate in [home.join(".config/git/config"), home.join(".gitconfig")] {
        read_git_config_file(&candidate, home, 0, &mut name, &mut email);
    }
    (name, email)
}

fn extract_mcp_version(path: &Path, text: &str) -> Option<String> {
    let doc = sw_config::format::parse_document(path, text).ok()?;
    doc.get("toolchain")
        .and_then(|t| t.get("chrome_devtools_mcp"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
}

fn chrome_devtools_mcp_version(config_path: &Path) -> Option<String> {
    if let Ok(text) = std::fs::read_to_string(config_path)
        && let Some(version) = extract_mcp_version(config_path, &text)
    {
        return Some(version);
    }
    extract_mcp_version(Path::new("default-config.yaml"), DEFAULT_CONFIG_YAML)
}

fn populate_host_provision_env(
    provision_env: &mut BTreeMap<String, String>,
    home: &Path,
    config_path: &Path,
    env_get: impl Fn(&str) -> Option<String>,
) {
    let (host_name, host_email) = read_host_git_identity(home);
    let non_empty_env = |key| {
        env_get(key)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    };
    if let Some(name) = non_empty_env("SOMEWHERE_GIT_NAME").or(host_name) {
        provision_env.insert("SOMEWHERE_GIT_NAME".into(), name);
    }
    if let Some(email) = non_empty_env("SOMEWHERE_GIT_EMAIL").or(host_email) {
        provision_env.insert("SOMEWHERE_GIT_EMAIL".into(), email);
    }
    if let Some(version) = non_empty_env("SOMEWHERE_CHROME_DEVTOOLS_MCP_VERSION")
        .or_else(|| chrome_devtools_mcp_version(config_path))
    {
        provision_env.insert("SOMEWHERE_CHROME_DEVTOOLS_MCP_VERSION".into(), version);
    }
}

/// Builds the shipped Firecracker factory wired with `sw_store::durable::replace` for
/// atomic `metadata_path` persistence.
pub(crate) fn firecracker_factory()
-> Result<sw_compute::Factory, sw_provider_firecracker::FactoryError> {
    sw_provider_firecracker::factory_with_persist(Arc::new(|path, bytes| {
        sw_store::durable::replace(path, bytes).map_err(|e| e.to_string())
    }))
}

/// Injects default host user, seed paths, reserved `base`, and fallback OCI image on shipped
/// Apple provider instances when not explicitly configured.
pub(crate) fn inject_apple_defaults(
    apple: bool,
    spec: &sw_config::InstanceSpec,
    home: &Path,
    configuration: &mut Value,
) {
    if apple
        && spec.kind == sw_provider_apple::KIND
        && let Some(members) = configuration.as_object_mut()
    {
        if let Ok(user) = std::env::var("USER").or_else(|_| std::env::var("LOGNAME")) {
            members
                .entry("user")
                .or_insert_with(|| serde_json::json!(user));
        }
        let seeds = home.join(".local/share/somewhere/apple-seeds");
        members
            .entry("home")
            .or_insert_with(|| serde_json::json!(home));
        members
            .entry("seeds_dir")
            .or_insert_with(|| serde_json::json!(seeds));
        members
            .entry("reserved")
            .or_insert_with(|| serde_json::json!(["base"]));
        members
            .entry("image")
            .or_insert_with(|| serde_json::json!("ubuntu:24.04"));
    }
}

/// Injects Firecracker's durable metadata sidecar path after `configured` digest computation so
/// capture-restore metadata survives provider reopens without altering placement digests.
pub(crate) fn inject_fc_meta(
    firecracker: bool,
    spec: &sw_config::InstanceSpec,
    state_dir: &Path,
    configuration: &mut Value,
) {
    if firecracker
        && spec.kind == sw_provider_firecracker::KIND
        && let Some(members) = configuration.as_object_mut()
    {
        members.entry("metadata_path").or_insert_with(|| {
            serde_json::json!(
                state_dir
                    .join(format!("firecracker-metadata-{}.json", spec.id))
                    .display()
                    .to_string()
            )
        });
    }
}

/// Host memory-cap resizer for Apple container machines (`container machine set -n <name>
/// memory=<mib>M`).
#[derive(Debug, Clone)]
pub struct HostResizer {
    runner: Arc<dyn ProcessRunner>,
    reserved: BTreeSet<String>,
}

impl HostResizer {
    pub fn new(runner: Arc<dyn ProcessRunner>, reserved: BTreeSet<String>) -> Self {
        Self { runner, reserved }
    }
}

impl MemoryResizer for HostResizer {
    fn supports(&self, _instance: &InstanceId, kind: &str) -> bool {
        kind == "apple"
    }

    fn set_memory_mib<'a>(
        &'a self,
        _instance: &'a InstanceId,
        name: &'a str,
        memory_mib: u32,
    ) -> EffectFuture<'a, Result<(), EffectError>> {
        let name = name.to_owned();
        Box::pin(async move {
            if self.reserved.contains(&name) {
                return Err(EffectError {
                    code: Code::Failed,
                    reason: RESERVED_NAME,
                    message: format!("{name} is a reserved machine and cannot be resized"),
                    chain: Vec::new(),
                    retryable: false,
                });
            }
            let request = ProcessRequest {
                program: PathBuf::from(CONTAINER_BIN),
                args: vec![
                    "machine".into(),
                    "set".into(),
                    "-n".into(),
                    name.clone(),
                    format!("memory={memory_mib}M"),
                ],
                stdin: None,
                timeout: SignedDuration::from_secs(60),
                output_cap: 1 << 20,
            };
            let output = self.runner.run(request).await.map_err(|e| EffectError {
                code: Code::Failed,
                reason: RESIZE_FAILED,
                message: format!("cannot cap {name} at {memory_mib} MiB: {e}"),
                chain: Vec::new(),
                retryable: true,
            })?;
            if output.status != 0 {
                let stderr = String::from_utf8_lossy(&output.stderr);
                let detail = stderr.trim();
                return Err(EffectError {
                    code: Code::Failed,
                    reason: RESIZE_FAILED,
                    message: format!(
                        "cannot cap {name} at {memory_mib} MiB (exit {}): {detail}",
                        output.status
                    ),
                    chain: Vec::new(),
                    retryable: false,
                });
            }
            Ok(())
        })
    }
}

/// Builds a [`GuestProfile`] for a shipped Firecracker or Apple instance so its managed
/// provisioning stages run directly over its compute verbs (`Executor`, `Allocator`,
/// `Lifecycle`, `Captures`) without delegating to `sw host runtime lifecycle`.
#[cfg(test)]
pub(crate) fn guest_profile(
    kind: &str,
    configuration: &mut Value,
    home: &Path,
    config_path: &Path,
    runner: Arc<dyn ProcessRunner>,
    clock: Arc<dyn Clock>,
) -> Option<GuestProfile> {
    guest_profile_for_context(
        kind,
        configuration,
        home,
        config_path,
        None,
        None,
        None,
        None,
        None,
        runner,
        clock,
    )
}

/// Builds a [`GuestProfile`] scoped to the active context from `config` (used by `serve`).
pub(crate) fn guest_profile_for_config(
    kind: &str,
    configuration: &mut Value,
    home: &Path,
    config_path: &Path,
    config: &crate::config::Config,
    runner: Arc<dyn ProcessRunner>,
    clock: Arc<dyn Clock>,
) -> Option<GuestProfile> {
    let resolved = crate::contexts::active_context(config_path, config, None).ok();
    let context_name = resolved.as_ref().map(|r| r.name.as_str());
    let context_cfg = resolved.as_ref().and_then(|r| r.config.as_ref());
    let global_gitlab = (!config.gitlab.ssh_base_url.trim().is_empty())
        .then_some(config.gitlab.ssh_base_url.as_str());
    let global_gitlab_mirror =
        (!config.gitlab.mirror_url.trim().is_empty()).then_some(config.gitlab.mirror_url.as_str());
    let firecracker_host_address = (!config.firecracker.host_address.trim().is_empty())
        .then_some(config.firecracker.host_address.as_str());
    guest_profile_for_context(
        kind,
        configuration,
        home,
        config_path,
        context_name,
        context_cfg,
        global_gitlab,
        global_gitlab_mirror,
        firecracker_host_address,
        runner,
        clock,
    )
}

/// Builds a [`GuestProfile`] with explicit context overrides, refusing silent org-specific
/// defaults when running under a non-default / non-default context.
#[expect(
    clippy::too_many_arguments,
    reason = "composition helper threading host paths, context config, and dependencies"
)]
pub(crate) fn guest_profile_for_context(
    kind: &str,
    configuration: &mut Value,
    home: &Path,
    config_path: &Path,
    context_name: Option<&str>,
    context: Option<&sw_config::ContextConfig>,
    global_gitlab_ssh_base: Option<&str>,
    global_gitlab_mirror_url: Option<&str>,
    firecracker_host_address: Option<&str>,
    runner: Arc<dyn ProcessRunner>,
    clock: Arc<dyn Clock>,
) -> Option<GuestProfile> {
    let members = configuration.as_object_mut();
    let base_refresh_program = members
        .as_ref()
        .and_then(|m| m.get("forge"))
        .and_then(Value::as_str)
        .map(PathBuf::from)
        .map(|p| {
            if p.file_name()
                .is_some_and(|n| n == "somewhere" || n == "sw" || n == "forge")
                && let Some(dir) = p.parent()
            {
                let candidate = dir.join("sw-machined");
                if candidate.is_file() {
                    return candidate;
                }
            }
            p
        })
        .or_else(|| {
            let sibling = std::env::current_exe()
                .ok()
                .and_then(|p| Some(p.parent()?.join("sw-machined")))
                .filter(|candidate| candidate.is_file());
            sibling.or_else(|| {
                Some(home.join(".local/bin/sw-machined")).filter(|installed| installed.is_file())
            })
        });
    let cfg_override = members
        .and_then(|m| m.remove("config"))
        .and_then(|v| v.as_str().map(PathBuf::from))
        .unwrap_or_else(|| config_path.to_path_buf());
    let integrations = context.and_then(|c| c.integrations.as_ref());
    let configured_guest_user = integrations
        .and_then(|i| i.guest_user.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let default_user = || {
        configured_guest_user
            .clone()
            .unwrap_or_else(|| "dev".to_owned())
    };
    let (flow, guest_user, host_alias, base_image, seeds_dir) = match kind {
        k if k == sw_provider_firecracker::KIND => (
            ProvisionFlow::SingleScript,
            configuration
                .get("user")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(default_user),
            Some(
                firecracker_host_address
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("172.31.240.1")
                    .to_owned(),
            ),
            None,
            None,
        ),
        k if k == sw_provider_apple::KIND => {
            let user = configuration
                .get("user")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or_else(|| std::env::var("USER").ok())
                .unwrap_or_else(default_user);
            let image = configuration
                .get("image")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let seeds = configuration
                .get("seeds_dir")
                .and_then(Value::as_str)
                .map(PathBuf::from);
            (ProvisionFlow::PhasedSeed, user, None, image, seeds)
        }
        _ => return None,
    };
    let gitlab_ssh_base_url = context
        .and_then(|c| c.integrations.as_ref())
        .and_then(|i| i.gitlab_ssh_base_url.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.trim_end_matches('/').to_owned())
        .or_else(|| {
            global_gitlab_ssh_base
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.trim_end_matches('/').to_owned())
        })
        .or_else(|| {
            std::env::var("SOMEWHERE_GITLAB_SSH_BASE_URL")
                .ok()
                .filter(|s| !s.trim().is_empty())
        });
    let env_file = integrations
        .and_then(|i| i.env_file.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            if let Some(rest) = s.strip_prefix("~/") {
                home.join(rest)
            } else {
                PathBuf::from(s)
            }
        })
        .unwrap_or_else(|| {
            let ctx_name = context_name.unwrap_or("default");
            cfg_override
                .parent()
                .unwrap_or(Path::new("."))
                .join("contexts")
                .join(ctx_name)
                .join("secrets.env")
        });
    let url_domain = integrations
        .and_then(|i| i.url_domain.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let stamp = crate::stamp::version("swd", crate::activation::ACTIVATION);
    let sw_version = stamp["version"].as_str().unwrap_or("dev").to_owned();
    let sw_commit = stamp["commit"].as_str().unwrap_or("").to_owned();
    let mut provision_env = BTreeMap::new();
    if let Some(mirror_url) = global_gitlab_mirror_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        provision_env.insert("SOMEWHERE_GIT_MIRROR".into(), mirror_url.to_owned());
    }
    populate_host_provision_env(&mut provision_env, home, &cfg_override, |key| {
        std::env::var(key).ok()
    });
    Some(GuestProfile {
        flow,
        backend_label: kind.to_owned(),
        guest_user,
        home_dir: home.to_path_buf(),
        env_file,
        gitlab_ssh_base_url,
        host_alias,
        base_image,
        seeds_dir,
        sw_version,
        sw_commit,
        base_refresh_program,
        config_path: Some(cfg_override),
        process: Some(runner),
        clock,
        provision_env,
        url_domain,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn non_default_context_gets_zero_org_defaults_and_honors_integrations() {
        let clock: Arc<dyn Clock> = Arc::new(sw_compute::SystemClock);
        let runner: Arc<dyn ProcessRunner> = Arc::new(crate::process::Runner);
        let mut cfg_val = json!({"socket": "/run/fc.sock"});

        let unconfigured = guest_profile_for_context(
            sw_provider_firecracker::KIND,
            &mut cfg_val,
            Path::new("/home/me"),
            Path::new("/home/me/.config/somewhere/forge.yaml"),
            Some("personal"),
            None,
            None,
            None,
            None,
            runner.clone(),
            clock.clone(),
        )
        .expect("profile");
        assert_eq!(unconfigured.gitlab_ssh_base_url, None);
        assert_eq!(unconfigured.url_domain, None);
        assert_eq!(unconfigured.guest_user, "dev");
        assert_eq!(unconfigured.host_alias.as_deref(), Some("172.31.240.1"));
        assert_eq!(
            unconfigured.env_file,
            PathBuf::from("/home/me/.config/somewhere/contexts/personal/secrets.env")
        );

        let ctx_cfg = sw_config::ContextConfig {
            integrations: Some(sw_config::ContextIntegrationsConfig {
                gitlab_ssh_base_url: Some("ssh://git@git.personal.dev:2222/".into()),
                guest_user: Some("alice".into()),
                url_domain: Some("dev.example.test".into()),
                env_file: Some("~/personal.env".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let overridden = guest_profile_for_context(
            sw_provider_firecracker::KIND,
            &mut cfg_val,
            Path::new("/home/me"),
            Path::new("/home/me/.config/somewhere/forge.yaml"),
            Some("personal"),
            Some(&ctx_cfg),
            None,
            Some("git://172.30.240.1"),
            Some("172.30.240.1"),
            runner,
            clock,
        )
        .expect("profile");
        assert_eq!(
            overridden.gitlab_ssh_base_url.as_deref(),
            Some("ssh://git@git.personal.dev:2222")
        );
        assert_eq!(overridden.guest_user, "alice");
        assert_eq!(overridden.host_alias.as_deref(), Some("172.30.240.1"));
        assert_eq!(
            overridden
                .provision_env
                .get("SOMEWHERE_GIT_MIRROR")
                .map(String::as_str),
            Some("git://172.30.240.1")
        );
        assert_eq!(overridden.url_domain.as_deref(), Some("dev.example.test"));
        assert_eq!(overridden.env_file, PathBuf::from("/home/me/personal.env"));
    }

    #[test]
    fn populate_host_provision_env_reads_gitconfig_includes_and_mcp_version() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path();
        std::fs::create_dir_all(home.join(".config/git")).expect("xdg git dir");
        std::fs::write(
            home.join(".config/git/config"),
            "[user]\n  name = XDG Name\n  email = xdg@example.test\n",
        )
        .expect("xdg gitconfig");
        std::fs::write(
            home.join(".gitconfig.local"),
            "[user]\n  email = \"grace@example.org\" # work email\n",
        )
        .expect("included gitconfig");
        std::fs::write(
            home.join(".gitconfig"),
            "[user]\n  name = \"Grace Hopper\"\n[user \"alt\"]\n  email = ignore@example.test\n[include]\n  path = ~/.gitconfig.local\n",
        )
        .expect("gitconfig");

        let cfg_path = home.join("config.yaml");
        let mut env = BTreeMap::new();
        populate_host_provision_env(&mut env, home, &cfg_path, |_| None);
        assert_eq!(
            env.get("SOMEWHERE_GIT_NAME").map(String::as_str),
            Some("Grace Hopper")
        );
        assert_eq!(
            env.get("SOMEWHERE_GIT_EMAIL").map(String::as_str),
            Some("grace@example.org")
        );
        let default_mcp =
            extract_mcp_version(Path::new("default-config.yaml"), DEFAULT_CONFIG_YAML)
                .expect("default mcp");
        assert_eq!(
            env.get("SOMEWHERE_CHROME_DEVTOOLS_MCP_VERSION")
                .map(String::as_str),
            Some(default_mcp.as_str())
        );

        std::fs::write(&cfg_path, "toolchain:\n  chrome_devtools_mcp: \"1.99.0\"\n")
            .expect("config yaml");
        let mut configured_env = BTreeMap::new();
        populate_host_provision_env(&mut configured_env, home, &cfg_path, |k| {
            (k == "SOMEWHERE_GIT_EMAIL").then(|| "override@example.net".into())
        });
        assert_eq!(
            configured_env
                .get("SOMEWHERE_GIT_EMAIL")
                .map(String::as_str),
            Some("override@example.net")
        );
        assert_eq!(
            configured_env
                .get("SOMEWHERE_CHROME_DEVTOOLS_MCP_VERSION")
                .map(String::as_str),
            Some("1.99.0")
        );
    }
}
