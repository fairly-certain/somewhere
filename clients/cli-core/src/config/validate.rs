//! Core configuration validation matching `clients/cli/pkg/config/validate.go`.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::OnceLock;

use base64::Engine as _;
use regex::Regex;
use url::Url;

use super::types::Config;
use super::validate_dynamic::{validate_bundles, validate_contexts, validate_destinations};
use crate::error::{CliError, CliResult};

pub(crate) fn runtime_machine_id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9a-f]{32}$").unwrap_or_else(|_| unreachable!()))
}

fn sha256_digest_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9a-fA-F]{64}$").unwrap_or_else(|_| unreachable!()))
}

fn exact_semver_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9]+\.[0-9]+\.[0-9]+$").unwrap_or_else(|_| unreachable!()))
}

fn probe_host_pattern() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$").unwrap_or_else(|_| unreachable!())
    })
}

/// Returns true if `value` is a pinned OCI image reference (version tag or `@sha256:`, not `latest`).
pub fn pinned_apple_image(value: &str) -> bool {
    let value = value.trim();
    if value.is_empty() || value.chars().any(|c| matches!(c, ' ' | '\t' | '\n')) {
        return false;
    }
    if let Some((_, digest)) = value.split_once("@sha256:") {
        return sha256_digest_re().is_match(digest);
    }
    let last_slash = value.rfind('/').map_or(-1, |i| i as isize);
    match value.rfind(':') {
        Some(colon) => {
            (colon as isize) > last_slash
                && colon < value.len() - 1
                && &value[colon + 1..] != "latest"
        }
        None => false,
    }
}

/// Returns true if `value` is a canonical IPv4 CIDR (`/16..=/24`) inside `198.18.0.0/15`.
pub fn valid_synthetic_prefix(value: &str) -> bool {
    let Some((ip_str, bits_str)) = value.split_once('/') else {
        return false;
    };
    let Ok(ip) = ip_str.parse::<Ipv4Addr>() else {
        return false;
    };
    let Ok(bits) = bits_str.parse::<u8>() else {
        return false;
    };
    if !(16..=24).contains(&bits) {
        return false;
    }
    let addr = u32::from(ip);
    let mask = !0u32 << (32 - bits);
    if addr != (addr & mask) {
        return false;
    }
    let base = u32::from(Ipv4Addr::new(198, 18, 0, 0));
    let base_mask = !0u32 << (32 - 15);
    (addr & base_mask) == base
}

/// Returns true if every entry is an OpenSSH SHA-256 fingerprint (`SHA256:<43 base64 chars>`).
pub fn valid_dev_signer_fingerprints(fps: &[String]) -> bool {
    fps.iter().all(|fp| {
        let Some(encoded) = fp.strip_prefix("SHA256:") else {
            return false;
        };
        if encoded.len() != 43
            || !encoded
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
        {
            return false;
        }
        matches!(
            base64::engine::general_purpose::STANDARD_NO_PAD.decode(encoded),
            Ok(bytes) if bytes.len() == 32
        )
    })
}

fn valid_port(port: i64) -> bool {
    (1..=65535).contains(&port)
}

fn present(value: &str) -> bool {
    !value.trim().is_empty()
}

fn split_host_port(addr: &str) -> Option<(&str, &str)> {
    if let Some(rest) = addr.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        Some((host, tail.strip_prefix(':')?))
    } else {
        let (host, port) = addr.rsplit_once(':')?;
        if host.contains(':') {
            return None;
        }
        Some((host, port))
    }
}

fn valid_probe_targets(targets: &[String]) -> bool {
    targets.iter().all(|t| {
        let Some((host, port_str)) = split_host_port(t) else {
            return false;
        };
        !host.trim().is_empty() && port_str.parse::<i64>().is_ok_and(valid_port)
    })
}

fn fail(msg: impl Into<String>) -> CliError {
    CliError::new("SW_CONFIG_VALIDATION_FAILED", msg)
}

fn check(ok: bool, msg: &str) -> CliResult<()> {
    if ok { Ok(()) } else { Err(fail(msg)) }
}

/// Validates a resolved [`Config`] against every rule in `clients/cli/pkg/config/validate.go`.
pub fn validate(cfg: &Config) -> CliResult<()> {
    cfg.firecracker.base.freshness_duration()?;
    let id_re = runtime_machine_id_re();
    for id in &cfg.firecracker.imported_machine_ids {
        check(
            id_re.is_match(id),
            "firecracker.imported_machine_ids requires lowercase 32-character runtime IDs",
        )?;
    }
    for id in &cfg.firecracker.imported_base_generations {
        check(
            id_re.is_match(id),
            "firecracker.imported_base_generations requires lowercase 32-character runtime IDs",
        )?;
    }
    let sha_re = sha256_digest_re();
    let semver_re = exact_semver_re();
    let lower_sha = |s: &str| s.is_empty() || (sha_re.is_match(s) && s == s.to_ascii_lowercase());
    let valid_ini = |s: &str| {
        !s.chars()
            .any(|c| matches!(c, '[' | ']' | '\r' | '\n' | '\0'))
    };
    let valid_ssh = |s: &str| {
        s.is_empty()
            || (!s.starts_with('-')
                && !s
                    .chars()
                    .any(|c| matches!(c, ' ' | '\t' | '\r' | '\n' | '\0')))
    };

    check(
        matches!(cfg.backend.as_str(), "" | "firecracker" | "apple"),
        "backend must be empty, firecracker, or apple",
    )?;
    check(
        pinned_apple_image(&cfg.apple.image),
        "apple.image must be an OCI image with a version tag or sha256 digest (not latest)",
    )?;
    check(
        (1..=64).contains(&cfg.apple.cpus),
        "apple.cpus must be between 1 and 64",
    )?;
    check(present(&cfg.editor), "editor must not be empty")?;
    check(present(&cfg.open_action), "open_action must not be empty")?;
    check(
        Path::new(&cfg.paths.stack_dir).is_absolute(),
        "paths.stack_dir must be absolute",
    )?;
    check(
        present(&cfg.gitlab.ssh_base_url),
        "gitlab.ssh_base_url is required",
    )?;
    check(
        valid_port(cfg.ports.frontend),
        "ports.frontend must be between 1 and 65535",
    )?;
    check(
        (1..=64).contains(&cfg.concurrency.repositories),
        "concurrency.repositories must be between 1 and 64",
    )?;
    check(
        valid_port(cfg.database.port),
        "database.port must be between 1 and 65535",
    )?;
    check(
        present(&cfg.database.local_host),
        "database.local_host is required",
    )?;
    check(
        valid_port(cfg.database.local_port),
        "database.local_port must be between 1 and 65535",
    )?;
    check(
        present(&cfg.database.local_name) && present(&cfg.database.local_user),
        "database local name and user are required",
    )?;
    check(
        !cfg.database.local_password.is_empty(),
        "database.local_password is required",
    )?;
    check(present(&cfg.database.schema), "database.schema is required")?;
    check(
        !cfg.toolchain.java_services.is_empty(),
        "toolchain.java_services is required",
    )?;
    check(
        !cfg.toolchain.maven.is_empty(),
        "toolchain.maven is required",
    )?;
    check(
        !cfg.toolchain.node_default.is_empty(),
        "toolchain.node_default is required",
    )?;
    check(!cfg.toolchain.pnpm.is_empty(), "toolchain.pnpm is required")?;
    check(!cfg.toolchain.yarn.is_empty(), "toolchain.yarn is required")?;
    check(
        semver_re.is_match(&cfg.toolchain.corepack),
        "toolchain.corepack must be an exact stable version (x.y.z)",
    )?;
    check(
        !cfg.toolchain.agent_browser.is_empty(),
        "toolchain.agent_browser is required",
    )?;
    check(
        semver_re.is_match(&cfg.toolchain.chrome_devtools_mcp),
        "toolchain.chrome_devtools_mcp must be an exact stable version (x.y.z)",
    )?;
    check(
        valid_port(cfg.gateway.socks_port),
        "gateway.socks_port must be between 1 and 65535",
    )?;
    check(
        present(&cfg.network.proget_probe_url),
        "network.proget_probe_url is required",
    )?;
    check(
        valid_ini(&cfg.aws.profile),
        "aws.profile must be a single INI profile name",
    )?;
    check(
        valid_ini(&cfg.aws.source_profile),
        "aws.source_profile must be a single INI profile name",
    )?;
    check(
        valid_port(cfg.fleet.port),
        "fleet.port must be between 1 and 65535",
    )?;
    check(
        matches!(cfg.vpn.mode.as_str(), "" | "none" | "external" | "managed"),
        "vpn.mode must be empty, none, external or managed",
    )?;
    check(
        matches!(cfg.vpn.placement.as_str(), "remote" | "local" | "native"),
        "vpn.placement must be remote, local or native",
    )?;
    check(
        cfg.vpn.synthetic_prefix.is_empty() || valid_synthetic_prefix(&cfg.vpn.synthetic_prefix),
        "vpn.synthetic_prefix must be empty or a canonical /16 to /24 inside 198.18.0.0/15",
    )?;
    check(
        matches!(cfg.vpn.guards.as_str(), "" | "strict-only" | "all" | "off"),
        "vpn.guards must be strict-only, all or off",
    )?;
    check(
        matches!(cfg.vpn.pool.eviction.as_str(), "" | "lru" | "none"),
        "vpn.pool.eviction must be lru or none",
    )?;
    check(
        (1..=100).contains(&cfg.vpn.pool.warn_percent),
        "vpn.pool.warn_percent must be between 1 and 100",
    )?;
    check(
        valid_probe_targets(&cfg.vpn.probe_targets),
        "vpn.probe_targets entries must be valid host:port targets",
    )?;
    check(
        matches!(
            cfg.updates.channel.as_str(),
            "" | "stable" | "beta" | "canary" | "local"
        ),
        "updates.channel must be empty, stable, beta, canary or local",
    )?;
    check(
        cfg.updates.manifest_url.is_empty()
            || cfg.updates.manifest_url.starts_with("https://")
            || cfg.updates.manifest_url.starts_with("file:///"),
        "updates.manifest_url must be empty or an https:// or file:/// URL",
    )?;
    check(
        valid_dev_signer_fingerprints(&cfg.updates.allow_dev_signers),
        "updates.allow_dev_signers entries must be OpenSSH SHA-256 fingerprints (SHA256:<43 base64 chars>)",
    )?;
    check(
        matches!(cfg.accounts.store.as_str(), "keychain" | "1password"),
        "accounts.store must be keychain or 1password",
    )?;
    check(
        cfg.accounts.store != "1password" || !cfg.accounts.op_vault.is_empty(),
        "accounts.op_vault must name a vault when accounts.store is 1password",
    )?;
    check(
        cfg.aws.profile.is_empty()
            || (present(&cfg.aws.credentials_file) && present(&cfg.aws.region)),
        "configured AWS synchronization requires aws.credentials_file and aws.region",
    )?;
    check(
        valid_ssh(&cfg.aws.source_ssh),
        "aws.source_ssh must be a single SSH destination",
    )?;
    check(
        cfg.aws.login_command.is_empty() || present(&cfg.aws.login_command[0]),
        "aws.login_command requires a nonempty executable",
    )?;
    check(
        present(&cfg.network.gitlab_ssh_host),
        "network.gitlab_ssh_host is required",
    )?;
    check(
        valid_port(cfg.network.gitlab_ssh_port),
        "network.gitlab_ssh_port must be between 1 and 65535",
    )?;
    check(
        (1..=65536).contains(&cfg.firecracker.base.root_gib),
        "firecracker.base.root_gib must be between 1 and 65536",
    )?;
    check(
        (1..=65536).contains(&cfg.firecracker.base.database_gib),
        "firecracker.base.database_gib must be between 1 and 65536",
    )?;
    check(
        (1..=65536).contains(&cfg.firecracker.base.containers_gib),
        "firecracker.base.containers_gib must be between 1 and 65536",
    )?;
    check(
        lower_sha(&cfg.firecracker.base.image_sha256),
        "firecracker.base.image_sha256 must be empty or a lowercase SHA-256 digest",
    )?;
    check(
        lower_sha(&cfg.firecracker.base.kernel_sha256),
        "firecracker.base.kernel_sha256 must be empty or a lowercase SHA-256 digest",
    )?;
    check(
        lower_sha(&cfg.firecracker.base.vmm_sha256),
        "firecracker.base.vmm_sha256 must be empty or a lowercase SHA-256 digest",
    )?;
    check(
        (1..=32).contains(&cfg.firecracker.cpus),
        "firecracker.cpus must be between 1 and 32",
    )?;
    check(
        (128..=1_048_576).contains(&cfg.firecracker.memory_mib),
        "firecracker.memory_mib must be between 128 and 1048576",
    )?;
    check(
        cfg.firecracker.host_address.is_empty()
            || cfg.firecracker.host_address.parse::<Ipv4Addr>().is_ok(),
        "firecracker.host_address must be empty or an IPv4 address",
    )?;

    cfg.machines.idle_duration()?;
    cfg.machines.mirror_refresh_duration()?;
    for (key, value, min, max) in [
        (
            "extensions.untrusted.memory_mib",
            cfg.extensions.untrusted.memory_mib,
            16,
            4096,
        ),
        (
            "extensions.untrusted.cpu_percent",
            cfg.extensions.untrusted.cpu_percent,
            10,
            400,
        ),
        (
            "extensions.untrusted.tasks",
            cfg.extensions.untrusted.tasks,
            4,
            256,
        ),
    ] {
        if value != 0 && (value < min || value > max) {
            return Err(fail(format!("{key} must be 0 or between {min} and {max}")));
        }
    }
    check(
        cfg.machines.memory_mib == 0 || cfg.machines.memory_mib >= 512,
        "machines.memory_mib must be 0 (uncapped) or at least 512",
    )?;
    cfg.dashboard.refresh_duration()?;
    cfg.updates.check_interval_duration()?;
    let mirror = cfg.gitlab.mirror_url.as_str();
    check(
        mirror.is_empty()
            || mirror == "off"
            || mirror.starts_with("git://")
            || mirror.starts_with("http://")
            || mirror.starts_with("https://"),
        "gitlab.mirror_url must be empty, off, or a git://, http:// or https:// URL",
    )?;
    cfg.toolchain.build_timeout_duration()?;
    check(
        (0..=1_048_576).contains(&cfg.toolchain.build_headroom_mib),
        "toolchain.build_headroom_mib must be between 0 and 1048576",
    )?;
    let listen = cfg.dashboard.listen.trim();
    if !listen.is_empty() {
        check(
            split_host_port(listen).is_some() || listen.parse::<SocketAddr>().is_ok(),
            "dashboard.listen must be host:port such as 127.0.0.1:7070",
        )?;
    }
    validate_probe_url(&cfg.network.proget_probe_url)?;
    validate_bundles(cfg)?;
    validate_destinations(&cfg.destinations)?;
    validate_contexts(&cfg.default_context, &cfg.contexts)?;
    Ok(())
}

fn validate_probe_url(raw: &str) -> CliResult<()> {
    let parsed = Url::parse(raw.trim())
        .map_err(|_| fail("network.proget_probe_url must be an http or https URL"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(fail(
            "network.proget_probe_url must be an http or https URL",
        ));
    }
    let host = parsed.host_str().unwrap_or("");
    if !probe_host_pattern().is_match(host) {
        return Err(fail(format!(
            "network.proget_probe_url host {host:?} is not safe for gateway resolution: use at most 253 letters, digits, dots, dashes or underscores"
        )));
    }
    Ok(())
}
