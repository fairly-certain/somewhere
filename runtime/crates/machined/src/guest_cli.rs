//! Live guest-control CLI execution and file/directory/credential transfer handlers.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use anyhow::{Result, bail};
use clap::ArgMatches;
use sw_guest_protocol::request::Window;
use sw_machined_core::fs::read_regular_bounded;
use sw_machined_core::security::agentauth;
use sw_machined_guest::{
    ArchiveLimits, CONTROL_PORT, CREDENTIAL_PORT, CredentialPayload, CredentialRequest,
    CredentialTarget, ExecRequest, GuestClient, deliver_credential, pull_directory, pull_file,
    push_directory, push_file,
};
use zeroize::Zeroizing;

use crate::cli::{Ctx, socket_of};
use crate::dispatch_runtime::required_arg;
use crate::guest_stream::{GuestTarget, with_guest_stream};
use crate::output::write_structured;

const DEFAULT_GUEST_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_CREDENTIAL_BYTES: usize = 1 << 20;

/// Handles `sw-machined host runtime guest-exec`.
pub(crate) fn cmd_host_guest_exec(m: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
    let credentials = m.get_flag("credential-target");
    let target = resolve_exec_target(m, credentials)?;
    run_guest_exec(&target, m, ctx)
}

/// Handles `sw-machined internal guest-exec`.
pub(crate) fn cmd_internal_guest_exec(m: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
    let target = resolve_exec_target(m, false)?;
    run_guest_exec(&target, m, ctx)
}

fn resolve_exec_target<'a>(m: &'a ArgMatches, credentials: bool) -> Result<GuestTarget<'a>> {
    if let Some(vsock) = m.try_get_one::<String>("vsock").ok().flatten() {
        return Ok(GuestTarget::Vsock {
            path: Path::new(vsock.as_str()),
            port: if credentials {
                CREDENTIAL_PORT
            } else {
                CONTROL_PORT
            },
        });
    }
    let machine_id = m
        .try_get_one::<String>("machine")
        .ok()
        .flatten()
        .or_else(|| m.try_get_one::<String>("id").ok().flatten())
        .map(String::as_str)
        .ok_or_else(|| anyhow::anyhow!("guest-exec requires --vsock, --machine, or <ID>"))?;
    Ok(GuestTarget::Daemon {
        socket: socket_of(m),
        machine_id,
        credentials,
    })
}

fn resolve_transfer_target<'a>(m: &'a ArgMatches, credentials: bool) -> Result<GuestTarget<'a>> {
    if let Some(vsock) = m.try_get_one::<String>("vsock").ok().flatten() {
        return Ok(GuestTarget::Vsock {
            path: Path::new(vsock.as_str()),
            port: if credentials {
                CREDENTIAL_PORT
            } else {
                CONTROL_PORT
            },
        });
    }
    Ok(GuestTarget::Daemon {
        socket: socket_of(m),
        machine_id: required_arg(m, "id")?,
        credentials,
    })
}

fn run_guest_exec(target: &GuestTarget<'_>, m: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
    let ping = m.get_flag("ping");
    let argv: Vec<String> = m
        .get_many::<String>("command")
        .map(|vals| vals.cloned().collect())
        .unwrap_or_default();
    if !ping && argv.is_empty() {
        bail!("guest-exec requires a command after -- unless --ping is set");
    }
    if ping {
        let res = with_guest_stream(target, DEFAULT_GUEST_TIMEOUT, |stream| {
            let mut client = GuestClient::new(stream, DEFAULT_GUEST_TIMEOUT);
            Ok(client.ping()?)
        })?;
        return write_structured(
            ctx.stdout,
            ctx.format,
            &serde_json::json!({
                "protocol": res.protocol,
                "guest_boot_id": res.guest_boot_id,
                "version": res.version,
                "capabilities": res.capabilities,
            }),
        );
    }

    let env = parse_env_pairs(m)?;
    let sensitive_args = parse_sensitive_args(m)?;
    let req = ExecRequest {
        user: m.get_one::<String>("user").cloned().unwrap_or_default(),
        directory: m.get_one::<String>("dir").cloned().unwrap_or_default(),
        argv,
        environment: (!env.is_empty()).then_some(env),
        unset_env: m
            .get_many::<String>("unset-env")
            .map(|v| v.cloned().collect())
            .unwrap_or_default(),
        public_env: m
            .get_many::<String>("public-env")
            .map(|v| v.cloned().collect())
            .unwrap_or_default(),
        sensitive_args,
        terminal: m.get_flag("tty").then_some(Window {
            rows: 24,
            columns: 80,
        }),
        ..ExecRequest::default()
    };
    let res = with_guest_stream(target, DEFAULT_GUEST_TIMEOUT, |stream| {
        let mut client = GuestClient::new(stream, DEFAULT_GUEST_TIMEOUT);
        Ok(client.execute(req)?)
    })?;
    if !res.stdout.is_empty() {
        ctx.stdout.write_all(&res.stdout)?;
        ctx.stdout.flush()?;
    }
    if res.exit_code != 0 {
        let detail = String::from_utf8_lossy(&res.stderr);
        let msg = detail.trim();
        if msg.is_empty() {
            bail!("guest command exited with code {}", res.exit_code);
        }
        bail!("guest command exited with code {}: {msg}", res.exit_code);
    }
    Ok(())
}

/// Handles `host runtime push-file`, `push-directory`, and `push-credential`.
pub(crate) fn cmd_push(op: &str, m: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
    let local = required_arg(m, "local")?;
    let remote = required_arg(m, "remote")?;
    let local_path = Path::new(local);
    let credentials = op == "push-credential";
    let target = resolve_transfer_target(m, credentials)?;

    match op {
        "push-file" => {
            let mode_raw = m
                .get_one::<String>("mode")
                .map(String::as_str)
                .unwrap_or("0600");
            let mode = u32::from_str_radix(mode_raw, 8)
                .map_err(|_| anyhow::anyhow!("invalid octal --mode {mode_raw:?}"))?;
            let meta = with_guest_stream(&target, DEFAULT_GUEST_TIMEOUT, |stream| {
                Ok(push_file(
                    stream,
                    local_path,
                    remote,
                    mode,
                    "",
                    DEFAULT_GUEST_TIMEOUT,
                )?)
            })?;
            write_structured(ctx.stdout, ctx.format, &meta)
        }
        "push-directory" => {
            let limits = ArchiveLimits::default();
            let meta = with_guest_stream(&target, DEFAULT_GUEST_TIMEOUT, |stream| {
                Ok(push_directory(
                    stream,
                    local_path,
                    remote,
                    &limits,
                    "",
                    DEFAULT_GUEST_TIMEOUT,
                )?)
            })?;
            write_structured(ctx.stdout, ctx.format, &meta)
        }
        "push-credential" => {
            let (inferred_user, home, cred_target) = resolve_credential_target(remote)?;
            let user = m
                .try_get_one::<String>("user")
                .ok()
                .flatten()
                .cloned()
                .unwrap_or(inferred_user);
            let bytes = Zeroizing::new(read_regular_bounded(local_path, MAX_CREDENTIAL_BYTES)?);
            let req = CredentialRequest {
                user,
                home,
                target: cred_target,
                payload: CredentialPayload::Bytes(bytes),
                env: BTreeMap::new(),
                require_no_core: false,
            };
            let res = with_guest_stream(&target, DEFAULT_GUEST_TIMEOUT, |stream| {
                Ok(deliver_credential(stream, &req, "", DEFAULT_GUEST_TIMEOUT)?)
            })?;
            write_structured(
                ctx.stdout,
                ctx.format,
                &serde_json::json!({
                    "target_path": res.target_path,
                    "bytes_delivered": res.bytes_delivered,
                    "mode": format!("{:04o}", res.mode),
                    "sha256": res.sha256,
                }),
            )
        }
        other => bail!("unsupported push operation: {other}"),
    }
}

/// Handles `host runtime pull-file` and `pull-directory`.
pub(crate) fn cmd_pull(op: &str, m: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
    let remote = required_arg(m, "remote")?;
    let local = required_arg(m, "local")?;
    let local_path = Path::new(local);
    let target = resolve_transfer_target(m, false)?;

    match op {
        "pull-file" => {
            let meta = with_guest_stream(&target, DEFAULT_GUEST_TIMEOUT, |stream| {
                Ok(pull_file(
                    stream,
                    remote,
                    local_path,
                    "",
                    DEFAULT_GUEST_TIMEOUT,
                )?)
            })?;
            write_structured(ctx.stdout, ctx.format, &meta)
        }
        "pull-directory" => {
            let limits = ArchiveLimits::default();
            let meta = with_guest_stream(&target, DEFAULT_GUEST_TIMEOUT, |stream| {
                Ok(pull_directory(
                    stream,
                    remote,
                    local_path,
                    &limits,
                    "",
                    DEFAULT_GUEST_TIMEOUT,
                )?)
            })?;
            write_structured(ctx.stdout, ctx.format, &meta)
        }
        other => bail!("unsupported pull operation: {other}"),
    }
}

fn parse_env_pairs(m: &ArgMatches) -> Result<BTreeMap<String, String>> {
    let mut env = BTreeMap::new();
    if let Some(items) = m.get_many::<String>("env") {
        for raw in items {
            let Some((k, v)) = raw.split_once('=') else {
                bail!("invalid --env entry {raw:?}; expected KEY=VALUE");
            };
            if k.is_empty() {
                bail!("invalid --env entry {raw:?}; key must not be empty");
            }
            env.insert(k.to_owned(), v.to_owned());
        }
    }
    Ok(env)
}

fn parse_sensitive_args(m: &ArgMatches) -> Result<Vec<i64>> {
    let mut out = Vec::new();
    if let Some(items) = m.get_many::<String>("sensitive-arg") {
        for raw in items {
            out.push(raw.parse::<i64>()?);
        }
    }
    Ok(out)
}

fn resolve_credential_target(remote: &str) -> Result<(String, String, CredentialTarget)> {
    let (user, home, rel) = if let Some(rest) = remote.strip_prefix("/root/") {
        ("root".to_owned(), "/root".to_owned(), rest)
    } else if let Some(rest) = remote.strip_prefix("/home/") {
        let Some((u, r)) = rest.split_once('/') else {
            bail!("invalid credential destination path: {remote}");
        };
        (u.to_owned(), format!("/home/{u}"), r)
    } else {
        bail!("credential destination must be under /home/<user>/ or /root/: {remote}");
    };
    let target = match rel {
        ".config/somewhere/secrets.env" => CredentialTarget::SecretsEnv,
        ".config/somewhere/.env" => CredentialTarget::DotEnv,
        ".config/somewhere/db-refresh.env" => CredentialTarget::DbRefreshEnv,
        ".ssh/id_ed25519" => CredentialTarget::SshPrivateKey,
        ".ssh/id_ed25519.pub" => CredentialTarget::SshPublicKey,
        ".ssh/authorized_keys" => CredentialTarget::SshAuthorizedKeys,
        ".config/glab-cli/config.yml" => CredentialTarget::GlabConfig,
        ".aws/credentials" => CredentialTarget::AwsCredentials,
        p if p == agentauth::TOKEN_FILE => CredentialTarget::AgentTokens,
        other => {
            let store = agentauth::stores()?
                .into_iter()
                .find(|entry| entry.path == other)
                .ok_or_else(|| {
                    anyhow::anyhow!("credential destination is not allowlisted: {remote}")
                })?;
            CredentialTarget::AgentStore(store.name)
        }
    };
    Ok((user, home, target))
}
