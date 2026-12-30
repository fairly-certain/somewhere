//! `provider signer` (`add`, `list`, `remove`), `provider sign`, bundle identity/digest helpers,
//! and pure-Rust FIPS 180-4 SHA-256.

use std::path::{Path, PathBuf};

use clap::{Arg, ArgMatches, Command};
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::fs::write_atomic;
use sw_client_cli_core::process::CommandSpec;

use crate::helpers::{random_hex_nonce, resolve_config_path, write_line, write_structured};
pub(crate) use crate::provider::hash::{
    bundle_generation_digest, is_lower_hex_64, is_sha256_prefixed, sha256_hex, validate_bundle_id,
};

pub(crate) const BUNDLE_SIGNATURE: &str = "bundle.sig";
pub(crate) const BUNDLE_NAMESPACE: &str = "sw-bundle";
pub(crate) const CONFORMANCE_NAMESPACE: &str = "sw-conformance";
pub(crate) const CONFORMANCE_SIGNATURE: &str = "conformance.sig";
pub(crate) const BUNDLE_SIGNERS: &str = "bundle-signers";
pub(crate) const CONFORMANCE_FILE: &str = "conformance.json";

/// Returns the configuration directory beside `config.toml` (`--config` parent or default).
pub(crate) fn config_dir_of(ctx: &CliCtx<'_>) -> PathBuf {
    resolve_config_path(ctx)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub(crate) fn signer_command() -> Command {
    Command::new("signer")
        .about("Manage trusted provider bundle signers")
        .subcommand(
            Command::new("add")
                .about("Add a trusted bundle signer")
                .arg(Arg::new("principal").required(true))
                .arg(Arg::new("public-key-file").required(true)),
        )
        .subcommand(Command::new("list").about("List trusted bundle signers"))
        .subcommand(
            Command::new("remove")
                .about("Remove a trusted bundle signer")
                .arg(Arg::new("principal").required(true)),
        )
}

pub(crate) fn sign_command() -> Command {
    Command::new("sign")
        .about("Sign a provider bundle directory")
        .arg(Arg::new("directory").required(true))
        .arg(Arg::new("key").long("key").required(true))
}

/// Formats one OpenSSH `allowed_signers` line restricted to the `sw-bundle` namespace.
pub(crate) fn signer_line(principal: &str, key_text: &str) -> CliResult<String> {
    if principal.is_empty()
        || principal
            .chars()
            .any(|c| matches!(c, ' ' | '\t' | ',' | '"' | '#'))
    {
        return Err(CliError::new(
            "SW_BUNDLE_SIGNER",
            format!("{principal:?} is not a principal: one word without spaces, commas or quotes"),
        ));
    }
    let fields: Vec<&str> = key_text.split_whitespace().collect();
    let valid_type = fields
        .first()
        .is_some_and(|t| t.starts_with("ssh-") || t.starts_with("ecdsa-") || t.starts_with("sk-"));
    if fields.len() < 2 || !valid_type {
        return Err(CliError::new(
            "SW_BUNDLE_SIGNER",
            "the key file is not one OpenSSH public key: <type> <base64> [comment]",
        ));
    }
    Ok(format!(
        "{principal} namespaces=\"{BUNDLE_NAMESPACE}\" {} {}",
        fields[0], fields[1]
    ))
}

pub(crate) fn signer_principals(line: &str) -> Vec<&str> {
    let Some(first) = line.split_whitespace().next() else {
        return Vec::new();
    };
    if first.starts_with('#') {
        return Vec::new();
    }
    first.split(',').collect()
}

/// Parses candidate principals allowed to sign in `sw-bundle` from OpenSSH `allowed_signers`
/// lines, matching `sw_extensions::signature::signer_for` (skipping `cert-authority` lines and
/// lines whose `namespaces=` option excludes `sw-bundle`).
pub(crate) fn bundle_signer_principals(lines: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in lines {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((principals, rest)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        let rest = rest.trim_start();
        let mut allowed = true;
        if !rest.starts_with("ssh-") && !rest.starts_with("ecdsa-") && !rest.starts_with("sk-") {
            let mut opts = Vec::new();
            let mut cur = String::new();
            let mut quoted = false;
            let mut found_end = false;
            for c in rest.chars() {
                match c {
                    '"' => {
                        quoted = !quoted;
                        cur.push(c);
                    }
                    ',' if !quoted => opts.push(std::mem::take(&mut cur)),
                    c if c.is_whitespace() && !quoted => {
                        opts.push(cur);
                        found_end = true;
                        break;
                    }
                    c => cur.push(c),
                }
            }
            if !found_end {
                continue;
            }
            for opt in opts {
                let (name, val) = opt.split_once('=').unwrap_or((opt.as_str(), ""));
                match name.to_ascii_lowercase().as_str() {
                    "cert-authority" => {
                        allowed = false;
                        break;
                    }
                    "namespaces" => {
                        let v = val.trim_matches('"');
                        if !v.split(',').any(|n| n.trim() == BUNDLE_NAMESPACE) {
                            allowed = false;
                            break;
                        }
                    }
                    _ => {}
                }
            }
        }
        if !allowed {
            continue;
        }
        for p in principals.split(',') {
            let trimmed = p.trim();
            if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
                out.push(trimmed.to_owned());
            }
        }
    }
    out
}

pub(crate) fn read_signers(path: &Path) -> CliResult<Vec<String>> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(CliError::new(
                "SW_BUNDLE_SIGNER",
                format!("read {}: {e}", path.display()),
            ));
        }
    };
    Ok(text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(str::to_owned)
        .collect())
}

pub(crate) fn write_signers(path: &Path, lines: &[String]) -> CliResult<()> {
    let mut text = lines.join("\n");
    if !text.is_empty() {
        text.push('\n');
    }
    write_atomic(path, text.as_bytes(), 0o600, 0o750)
}

pub(crate) fn cmd_signer(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let signers_path = config_dir_of(ctx).join(BUNDLE_SIGNERS);
    match sub.subcommand() {
        Some(("list", _)) | None => {
            let lines = read_signers(&signers_path)?;
            if ctx.opts.format.is_structured() {
                let entries: Vec<Value> = lines
                    .iter()
                    .filter_map(|line| {
                        let fields: Vec<&str> = line.split_whitespace().collect();
                        if fields.len() < 3 || fields[0].starts_with('#') {
                            return None;
                        }
                        Some(json!({
                            "principal": fields[0],
                            "key_type": fields[fields.len() - 2],
                        }))
                    })
                    .collect();
                return write_structured(ctx, &entries);
            }
            if lines.is_empty() {
                return write_line(&mut *ctx.io.stdout, "No bundle signer is trusted.");
            }
            for line in &lines {
                let fields: Vec<&str> = line.split_whitespace().collect();
                if fields.len() < 3 || fields[0].starts_with('#') {
                    continue;
                }
                write_line(
                    &mut *ctx.io.stdout,
                    format!("{}\t{}", fields[0], fields[fields.len() - 2]),
                )?;
            }
            Ok(())
        }
        Some(("add", a)) => {
            let principal = a
                .get_one::<String>("principal")
                .map(String::as_str)
                .unwrap_or("");
            let key_file = a
                .get_one::<String>("public-key-file")
                .map(String::as_str)
                .unwrap_or("");
            let key_text = std::fs::read_to_string(key_file).map_err(|e| {
                CliError::new(
                    "SW_BUNDLE_SIGNER",
                    format!("read public key {key_file:?}: {e}"),
                )
            })?;
            let line = signer_line(principal, &key_text)?;
            let mut lines = read_signers(&signers_path)?;
            if lines
                .iter()
                .any(|existing| signer_principals(existing).contains(&principal))
            {
                return Err(CliError::new(
                    "SW_BUNDLE_SIGNER",
                    format!(
                        "{} already names {principal}; remove it first with sw provider signer remove",
                        signers_path.display()
                    ),
                ));
            }
            lines.push(line);
            write_signers(&signers_path, &lines)?;
            if ctx.opts.format.is_structured() {
                return write_structured(
                    ctx,
                    &json!({
                        "principal": principal,
                        "path": signers_path.display().to_string(),
                        "added": true,
                    }),
                );
            }
            write_line(
                &mut *ctx.io.stdout,
                format!(
                    "{principal} may sign bundles; a bundle it signs installs with sw provider install --untrusted."
                ),
            )
        }
        Some(("remove", r)) => {
            let principal = r
                .get_one::<String>("principal")
                .map(String::as_str)
                .unwrap_or("");
            let lines = read_signers(&signers_path)?;
            let before = lines.len();
            let kept: Vec<String> = lines
                .into_iter()
                .filter(|line| !signer_principals(line).contains(&principal))
                .collect();
            if kept.len() == before {
                return Err(CliError::new(
                    "SW_BUNDLE_SIGNER",
                    format!("{} names no signer {principal}", signers_path.display()),
                ));
            }
            write_signers(&signers_path, &kept)?;
            if ctx.opts.format.is_structured() {
                return write_structured(
                    ctx,
                    &json!({
                        "principal": principal,
                        "path": signers_path.display().to_string(),
                        "removed": true,
                    }),
                );
            }
            write_line(
                &mut *ctx.io.stdout,
                format!(
                    "{principal} signs no bundle now; a bundle it signed stops at its next start with SW_EXTENSION_SIGNATURE."
                ),
            )
        }
        Some((other, _)) => Err(CliError::new(
            "SW_UNKNOWN_COMMAND",
            format!("unknown signer subcommand {other:?}"),
        )),
    }
}

/// Finds the single regular executable file inside a prebuilt bundle directory.
pub(crate) fn bundle_executable(dir: &Path) -> CliResult<PathBuf> {
    let entries = std::fs::read_dir(dir).map_err(|e| {
        CliError::new(
            "SW_BUNDLE_EXECUTABLE",
            format!("read bundle directory {}: {e}", dir.display()),
        )
    })?;
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| {
            CliError::new(
                "SW_BUNDLE_EXECUTABLE",
                format!("read entry in {}: {e}", dir.display()),
            )
        })?;
        let path = entry.path();
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if !meta.file_type().is_file() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            if meta.permissions().mode() & 0o111 == 0 {
                continue;
            }
        }
        found.push(path);
    }
    if found.len() != 1 {
        return Err(CliError::new(
            "SW_BUNDLE_EXECUTABLE",
            format!(
                "{} holds {} executable files; a prebuilt bundle holds exactly one beside manifest.json and schemas.json",
                dir.display(),
                found.len()
            ),
        ));
    }
    Ok(found.remove(0))
}

/// Builds the canonical RFC 8785 bundle signature statement matching Go and `swd`.
pub(crate) fn bundle_statement(
    manifest_text: &str,
    schemas_text: &str,
    executable_sha256: &str,
) -> CliResult<Vec<u8>> {
    let manifest: Value = serde_json::from_str(manifest_text)
        .map_err(|e| CliError::new("SW_BUNDLE_SIGN", format!("manifest.json: {e}")))?;
    let bundle = manifest.get("bundle").and_then(Value::as_str).unwrap_or("");
    let version = manifest
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or("");
    let manifest_digest = sw_digest::digest::<sw_digest::Bundle>(manifest_text)
        .map_err(|e| CliError::new("SW_BUNDLE_SIGN", format!("manifest.json: {e}")))?;
    let schemas_digest = sw_digest::digest::<sw_digest::Payload>(schemas_text)
        .map_err(|e| CliError::new("SW_BUNDLE_SIGN", format!("schemas.json: {e}")))?;
    let platform = format!(
        "{}/{}",
        sw_client_cli_core::version::go_os(),
        sw_client_cli_core::version::go_arch()
    );
    let statement = json!({
        "bundle": bundle,
        "version": version,
        "platform": platform,
        "manifest": manifest_digest.to_string(),
        "schemas": schemas_digest.to_string(),
        "executable_sha256": executable_sha256,
    });
    sw_digest::canonicalize(&statement.to_string())
        .map(String::into_bytes)
        .map_err(|e| CliError::new("SW_BUNDLE_SIGN", format!("canonicalize statement: {e}")))
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn cmd_sign(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let dir_raw = sub
        .get_one::<String>("directory")
        .map(String::as_str)
        .unwrap_or("");
    let key = sub
        .get_one::<String>("key")
        .map(String::as_str)
        .unwrap_or("");
    let dir = Path::new(dir_raw);
    let executable = bundle_executable(dir)?;
    let exe_bytes = std::fs::read(&executable).map_err(|e| {
        CliError::new(
            "SW_BUNDLE_SIGN",
            format!("read executable {}: {e}", executable.display()),
        )
    })?;
    let sum = sha256_hex(&exe_bytes);
    let manifest_text = std::fs::read_to_string(dir.join("manifest.json"))
        .map_err(|e| CliError::new("SW_BUNDLE_SIGN", format!("read manifest.json: {e}")))?;
    let schemas_text = std::fs::read_to_string(dir.join("schemas.json"))
        .map_err(|e| CliError::new("SW_BUNDLE_SIGN", format!("read schemas.json: {e}")))?;
    let statement = bundle_statement(&manifest_text, &schemas_text, &sum)?;

    let work = TempDirGuard(std::env::temp_dir().join(format!("sw-sign-{}", random_hex_nonce(16))));
    let stmt_path = work.0.join("statement.json");
    write_atomic(&stmt_path, &statement, 0o600, 0o700)?;

    let spec = CommandSpec::new("ssh-keygen")
        .args(["-q", "-Y", "sign", "-f", key, "-n", BUNDLE_NAMESPACE])
        .arg(&stmt_path);
    let out = ctx.runner.run(&spec)?;
    if !out.success {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        return Err(CliError::new(
            "SW_BUNDLE_SIGN",
            format!("ssh-keygen -Y sign exited {}: {detail}", out.code),
        ));
    }

    let sig_src = work.0.join("statement.json.sig");
    let signature = std::fs::read(&sig_src).map_err(|e| {
        CliError::new(
            "SW_BUNDLE_SIGN",
            format!("read signature {}: {e}", sig_src.display()),
        )
    })?;
    let sig_dst = dir.join(BUNDLE_SIGNATURE);
    write_atomic(&sig_dst, &signature, 0o600, 0o750)?;

    if ctx.opts.format.is_structured() {
        return write_structured(
            ctx,
            &json!({
                "directory": dir.display().to_string(),
                "executable": executable.display().to_string(),
                "executable_sha256": sum,
                "signature": sig_dst.display().to_string(),
                "namespace": BUNDLE_NAMESPACE,
            }),
        );
    }
    write_line(
        &mut *ctx.io.stdout,
        format!(
            "Signed {}: executable sha256:{sum}, {BUNDLE_SIGNATURE} written.",
            dir.display()
        ),
    )
}

#[cfg(test)]
#[path = "sign_tests.rs"]
mod tests;
