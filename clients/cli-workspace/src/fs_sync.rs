//! `sw fs sync`, `sw fs push`, `sw fs pull`, and verified tar/gzip archive helpers.

use std::io::Read as _;
use std::path::Path;

use base64::Engine as _;
use clap::{Arg, ArgAction, ArgMatches, Command};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use walkdir::WalkDir;

use crate::helpers::{
    emit_structured_or, extract_op_result, is_safe_rel_path, open_daemon, opt_str,
    parse_timeout_arg, submit_and_follow_json, writeln_out,
};

/// Default raw byte cap for in-memory tar/gzip workspace sync (256 MiB).
pub const MAX_SYNC_RAW_BYTES: u64 = 256 << 20;

/// Builds the `sw fs sync` subcommand.
pub fn sync_command() -> Command {
    Command::new("sync")
        .about("Sync a local directory tree incrementally into a running machine")
        .arg(Arg::new("machine").required(true))
        .arg(Arg::new("paths").required(true).num_args(1..))
        .arg(Arg::new("delete").long("delete").action(ArgAction::SetTrue))
        .arg(
            Arg::new("dry-run")
                .long("dry-run")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("exclude")
                .long("exclude")
                .action(ArgAction::Append),
        )
        .arg(
            Arg::new("incremental")
                .long("incremental")
                .action(ArgAction::SetTrue),
        )
        .arg(Arg::new("plan").long("plan").action(ArgAction::SetTrue))
        .arg(Arg::new("pull").long("pull").action(ArgAction::SetTrue))
        .arg(
            Arg::new("two-way")
                .long("two-way")
                .action(ArgAction::SetTrue),
        )
        .arg(Arg::new("conflict").long("conflict").default_value("fail"))
        .arg(Arg::new("repo").long("repo"))
        .arg(Arg::new("root").long("root"))
        .arg(
            Arg::new("timeout")
                .long("timeout")
                .help("Timeout (integer seconds or Go duration)"),
        )
}

/// Builds the `sw fs push` subcommand.
pub fn push_command() -> Command {
    Command::new("push")
        .about("Upload a local file or directory to a running machine")
        .arg(Arg::new("machine").required(true))
        .arg(Arg::new("local").required(true))
        .arg(Arg::new("remote").required(true))
        .arg(
            Arg::new("timeout")
                .long("timeout")
                .help("Timeout (integer seconds or Go duration)"),
        )
}

/// Builds the `sw fs pull` subcommand.
pub fn pull_command() -> Command {
    Command::new("pull")
        .about("Download a file or directory from a running machine")
        .arg(Arg::new("machine").required(true))
        .arg(Arg::new("remote").required(true))
        .arg(Arg::new("local").required(true))
        .arg(
            Arg::new("timeout")
                .long("timeout")
                .help("Timeout (integer seconds or Go duration)"),
        )
}

/// Executes `sw fs sync`.
pub fn run_sync(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let machine = matches
        .get_one::<String>("machine")
        .map(String::as_str)
        .unwrap_or("");
    let all_paths: Vec<String> = matches
        .get_many::<String>("paths")
        .map(|vals| vals.cloned().collect())
        .unwrap_or_default();
    if all_paths.len() < 2 {
        return Err(CliError::new(
            "SW_FS_SYNC_INVALID",
            "provide at least one local path and a destination guest directory",
        ));
    }
    if matches.get_flag("pull") || matches.get_flag("two-way") {
        return Err(CliError::new(
            "SW_FS_SYNC_UNSUPPORTED",
            "--pull and --two-way are not supported by workspace.sync.v1; use `sw fs pull` or `sw fs push`",
        ));
    }
    let guest_dir = &all_paths[all_paths.len() - 1];
    let local_paths = &all_paths[..all_paths.len() - 1];
    let plan_only = matches.get_flag("plan") || matches.get_flag("dry-run");
    let raw_local = &local_paths[0];
    let local_root = sw_client_cli_core::context::canonical_dir(Path::new(raw_local));
    if !local_root.is_absolute()
        || local_root
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(CliError::new(
            "SW_FS_SYNC_INVALID",
            format!("local_root {raw_local:?} must be an absolute directory without `..`"),
        ));
    }

    let guest_root = if let Some(r) = opt_str(matches, "root") {
        let trimmed = r.trim().trim_end_matches('/');
        (!trimmed.is_empty() && trimmed != ".").then(|| trimmed.to_owned())
    } else if let Some(r) = opt_str(matches, "repo") {
        Some(format!("stack/{}", r.trim_matches('/')))
    } else {
        let trimmed = guest_dir
            .trim()
            .strip_prefix("~/")
            .unwrap_or(guest_dir.trim())
            .trim_end_matches('/');
        (!trimmed.is_empty() && trimmed != "~" && trimmed != ".").then(|| trimmed.to_owned())
    };
    let mut args = json!({
        "machine": machine,
        "local_root": local_root.display().to_string(),
        "allow_delete": matches.get_flag("delete"),
        "conflict_policy": opt_str(matches, "conflict").unwrap_or("fail"),
        "baseline": {},
    });
    if let Some(gr) = guest_root {
        args["guest_root"] = json!(gr);
    }

    let cap = if plan_only {
        sw_names::WORKSPACE_SYNC_PLAN_V1
    } else {
        sw_names::WORKSPACE_SYNC_V1
    };
    let client = open_daemon(ctx)?;
    let (op, _) = submit_and_follow_json(ctx, &client, cap, &args, None, false)?;
    let result = extract_op_result(&op);
    emit_structured_or(ctx, &result, |ctx| {
        let verb = if plan_only { "Planned sync" } else { "Synced" };
        writeln_out(
            ctx,
            &format!("{verb} -> {machine}:{guest_dir} (op={})", op.id),
        )
    })
}

/// Executes `sw fs push`.
pub fn run_push(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let machine = matches
        .get_one::<String>("machine")
        .map(String::as_str)
        .unwrap_or("");
    let local = matches
        .get_one::<String>("local")
        .map(String::as_str)
        .unwrap_or("");
    let remote = matches
        .get_one::<String>("remote")
        .map(String::as_str)
        .unwrap_or("");
    let mut args = json!({
        "machine": machine,
        "direction": "upload",
        "local_path": local,
        "remote_path": remote,
    });
    if let Some(raw_t) = opt_str(matches, "timeout") {
        let dur = parse_timeout_arg(raw_t)?;
        args["timeout_secs"] = json!(dur.as_secs().max(1));
    }
    let client = open_daemon(ctx)?;
    let (op, _) = submit_and_follow_json(
        ctx,
        &client,
        sw_names::MACHINE_TRANSFER_V1,
        &args,
        None,
        false,
    )?;
    let result = extract_op_result(&op);
    emit_structured_or(ctx, &result, |ctx| {
        writeln_out(
            ctx,
            &format!("Pushed {local} -> {machine}:{remote} (op={})", op.id),
        )
    })
}

/// Executes `sw fs pull`.
pub fn run_pull(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let machine = matches
        .get_one::<String>("machine")
        .map(String::as_str)
        .unwrap_or("");
    let remote = matches
        .get_one::<String>("remote")
        .map(String::as_str)
        .unwrap_or("");
    let local = matches
        .get_one::<String>("local")
        .map(String::as_str)
        .unwrap_or("");
    let mut args = json!({
        "machine": machine,
        "direction": "download",
        "remote_path": remote,
        "local_path": local,
    });
    if let Some(raw_t) = opt_str(matches, "timeout") {
        let dur = parse_timeout_arg(raw_t)?;
        args["timeout_secs"] = json!(dur.as_secs().max(1));
    }
    let client = open_daemon(ctx)?;
    let (op, _) = submit_and_follow_json(
        ctx,
        &client,
        sw_names::MACHINE_TRANSFER_V1,
        &args,
        None,
        false,
    )?;
    let result = extract_op_result(&op);
    emit_structured_or(ctx, &result, |ctx| {
        writeln_out(
            ctx,
            &format!("Pulled {machine}:{remote} -> {local} (op={})", op.id),
        )
    })
}

/// Builds a deterministic `.tar.gz` archive of `root`, skipping `.git`, `node_modules`, `target`,
/// `.venv`, and any `excludes` substrings. Returns `(gzip_bytes, relative_paths, sha256_hex)`.
pub fn build_tar_gz(
    root: &Path,
    excludes: &[String],
    max_raw_bytes: u64,
) -> CliResult<(Vec<u8>, Vec<String>, String)> {
    let mut rel_files = Vec::new();
    let mut raw_total = 0u64;
    for entry in WalkDir::new(root).follow_links(false).sort_by_file_name() {
        let entry = entry.map_err(|e| {
            CliError::new("SW_FS_SYNC_FAILED", format!("walk {}: {e}", root.display()))
        })?;
        let path = entry.path();
        if path == root {
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .map_err(|e| CliError::new("SW_FS_SYNC_FAILED", e.to_string()))?;
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if should_exclude(&rel_str, excludes) {
            continue;
        }
        if entry.file_type().is_file() {
            let meta = entry
                .metadata()
                .map_err(|e| CliError::new("SW_FS_SYNC_FAILED", e.to_string()))?;
            raw_total = raw_total.saturating_add(meta.len());
            if raw_total > max_raw_bytes {
                return Err(CliError::new(
                    "SW_FS_SYNC_TOO_LARGE",
                    format!("sync tree exceeds {max_raw_bytes} byte limit"),
                ));
            }
            rel_files.push(rel_str);
        }
    }

    let mut tar_buf = Vec::new();
    {
        let gz = GzEncoder::new(&mut tar_buf, Compression::default());
        let mut builder = tar::Builder::new(gz);
        for rel_str in &rel_files {
            if !is_safe_rel_path(rel_str) {
                continue;
            }
            let full = root.join(rel_str);
            builder.append_path_with_name(&full, rel_str).map_err(|e| {
                CliError::new("SW_FS_SYNC_FAILED", format!("archive {rel_str}: {e}"))
            })?;
        }
        let gz = builder
            .into_inner()
            .map_err(|e| CliError::new("SW_FS_SYNC_FAILED", format!("finish tar: {e}")))?;
        gz.finish()
            .map_err(|e| CliError::new("SW_FS_SYNC_FAILED", format!("finish gzip: {e}")))?;
    }

    let digest = Sha256::digest(&tar_buf);
    let sha_hex = format_hex(&digest);
    Ok((tar_buf, rel_files, sha_hex))
}

/// Safely extracts a `.tar.gz` archive into `dest`, rejecting path traversal and absolute paths.
pub fn extract_tar_gz_safe(archive_bytes: &[u8], dest: &Path) -> CliResult<Vec<String>> {
    sw_client_cli_core::fs::ensure_dir(dest, 0o755)?;
    let gz = GzDecoder::new(archive_bytes);
    let mut archive = tar::Archive::new(gz);
    let mut extracted = Vec::new();
    let entries = archive
        .entries()
        .map_err(|e| CliError::new("SW_FS_SYNC_FAILED", format!("read tar entries: {e}")))?;
    for entry in entries {
        let mut entry = entry
            .map_err(|e| CliError::new("SW_FS_SYNC_FAILED", format!("read tar entry: {e}")))?;
        let rel = entry
            .path()
            .map_err(|e| CliError::new("SW_FS_SYNC_FAILED", format!("tar entry path: {e}")))?
            .to_string_lossy()
            .replace('\\', "/");
        if !is_safe_rel_path(&rel) {
            return Err(CliError::new(
                "SW_TRANSFER_PATH_UNSAFE",
                format!("refusing unsafe archive path {rel:?}"),
            ));
        }
        let out_path = dest.join(&rel);
        if let Some(parent) = out_path.parent() {
            sw_client_cli_core::fs::ensure_dir(parent, 0o755)?;
        }
        let mut data = Vec::new();
        entry
            .read_to_end(&mut data)
            .map_err(|e| CliError::new("SW_FS_SYNC_FAILED", format!("read {rel}: {e}")))?;
        sw_client_cli_core::fs::write_atomic(&out_path, &data, 0o644, 0o755)?;
        extracted.push(rel);
    }
    Ok(extracted)
}

fn should_exclude(rel: &str, excludes: &[String]) -> bool {
    for part in rel.split('/') {
        if matches!(part, ".git" | "node_modules" | "target" | ".venv") {
            return true;
        }
    }
    excludes
        .iter()
        .any(|pat| !pat.is_empty() && (rel == pat || rel.contains(pat.as_str())))
}

/// Returns true for paths scoped under a workspace root (relative, not `/` or `~`).
pub(crate) fn is_workspace_scoped(path: &str) -> bool {
    !path.starts_with('/') && path != "~" && !path.starts_with("~/")
}

/// Returns true when an octal POSIX mode denies all group/other permissions.
pub(crate) fn is_sensitive_mode(mode: &str) -> bool {
    u32::from_str_radix(mode, 8).is_ok_and(|m| m & 0o077 == 0)
}

/// Streams a file into a running machine over `/v1/terminal/{operation}` without placing file
/// bytes into the persisted Intent arguments, then verifies byte count and SHA-256 before rename.
#[expect(
    clippy::too_many_arguments,
    reason = "direct mirror of Go verifiedUploadRequest"
)]
pub(crate) fn stream_verified_write(
    ctx: &mut CliCtx<'_>,
    client: &sw_client_cli_core::daemon::DaemonClient,
    machine: &str,
    path: &str,
    dir: Option<&str>,
    bytes: &[u8],
    mkdir: bool,
    mode: Option<&str>,
) -> CliResult<(String, String)> {
    let expected_sha = format_hex(&Sha256::digest(bytes));
    let expected_len = bytes.len();
    let mkdir_cmd = if mkdir {
        r#"mkdir -p "$(dirname "$target")""#
    } else {
        ":"
    };
    let chmod_cmd = match mode {
        Some(m) => format!(r#"chmod {m} "$tmp""#),
        None => ":".to_owned(),
    };
    let script = format!(
        r#"set -e
target="$1"; case "$target" in "~") target="$HOME" ;; "~/"*) target="$HOME/${{target#"~/"}}" ;; esac
{mkdir_cmd}
tmp="${{target}}.sw-tmp.$$"
trap 'rm -f "$tmp"' EXIT
(umask 077 && base64 -d > "$tmp")
got_len=$(wc -c < "$tmp" | tr -d '[:space:]')
[ "$got_len" = "$2" ] || {{ echo "byte mismatch got=$got_len want=$2" >&2; exit 65; }}
if command -v sha256sum >/dev/null 2>&1; then got_sha=$(sha256sum "$tmp" | awk '{{print $1}}'); \
elif command -v shasum >/dev/null 2>&1; then got_sha=$(shasum -a 256 "$tmp" | awk '{{print $1}}'); \
else got_sha=$(openssl dgst -sha256 -r "$tmp" | awk '{{print $1}}'); fi
[ "$got_sha" = "$3" ] || {{ echo "sha256 mismatch got=$got_sha want=$3" >&2; exit 65; }}
{chmod_cmd}
mv -f -- "$tmp" "$target"
trap - EXIT
"#
    );
    let mut args = json!({
        "machine": machine,
        "argv": ["sh", "-c", script, "sw-fs-write", path, expected_len.to_string(), expected_sha],
        "stream": true,
    });
    if let Some(d) = dir {
        args["dir"] = json!(d);
    }
    let (op, _) =
        submit_and_follow_json(ctx, client, sw_names::MACHINE_EXEC_V1, &args, None, true)?;
    let b64 = base64::engine::general_purpose::STANDARD;
    for chunk in bytes.chunks(64 * 1024) {
        let frame = json!({ "kind": "stdin", "data_base64": b64.encode(chunk) });
        let body = serde_json::to_vec(&frame)
            .map_err(|e| CliError::new("SW_FS_WRITE_FAILED", format!("encode chunk: {e}")))?;
        let resp = client.raw_post(
            &format!("/v1/terminal/{}", op.id),
            &body,
            &[("content-type", "application/json")],
        )?;
        if resp.status >= 300 {
            return Err(CliError::new(
                "SW_FS_WRITE_FAILED",
                format!("terminal stream write failed (HTTP {})", resp.status),
            ));
        }
    }
    let resp = client.raw_post(
        &format!("/v1/terminal/{}", op.id),
        br#"{"kind":"eof"}"#,
        &[("content-type", "application/json")],
    )?;
    if resp.status >= 300 {
        return Err(CliError::new(
            "SW_FS_WRITE_FAILED",
            format!("terminal stream EOF failed (HTTP {})", resp.status),
        ));
    }
    let settled = client.follow_operation(
        &op.id,
        crate::helpers::follow_opts(ctx),
        &mut ctx.io,
        &ctx.cancel,
    )?;
    let res = extract_op_result(&settled);
    let status = res
        .get("status")
        .or_else(|| res.get("exit_code"))
        .and_then(serde_json::Value::as_i64)
        .unwrap_or(0) as i32;
    if status != 0 {
        let stderr = res
            .get("stderr")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let code = if status == 65 || stderr.contains("mismatch") {
            "SW_FS_WRITE_CHECKSUM_MISMATCH"
        } else {
            "SW_FS_WRITE_FAILED"
        };
        return Err(CliError::new(code, stderr.trim().to_owned()).with_exit_code(status));
    }
    Ok((settled.id, expected_sha))
}

pub(crate) fn format_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}
