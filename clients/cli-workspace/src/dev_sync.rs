//! Tar/gzip archive packing and daemon-exec file sync helpers for `sw dev` and `sw up`.

use std::fs;
use std::io::Read as _;
use std::path::Path;

use base64::Engine as _;
use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::daemon::DaemonClient;
use sw_client_cli_core::error::{CliError, CliResult};

use crate::dev_state::{
    DEV_DELETE_BATCH_MAX_ARGS, DEV_DELETE_BATCH_MAX_BYTES, is_path_missing_err,
    normalize_fs_sync_guest_dir,
};
use crate::fs_sync::format_hex;
use crate::helpers::{extract_op_result, is_safe_rel_path, submit_and_follow_json};

const SINGLE_CALL_MAX_BYTES: usize = 2 * 1024 * 1024;
const DEFAULT_SYNC_TIMEOUT_SECS: u64 = 120;

const GUEST_TARGET_PREFIX: &str = r#"target="$1"; case "$target" in "~") target="$HOME" ;; "~/"*) target="$HOME/${target#"~/"}" ;; esac; "#;

const GUEST_SHA256_SNIPPET: &str = r#"if command -v sha256sum >/dev/null 2>&1; then got_sha=$(sha256sum "$tmp" | awk '{print $1}'); elif command -v shasum >/dev/null 2>&1; then got_sha=$(shasum -a 256 "$tmp" | awk '{print $1}'); else got_sha=$(openssl dgst -sha256 -r "$tmp" | awk '{print $1}'); fi"#;

/// Summary of an archive transfer to the guest.
#[derive(Debug, Default, Clone)]
pub struct SyncArchiveSummary {
    pub files: usize,
    pub bytes: u64,
    pub sha256: String,
}

/// Packs selected regular files and symlinks into a gzipped tar archive.
pub fn pack_files_tar_gz(repo_root: &Path, files: &[String]) -> CliResult<(Vec<u8>, u64, String)> {
    let mut tar_gz = Vec::new();
    let mut raw_bytes = 0u64;
    {
        let gz = GzEncoder::new(&mut tar_gz, Compression::default());
        let mut builder = tar::Builder::new(gz);
        builder.follow_symlinks(false);
        for rel in files {
            if !is_safe_rel_path(rel) {
                return Err(CliError::new(
                    "SW_DEV_SYNC_FAILED",
                    format!("unsafe relative archive path {rel:?}"),
                ));
            }
            let full = repo_root.join(rel);
            let meta = match fs::symlink_metadata(&full) {
                Ok(m) => m,
                Err(e) if is_path_missing_err(&e) => continue,
                Err(e) => {
                    return Err(CliError::new(
                        "SW_DEV_SYNC_FAILED",
                        format!("stat {rel}: {e}"),
                    ));
                }
            };
            if meta.is_dir() {
                continue;
            }
            if meta.file_type().is_symlink() {
                let link_target = fs::read_link(&full).map_err(|e| {
                    CliError::new("SW_DEV_SYNC_FAILED", format!("readlink {rel}: {e}"))
                })?;
                let mut hdr = tar::Header::new_gnu();
                hdr.set_entry_type(tar::EntryType::Symlink);
                hdr.set_size(0);
                hdr.set_mode(0o777);
                hdr.set_cksum();
                builder
                    .append_link(&mut hdr, rel, &link_target)
                    .map_err(|e| {
                        CliError::new("SW_DEV_SYNC_FAILED", format!("archive symlink {rel}: {e}"))
                    })?;
            } else if meta.is_file() {
                let mut data = Vec::new();
                fs::File::open(&full)
                    .and_then(|mut f| f.read_to_end(&mut data))
                    .map_err(|e| CliError::new("SW_DEV_SYNC_FAILED", format!("read {rel}: {e}")))?;
                raw_bytes = raw_bytes.saturating_add(data.len() as u64);
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(data.len() as u64);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    hdr.set_mode(meta.permissions().mode() & 0o777);
                }
                #[cfg(not(unix))]
                hdr.set_mode(0o644);
                hdr.set_cksum();
                builder
                    .append_data(&mut hdr, rel, data.as_slice())
                    .map_err(|e| {
                        CliError::new("SW_DEV_SYNC_FAILED", format!("archive file {rel}: {e}"))
                    })?;
            }
        }
        let gz = builder
            .into_inner()
            .map_err(|e| CliError::new("SW_DEV_SYNC_FAILED", format!("finish tar: {e}")))?;
        gz.finish()
            .map_err(|e| CliError::new("SW_DEV_SYNC_FAILED", format!("finish gzip: {e}")))?;
    }
    let sha = format_hex(&Sha256::digest(&tar_gz));
    Ok((tar_gz, raw_bytes, sha))
}

fn run_guest_sh(
    ctx: &mut CliCtx<'_>,
    client: &DaemonClient,
    target: &str,
    argv: Vec<String>,
    stdin: Option<String>,
) -> CliResult<(i32, String, String)> {
    let mut args = json!({
        "machine": target,
        "argv": argv,
        "timeout_seconds": DEFAULT_SYNC_TIMEOUT_SECS,
    });
    if let Some(s) = stdin {
        args["stdin"] = json!(s);
    }
    let (op, _) =
        submit_and_follow_json(ctx, client, sw_names::MACHINE_EXEC_V1, &args, None, false)?;
    let res = extract_op_result(&op);
    let status = res
        .get("status")
        .or_else(|| res.get("exit_code"))
        .and_then(Value::as_i64)
        .unwrap_or(0) as i32;
    let stdout = res
        .get("stdout")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let stderr = res
        .get("stderr")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    Ok((status, stdout, stderr))
}

fn run_batched_guest_path_script(
    ctx: &mut CliCtx<'_>,
    client: &DaemonClient,
    target: &str,
    repo_dir: &str,
    paths: &[String],
    script: &str,
    arg0: &str,
) -> CliResult<()> {
    if paths.is_empty() {
        return Ok(());
    }
    let guest_dir = normalize_fs_sync_guest_dir(repo_dir)?;
    let mut cleaned: Vec<String> = Vec::with_capacity(paths.len());
    for raw in paths {
        if !is_safe_rel_path(raw) {
            return Err(CliError::new(
                "SW_DEV_SYNC_FAILED",
                format!("unsafe relative guest path {raw:?}"),
            ));
        }
        cleaned.push(raw.clone());
    }
    cleaned.sort();
    cleaned.dedup();
    let mut idx = 0;
    while idx < cleaned.len() {
        let mut count = 0usize;
        let mut bytes = 0usize;
        while idx + count < cleaned.len() && count < DEV_DELETE_BATCH_MAX_ARGS {
            let next = bytes + cleaned[idx + count].len() + 1;
            if count > 0 && next > DEV_DELETE_BATCH_MAX_BYTES {
                break;
            }
            bytes = next;
            count += 1;
        }
        let mut argv = vec![
            "sh".to_owned(),
            "-c".to_owned(),
            script.to_owned(),
            arg0.to_owned(),
            guest_dir.clone(),
        ];
        argv.extend_from_slice(&cleaned[idx..idx + count]);
        idx += count;
        let (status, _, stderr) = run_guest_sh(ctx, client, target, argv, None)?;
        if status != 0 {
            let msg = if stderr.trim().is_empty() {
                format!("{arg0} exited with status {status}")
            } else {
                stderr.trim().to_owned()
            };
            return Err(CliError::new("SW_DEV_SYNC_FAILED", msg).with_exit_code(status));
        }
    }
    Ok(())
}

/// Clears remote file/directory type conflicts before extracting uploaded paths.
pub fn prepare_remote_upload_targets(
    ctx: &mut CliCtx<'_>,
    client: &DaemonClient,
    target: &str,
    repo_dir: &str,
    paths: &[String],
) -> CliResult<()> {
    let script = format!(
        "set -e\n{GUEST_TARGET_PREFIX}\n{}",
        r#"case "$target" in -*) target="./$target" ;; esac
shift
[ -d "$target" ] || exit 0
for rel in "$@"; do
  [ -n "$rel" ] || continue
  cur="$target"
  rest="$rel"
  skip=0
  while :; do
    case "$rest" in
      */*)
        seg="${rest%%/*}"
        rest="${rest#*/}"
        cur="$cur/$seg"
        if [ -L "$cur" ] || { [ -e "$cur" ] && [ ! -d "$cur" ]; }; then
          rm -f -- "$cur"; skip=1; break
        fi
        [ -d "$cur" ] || { skip=1; break; }
        ;;
      *) break ;;
    esac
  done
  [ "$skip" = 0 ] || continue
  full="$target/$rel"
  if [ -d "$full" ] && [ ! -L "$full" ]; then
    chmod -R u+w -- "$full" 2>/dev/null || :
    rm -rf -- "$full"
  fi
done
"#
    );
    run_batched_guest_path_script(
        ctx,
        client,
        target,
        repo_dir,
        paths,
        &script,
        "sw-dev-sync-prepare",
    )
}

/// Deletes synced files removed locally without traversing symlinks or removing directories.
pub fn delete_remote_files(
    ctx: &mut CliCtx<'_>,
    client: &DaemonClient,
    target: &str,
    repo_dir: &str,
    paths: &[String],
) -> CliResult<()> {
    let script = format!(
        "set -e\n{GUEST_TARGET_PREFIX}\n{}",
        r#"case "$target" in -*) target="./$target" ;; esac
shift
[ -d "$target" ] || exit 0
for rel in "$@"; do
  [ -n "$rel" ] || continue
  cur="$target"; rest="$rel"; skip=0
  while :; do
    case "$rest" in
      */*) seg="${rest%%/*}"; rest="${rest#*/}"; cur="$cur/$seg"; [ -L "$cur" ] && { skip=1; break; } ;;
      *) break ;;
    esac
  done
  [ "$skip" = 0 ] || continue
  full="$target/$rel"
  if [ -L "$full" ] || { [ -e "$full" ] && [ ! -d "$full" ]; }; then
    rm -f -- "$full"
    parent="${rel%/*}"
    while [ "$parent" != "$rel" ] && [ -n "$parent" ]; do
      rmdir -- "$target/$parent" 2>/dev/null || break
      next="${parent%/*}"; [ "$next" = "$parent" ] && break; parent="$next"
    done
  fi
done
"#
    );
    run_batched_guest_path_script(
        ctx,
        client,
        target,
        repo_dir,
        paths,
        &script,
        "sw-dev-sync-delete",
    )
}

/// Packs `files` into `.tar.gz` and installs them into `repo_dir` on `target` via daemon exec.
pub fn sync_files_over_daemon(
    ctx: &mut CliCtx<'_>,
    client: &DaemonClient,
    target: &str,
    repo_dir: &str,
    repo_root: &Path,
    files: &[String],
) -> CliResult<SyncArchiveSummary> {
    if files.is_empty() {
        return Ok(SyncArchiveSummary::default());
    }
    let guest_dir = normalize_fs_sync_guest_dir(repo_dir)?;
    let (archive, raw_bytes, sha256) = pack_files_tar_gz(repo_root, files)?;
    let nonce = &sha256[..16];
    let extract_script = format!(
        "set -e\n{GUEST_TARGET_PREFIX}\nnonce=\"$2\"\ncase \"$target\" in -*) target=\"./$target\" ;; esac\n\
if [ \"$3\" = - ]; then archive=\"${{TMPDIR:-/tmp}}/.sw-sync-$nonce.tar.gz\"; else archive=\"$3\"; fi\n\
stage=\"\"\n\
sw_cleanup() {{ rm -f \"$archive\" \"$archive.ok\" || :; [ -n \"$stage\" ] && {{ chmod -R u+w \"$stage\" 2>/dev/null || :; rm -rf \"$stage\" || :; }}; }}\n\
trap sw_cleanup EXIT\n\
if [ \"$3\" = - ]; then (umask 077 && base64 -d > \"$archive\"); fi\n\
got_bytes=$(wc -c < \"$archive\" | tr -d '[:space:]')\n\
[ \"$got_bytes\" = \"$4\" ] || {{ echo \"sw dev sync: byte mismatch got=$got_bytes want=$4\" >&2; exit 65; }}\n\
tmp=\"$archive\"\n{GUEST_SHA256_SNIPPET}\n\
[ \"$got_sha\" = \"$5\" ] || {{ echo \"sw dev sync: sha256 mismatch got=$got_sha want=$5\" >&2; exit 65; }}\n\
if [ -d \"$target\" ]; then merge=1; stage=\"$target/.sw-sync.$nonce\"; \
else [ ! -e \"$target\" ] && [ ! -L \"$target\" ] || {{ echo \"sw dev sync: $target is not a directory\" >&2; exit 1; }}; merge=0; mkdir -p \"$(dirname \"$target\")\"; stage=\"$target.sw-sync.$nonce\"; fi\n\
mkdir \"$stage\"\n\
(gzip -dc < \"$archive\" && : > \"$archive.ok\") | (umask 0 && exec tar -x -o -f - -C \"$stage\")\n\
[ -f \"$archive.ok\" ] || {{ echo \"sw dev sync: gzip decompression failed\" >&2; exit 1; }}\n\
if [ \"$merge\" = 0 ]; then mv \"$stage\" \"$target\"; stage=\"\"; else cp -RPp \"$stage\"/. \"$target\"/; fi\n"
    );
    let b64 = base64::engine::general_purpose::STANDARD;
    let total_len = archive.len().to_string();
    let (archive_arg, stdin) = if archive.len() <= SINGLE_CALL_MAX_BYTES {
        ("-".to_owned(), Some(b64.encode(&archive)))
    } else {
        let remote_tmp = format!("/tmp/.sw-sync-{nonce}.tar.gz");
        let (init_st, _, init_err) = run_guest_sh(
            ctx,
            client,
            target,
            vec![
                "sh".to_owned(),
                "-c".to_owned(),
                "umask 077 && : > \"$1\"".to_owned(),
                "sw-dev-sync-init".to_owned(),
                remote_tmp.clone(),
            ],
            None,
        )?;
        if init_st != 0 {
            return Err(CliError::new(
                "SW_DEV_SYNC_FAILED",
                format!("init remote archive failed: {}", init_err.trim()),
            ));
        }
        for chunk in archive.chunks(SINGLE_CALL_MAX_BYTES) {
            let (st, _, err) = run_guest_sh(
                ctx,
                client,
                target,
                vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    "base64 -d >> \"$1\"".to_owned(),
                    "sw-dev-sync-chunk".to_owned(),
                    remote_tmp.clone(),
                ],
                Some(b64.encode(chunk)),
            )?;
            if st != 0 {
                return Err(CliError::new(
                    "SW_DEV_SYNC_FAILED",
                    format!("upload archive chunk failed: {}", err.trim()),
                ));
            }
        }
        (remote_tmp, None)
    };
    let (status, _, stderr) = run_guest_sh(
        ctx,
        client,
        target,
        vec![
            "sh".to_owned(),
            "-c".to_owned(),
            extract_script,
            "sw-dev-sync".to_owned(),
            guest_dir,
            nonce.to_owned(),
            archive_arg,
            total_len,
            sha256.clone(),
        ],
        stdin,
    )?;
    if status != 0 {
        let msg = if stderr.trim().is_empty() {
            format!("remote sync failed with status {status}")
        } else {
            format!("remote sync failed: {}", stderr.trim())
        };
        return Err(CliError::new("SW_DEV_SYNC_FAILED", msg).with_exit_code(status));
    }
    Ok(SyncArchiveSummary {
        files: files.len(),
        bytes: raw_bytes,
        sha256,
    })
}
