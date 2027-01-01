//! Tar/gzip archive packing and daemon-exec file sync helpers for `sw dev` and `sw up`.

use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::Value;
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::daemon::DaemonClient;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::fs::write_atomic;
use sw_client_core::PersistedArguments;

use crate::dev_state::{
    DEV_DELETE_BATCH_MAX_ARGS, is_path_missing_err, normalize_fs_sync_guest_dir,
};
use crate::helpers::{is_safe_rel_path, submit_and_follow_json, submit_typed_and_follow_json};

const MAX_EXEC_ARGS_JSON_BYTES: usize = PersistedArguments::MAX - 1024;

const DEFAULT_SYNC_TIMEOUT_SECS: u64 = 120;
static TEMP_ARCHIVE_SEQ: AtomicU64 = AtomicU64::new(0);

/// RAII guard for a private local temp directory holding one archive pending `machine.transfer.v1`.
struct LocalTempArchive {
    dir: PathBuf,
    path: PathBuf,
}

impl LocalTempArchive {
    fn write(nonce: &str, bytes: &[u8]) -> CliResult<Self> {
        let seq = TEMP_ARCHIVE_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("sw-dev-sync-{}-{seq}-{nonce}", std::process::id()));
        let path = dir.join("archive.tar.gz");
        write_atomic(&path, bytes, 0o600, 0o700)?;
        Ok(Self { dir, path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for LocalTempArchive {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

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
    let sha = sw_client_core::seat_auth::sha256_hex(&tar_gz);
    Ok((tar_gz, raw_bytes, sha))
}

fn run_guest_sh(
    ctx: &mut CliCtx<'_>,
    client: &DaemonClient,
    target: &str,
    argv: Vec<String>,
    stdin: Option<String>,
) -> CliResult<(i32, String, String)> {
    let args = sw_intent_types::machines::MachineExec {
        machine: target.to_owned(),
        argv,
        stdin,
        timeout_seconds: Some(DEFAULT_SYNC_TIMEOUT_SECS),
        ..sw_intent_types::machines::MachineExec::default()
    };
    let (_, body) = submit_typed_and_follow_json(ctx, client, &args, None, false)?;
    let (_, output) = sw_client_cli_core::daemon::exec_result(&body)?;
    Ok((output.exit_code.unwrap_or(0), output.stdout, output.stderr))
}

fn build_batched_exec_argvs(
    target: &str,
    guest_dir: &str,
    cleaned: &[String],
    script: &str,
    arg0: &str,
    max_json_bytes: usize,
) -> CliResult<Vec<Vec<String>>> {
    let base_argv = vec![
        "sh".to_owned(),
        "-c".to_owned(),
        script.to_owned(),
        arg0.to_owned(),
        guest_dir.to_owned(),
    ];
    let base_args = sw_intent_types::machines::MachineExec {
        machine: target.to_owned(),
        argv: base_argv.clone(),
        timeout_seconds: Some(DEFAULT_SYNC_TIMEOUT_SECS),
        ..sw_intent_types::machines::MachineExec::default()
    };
    let base_len = serde_json::to_vec(&base_args)
        .map_err(|e| CliError::new("SW_DEV_SYNC_FAILED", format!("encode exec args: {e}")))?
        .len();

    let mut batches = Vec::new();
    let mut idx = 0usize;
    while idx < cleaned.len() {
        let mut count = 0usize;
        let mut encoded_len = base_len;
        while idx + count < cleaned.len() && count < DEV_DELETE_BATCH_MAX_ARGS {
            let item = &cleaned[idx + count];
            let item_len = serde_json::to_vec(item)
                .map_err(|e| CliError::new("SW_DEV_SYNC_FAILED", format!("encode path: {e}")))?
                .len()
                + 1;
            if encoded_len + item_len > max_json_bytes {
                if count == 0 {
                    return Err(CliError::new(
                        "SW_DEV_SYNC_FAILED",
                        format!(
                            "guest path {item:?} exceeds maximum command argument size ({} > {max_json_bytes})",
                            encoded_len + item_len
                        ),
                    ));
                }
                break;
            }
            encoded_len += item_len;
            count += 1;
        }
        let mut argv = base_argv.clone();
        argv.extend_from_slice(&cleaned[idx..idx + count]);
        idx += count;
        batches.push(argv);
    }
    Ok(batches)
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
    let batches = build_batched_exec_argvs(
        target,
        &guest_dir,
        &cleaned,
        script,
        arg0,
        MAX_EXEC_ARGS_JSON_BYTES,
    )?;
    for argv in batches {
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

/// Builds the guest shell script that verifies and extracts a synced archive.
/// `-m` prevents tar from restoring the archive's deterministic 1970 mtimes, so edited
/// files are always newer than existing build artifacts such as `target/`.
fn guest_extract_script() -> String {
    format!(
        "set -e\n{GUEST_TARGET_PREFIX}\nnonce=\"$2\"\ncase \"$target\" in -*) target=\"./$target\" ;; esac\n\
archive=\"$3\"\n\
stage=\"\"\n\
stage_owned=0\n\
sw_cleanup() {{ rm -f \"$archive\" \"$archive.ok\" || :; if [ \"$stage_owned\" = 1 ] && [ -n \"$stage\" ]; then chmod -R u+w \"$stage\" 2>/dev/null || :; rm -rf \"$stage\" || :; fi; :; }}\n\
trap sw_cleanup EXIT\n\
got_bytes=$(wc -c < \"$archive\" | tr -d '[:space:]')\n\
[ \"$got_bytes\" = \"$4\" ] || {{ echo \"sw dev sync: byte mismatch got=$got_bytes want=$4\" >&2; exit 65; }}\n\
tmp=\"$archive\"\n{GUEST_SHA256_SNIPPET}\n\
[ \"$got_sha\" = \"$5\" ] || {{ echo \"sw dev sync: sha256 mismatch got=$got_sha want=$5\" >&2; exit 65; }}\n\
if [ -d \"$target\" ]; then merge=1; stage=\"$target/.sw-sync.$nonce.$$\"; \
else [ ! -e \"$target\" ] && [ ! -L \"$target\" ] || {{ echo \"sw dev sync: $target is not a directory\" >&2; exit 1; }}; merge=0; mkdir -p \"$(dirname \"$target\")\"; stage=\"$target.sw-sync.$nonce.$$\"; fi\n\
mkdir \"$stage\"\n\
stage_owned=1\n\
(gzip -dc < \"$archive\" && : > \"$archive.ok\") | (umask 0 && exec tar -x -m -o -f - -C \"$stage\")\n\
[ -f \"$archive.ok\" ] || {{ echo \"sw dev sync: gzip decompression failed\" >&2; exit 1; }}\n\
if [ \"$merge\" = 0 ]; then mv \"$stage\" \"$target\"; stage=\"\"; stage_owned=0; else cp -RPp \"$stage\"/. \"$target\"/; fi\n"
    )
}

const DEV_REUSE_POLL_MS: u64 = 250;
const DEV_REUSE_SETTLE_TIMEOUT_MS: i64 = 30_000;
const DEV_REUSE_START_TIMEOUT_MS: i64 = 120_000;

fn is_transient_reuse_state(observed: &str) -> bool {
    matches!(observed, "moving" | "stopping" | "starting")
}

fn is_stopped_reuse_state(observed: &str) -> bool {
    matches!(
        observed,
        "stopped" | "sleeping" | "suspended" | "defined" | "snapshot"
    )
}

/// Resolves a reusable machine and waits until it is running, starting it when stopped.
/// Returns `Ok(None)` when no machine exists yet so the caller should create one.
pub fn reuse_ready_machine(
    ctx: &mut CliCtx<'_>,
    client: &DaemonClient,
    target: &str,
) -> CliResult<Option<String>> {
    use sw_client_core::{HostClock as _, SystemClock};
    let mut existing =
        match sw_client_cli_core::daemon::machines::resolve_workspace(client, Some(target)) {
            Ok(m) => m,
            Err(err)
                if err.code == "SW_MACHINE_NOT_FOUND"
                    || err.code == "SW_WORKSPACE_TARGET_REQUIRED" =>
            {
                return Ok(None);
            }
            Err(err) => return Err(err),
        };
    let mut deadline = SystemClock
        .now_ms()
        .saturating_add(DEV_REUSE_SETTLE_TIMEOUT_MS);
    let mut started = false;
    loop {
        let observed = existing.observed.as_str();
        if observed == "running" {
            return Ok(Some(existing.machine));
        }
        if !started && is_stopped_reuse_state(observed) {
            let mut start_args = existing.intent_args();
            if let Some(g) = existing.generation {
                start_args.insert("resource_generation".to_owned(), Value::from(g));
            }
            submit_and_follow_json(
                ctx,
                client,
                sw_names::MACHINE_START_V1,
                &Value::Object(start_args),
                None,
                false,
            )?;
            started = true;
            deadline = SystemClock
                .now_ms()
                .saturating_add(DEV_REUSE_START_TIMEOUT_MS);
        } else if !is_transient_reuse_state(observed) && !is_stopped_reuse_state(observed) {
            return Err(CliError::new(
                "SW_DEV_MACHINE_NOT_READY",
                format!(
                    "sandbox {} is {observed}; cannot reuse it",
                    existing.machine
                ),
            ));
        }
        if SystemClock.now_ms() >= deadline {
            return Err(CliError::new(
                "SW_DEV_MACHINE_NOT_READY",
                format!(
                    "sandbox {} stayed {observed} while waiting to reuse it",
                    existing.machine
                ),
            )
            .with_hint("wait a moment and retry `sw dev up --reuse`"));
        }
        SystemClock.sleep_ms(DEV_REUSE_POLL_MS);
        existing = sw_client_cli_core::daemon::machines::resolve_workspace(client, Some(target))?;
    }
}

/// Packs `files` into `.tar.gz`, uploads it via `machine.transfer.v1`, and extracts it on
/// `target` with a bounded `machine.exec.v1` script that cleans up the remote archive on exit.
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
    let local_archive = LocalTempArchive::write(nonce, &archive)?;
    let seq = TEMP_ARCHIVE_SEQ.fetch_add(1, Ordering::Relaxed);
    let remote_archive = format!("/tmp/.sw-sync-{}-{seq}-{nonce}.tar.gz", std::process::id());
    let transfer_args = sw_intent_types::machines::MachineTransfer {
        machine: target.to_owned(),
        direction: "upload".to_owned(),
        local_path: local_archive.path().to_string_lossy().into_owned(),
        remote_path: remote_archive.clone(),
        mode: Some(0o600),
        ..sw_intent_types::machines::MachineTransfer::default()
    };
    submit_typed_and_follow_json(ctx, client, &transfer_args, None, false)?;

    let extract_script = guest_extract_script();
    let total_len = archive.len().to_string();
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
            remote_archive,
            total_len,
            sha256.clone(),
        ],
        None,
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

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    use serde_json::json;

    use sw_client_cli_core::context::{CliCtx, CliIo};
    use sw_client_cli_core::output::Format;
    use sw_client_cli_core::process::{CommandRunner as _, CommandSpec, ExecRunner};
    use sw_client_core::PersistedArguments;

    use super::*;
    use crate::tests_dev::MockDaemon;

    #[test]
    fn sync_files_over_daemon_uses_transfer_not_inline_base64() {
        let dir = tempfile::tempdir().expect("tempdir");
        let repo = dir.path().join("repo");
        fs::create_dir_all(&repo).expect("mkdir repo");
        // Write > 32 KiB of varied content so an inline base64 payload would exceed PersistedArguments::MAX.
        let mut payload = Vec::with_capacity(48 * 1024);
        let mut state: u32 = 0x1234_5678;
        for _ in 0..(48 * 1024) {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            payload.push((state >> 24) as u8);
        }
        sw_client_cli_core::fs::write_atomic(&repo.join("blob.bin"), &payload, 0o644, 0o755)
            .expect("write blob");

        let srv = MockDaemon::start(
            dir.path(),
            "dev-sync.sock",
            vec![json!({
                "machine": "docker/m1",
                "provider_instance": "docker",
                "fleet": { "name": "m1", "provider": "docker" },
                "observed": "running"
            })],
        );
        let client = DaemonClient::open(&srv.paths).expect("client");
        let mut stdin = std::io::empty();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut ctx = CliCtx {
            opts: sw_client_cli_core::context::GlobalOptions {
                format: Format::Json,
                output: "json".to_owned(),
                no_color: true,
                ..sw_client_cli_core::context::GlobalOptions::default()
            },
            daemon: srv.paths.clone(),
            runner: Arc::new(ExecRunner),
            io: CliIo::new(&mut stdin, &mut stdout, &mut stderr),
            cancel: Arc::new(AtomicBool::new(false)),
        };

        let summary = sync_files_over_daemon(
            &mut ctx,
            &client,
            "docker/m1",
            "~/work",
            &repo,
            &["blob.bin".to_owned()],
        )
        .expect("sync should succeed");
        assert_eq!(summary.files, 1);
        assert_eq!(summary.bytes, payload.len() as u64);

        let intents = srv.captured_intents();
        assert_eq!(intents.len(), 2);

        let (transfer_cap, transfer_args) = &intents[0];
        assert_eq!(transfer_cap, sw_names::MACHINE_TRANSFER_V1);
        assert_eq!(transfer_args["direction"], "upload");
        assert_eq!(transfer_args["machine"], "docker/m1");
        let local_path = transfer_args["local_path"].as_str().expect("local_path");
        let remote_path = transfer_args["remote_path"].as_str().expect("remote_path");
        assert!(remote_path.starts_with("/tmp/.sw-sync-"));
        assert!(
            !Path::new(local_path).exists(),
            "local temp archive should be cleaned up on drop"
        );

        let (exec_cap, exec_args) = &intents[1];
        assert_eq!(exec_cap, sw_names::MACHINE_EXEC_V1);
        assert!(
            exec_args.get("stdin").is_none(),
            "must not inline base64 stdin"
        );
        let exec_json = serde_json::to_string(exec_args).expect("encode exec args");
        assert!(
            exec_json.len() <= PersistedArguments::MAX,
            "exec args must stay bounded ({} > {})",
            exec_json.len(),
            PersistedArguments::MAX
        );
        let argv = exec_args["argv"].as_array().expect("argv");
        assert!(argv.iter().any(|v| v.as_str() == Some(remote_path)));
        let script = argv[2].as_str().expect("script");
        assert!(script.contains("trap sw_cleanup EXIT"));
    }

    #[test]
    fn guest_extract_script_uses_fresh_mtimes_and_succeeds_on_fresh_target() {
        let dir = tempfile::tempdir().expect("tempdir");
        let repo = dir.path().join("repo");
        fs::create_dir_all(repo.join("src")).expect("mkdir repo");
        sw_client_cli_core::fs::write_atomic(
            &repo.join("src/main.rs"),
            b"fn main() {}\n",
            0o644,
            0o755,
        )
        .expect("write source");
        let files = vec!["src/main.rs".to_owned()];
        let (archive, _raw_bytes, sha) = pack_files_tar_gz(&repo, &files).expect("pack");
        let archive_path = dir.path().join("sync.tar.gz");
        sw_client_cli_core::fs::write_atomic(&archive_path, &archive, 0o600, 0o700)
            .expect("write archive");
        let script = guest_extract_script();
        assert!(
            script.contains("tar -x -m -o -f - -C"),
            "guest extract must pass -m to tar: {script}"
        );
        let home = dir.path().join("home");
        fs::create_dir_all(&home).expect("mkdir home");
        let spec = CommandSpec::new("sh")
            .args([
                "-c".to_owned(),
                script,
                "sw-dev-sync".to_owned(),
                "~/workspace/repo".to_owned(),
                sha[..16].to_owned(),
                archive_path.display().to_string(),
                archive.len().to_string(),
                sha,
            ])
            .env("HOME", &home);
        let out = ExecRunner.run(&spec).expect("run extract script");
        assert!(
            out.success,
            "fresh-target sync failed: code={} stderr={}",
            out.code,
            String::from_utf8_lossy(&out.stderr)
        );
        let target = home.join("workspace/repo");
        assert_eq!(
            fs::read_to_string(target.join("src/main.rs")).expect("read synced"),
            "fn main() {}\n"
        );
        let mtime = fs::metadata(target.join("src/main.rs"))
            .expect("metadata")
            .modified()
            .expect("mtime")
            .duration_since(std::time::UNIX_EPOCH)
            .expect("epoch")
            .as_secs();
        assert!(
            mtime > 86_400,
            "synced file kept stale archive mtime {mtime}"
        );
        assert!(!archive_path.exists(), "cleanup should remove archive");
        let leftovers: Vec<_> = fs::read_dir(home.join("workspace"))
            .expect("read workspace")
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().contains(".sw-sync."))
            .collect();
        assert!(leftovers.is_empty(), "leftover stage dirs: {leftovers:?}");
    }

    #[test]
    fn delete_remote_files_batches_250_long_paths_under_persisted_arguments_max() {
        let dir = tempfile::tempdir().expect("tempdir");
        let srv = MockDaemon::start(dir.path(), "dev-delete-batch.sock", vec![]);
        let client = DaemonClient::open(&srv.paths).expect("client");
        let mut stdin = std::io::empty();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut ctx = CliCtx {
            opts: sw_client_cli_core::context::GlobalOptions {
                format: Format::Json,
                output: "json".to_owned(),
                no_color: true,
                ..sw_client_cli_core::context::GlobalOptions::default()
            },
            daemon: srv.paths.clone(),
            runner: Arc::new(ExecRunner),
            io: CliIo::new(&mut stdin, &mut stdout, &mut stderr),
            cancel: Arc::new(AtomicBool::new(false)),
        };

        let paths: Vec<String> = (0..250)
            .map(|i| format!("dir/{:03}/{}", i, "x".repeat(72)))
            .collect();
        assert!(paths.iter().all(|p| p.len() == 80));

        delete_remote_files(&mut ctx, &client, "docker/m1", "~/work", &paths)
            .expect("batched delete should succeed");

        let intents = srv.captured_intents();
        assert!(intents.len() >= 2, "expected multiple batches");
        let mut seen = std::collections::BTreeSet::new();
        for (cap, args) in &intents {
            assert_eq!(cap, sw_names::MACHINE_EXEC_V1);
            let encoded = serde_json::to_vec(args).expect("encode exec args");
            assert!(
                encoded.len() <= PersistedArguments::MAX,
                "batch exceeded PersistedArguments::MAX ({} > {})",
                encoded.len(),
                PersistedArguments::MAX
            );
            assert!(
                encoded.len() <= MAX_EXEC_ARGS_JSON_BYTES,
                "batch exceeded budget ({} > {})",
                encoded.len(),
                MAX_EXEC_ARGS_JSON_BYTES
            );
            let argv = args["argv"].as_array().expect("argv");
            for item in &argv[5..] {
                seen.insert(item.as_str().expect("path str").to_owned());
            }
        }
        assert_eq!(seen.len(), 250);
    }
}
