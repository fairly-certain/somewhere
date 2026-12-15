//! Universal [`FileTransfer`] fallback over any [`Executor`].
//!
//! Uses only POSIX `sh`, `dd`, `base64`, `sha256sum`/`shasum`/`openssl`, `stat`/`wc`, `chmod`,
//! `mv`, and `rm` so every exec-capable provider supports bounded-range downloads, chunked
//! staged uploads, SHA-256 verification, and symlink-safe atomic publication.

use std::sync::Arc;

use jiff::SignedDuration;

use crate::error::{ProviderError, ProviderRefusal, reason};
use crate::file_transfer::{
    AbortStagedRequest, CommitStagedReply, CommitStagedRequest, DownloadRangeReply,
    DownloadRangeRequest, FileTransfer, FileTransferReply, MAX_TRANSFER_CHUNK_BYTES,
    StageWriteReply, StageWriteRequest, TransferEntryKind, TransferFuture, TransferStatReply,
    TransferStatRequest, normalize_sha256_hex, sha256_hex, validate_stage_id,
    validate_transfer_mode, validate_transfer_path,
};
use crate::identity::{Action, MachineState};
use crate::run::{ExecChunk, RunReply, RunRequest};
use crate::traits::{Executor, OperationContext};
use crate::transfer::{DEFAULT_EXEC_CHUNK_BYTES, TransferCapabilities, reason as transfer_reason};

/// Serves [`FileTransfer`] over any instance's [`Executor`].
#[derive(Clone)]
pub struct ExecutorTransferFallback {
    executor: Arc<dyn Executor>,
    max_chunk_bytes: u64,
}

impl std::fmt::Debug for ExecutorTransferFallback {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExecutorTransferFallback")
            .field("max_chunk_bytes", &self.max_chunk_bytes)
            .finish_non_exhaustive()
    }
}

impl ExecutorTransferFallback {
    pub fn new(executor: Arc<dyn Executor>) -> Self {
        Self {
            executor,
            max_chunk_bytes: DEFAULT_EXEC_CHUNK_BYTES,
        }
    }

    #[must_use]
    pub fn with_max_chunk_bytes(mut self, max_chunk_bytes: u64) -> Self {
        self.max_chunk_bytes = max_chunk_bytes.clamp(1, MAX_TRANSFER_CHUNK_BYTES);
        self
    }

    async fn run_script(
        &self,
        op: &OperationContext,
        machine: &str,
        script: &str,
        args: Vec<String>,
        stdin: Option<Vec<u8>>,
    ) -> Result<Result<(i32, Vec<u8>, Vec<u8>), MachineState>, ProviderError> {
        let mut argv = Vec::with_capacity(3 + args.len());
        argv.push("sh".to_owned());
        argv.push("-c".to_owned());
        argv.push(script.to_owned());
        argv.push("sw-transfer".to_owned());
        argv.extend(args);
        let mut request = RunRequest::home(machine, argv, SignedDuration::from_secs(60));
        if let Some(bytes) = stdin {
            request = request.with_stdin(bytes);
        }
        let reply = self.executor.run(op, request).await?;
        let mut session = match reply {
            RunReply::Ran(session) => session,
            RunReply::NotRunning { state } => return Ok(Err(state)),
        };
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut status = 0;
        let mut truncated = false;
        while let Some(chunk) = session.stream.next().await {
            match chunk? {
                ExecChunk::Stdout(bytes) => stdout.extend_from_slice(&bytes),
                ExecChunk::Stderr(bytes) => stderr.extend_from_slice(&bytes),
                ExecChunk::Truncated => truncated = true,
                ExecChunk::Exit(code) => status = code,
            }
        }
        if truncated {
            return Err(ProviderRefusal::new(
                transfer_reason::SW_BROKER_BODY_LIMIT,
                "transfer fallback command output was truncated by the provider",
            )
            .action(Action::EXEC)
            .resource(machine)
            .into());
        }
        Ok(Ok((status, stdout, stderr)))
    }
}

/// POSIX helper that checks every path component of `$1` (absolute or relative to `$PWD`) for
/// symlinks. Exits 77 if any component is a symlink.
const CHECK_NO_LINKS: &str = concat!(
    "check_no_links(){ ",
    "p=$1; ",
    "case \"$p\" in ",
    "/*) acc=''; rest=${p#/};; ",
    "*) acc='.'; rest=$p;; ",
    "esac; ",
    "while [ -n \"$rest\" ]; do ",
    "case \"$rest\" in */*) seg=${rest%%/*}; rest=${rest#*/};; *) seg=$rest; rest='';; esac; ",
    "[ -z \"$seg\" ] || [ \"$seg\" = '.' ] && continue; ",
    "if [ -z \"$acc\" ]; then acc=\"/$seg\"; else acc=\"$acc/$seg\"; fi; ",
    "[ -L \"$acc\" ] && return 1; ",
    "done; return 0; }; ",
    "check_parent_links(){ case \"$1\" in */*) check_no_links \"${1%/*}\";; *) return 0;; esac; }; ",
    "hash_file(){ ",
    "if command -v sha256sum >/dev/null 2>&1; then sha256sum -- \"$1\" | awk '{print $1}'; ",
    "elif command -v shasum >/dev/null 2>&1; then shasum -a 256 -- \"$1\" | awk '{print $1}'; ",
    "else openssl dgst -sha256 \"$1\" | awk '{print $NF}'; fi; }; ",
    "file_mode(){ ",
    "stat -c '%a' -- \"$1\" 2>/dev/null || stat -f '%Lp' -- \"$1\" 2>/dev/null || printf '600'; }; ",
    "stage_path(){ ",
    "p=$1; id=$2; ",
    "case \"$p\" in ",
    "/*) d=${p%/*}; [ -z \"$d\" ] && d='/'; printf '%s/.sw-stage-%s.tmp' \"$d\" \"$id\";; ",
    "*/*) printf '%s/.sw-stage-%s.tmp' \"${p%/*}\" \"$id\";; ",
    "*) printf '.sw-stage-%s.tmp' \"$id\";; ",
    "esac; }; "
);

const STAT_SCRIPT: &str = concat!(
    "set -e; ",
    "check_no_links(){ ",
    "p=$1; case \"$p\" in /*) acc=''; rest=${p#/};; *) acc='.'; rest=$p;; esac; ",
    "while [ -n \"$rest\" ]; do ",
    "case \"$rest\" in */*) seg=${rest%%/*}; rest=${rest#*/};; *) seg=$rest; rest='';; esac; ",
    "[ -z \"$seg\" ] || [ \"$seg\" = '.' ] && continue; ",
    "if [ -z \"$acc\" ]; then acc=\"/$seg\"; else acc=\"$acc/$seg\"; fi; ",
    "[ -L \"$acc\" ] && return 1; ",
    "done; return 0; }; ",
    "hash_file(){ ",
    "if command -v sha256sum >/dev/null 2>&1; then sha256sum -- \"$1\" | awk '{print $1}'; ",
    "elif command -v shasum >/dev/null 2>&1; then shasum -a 256 -- \"$1\" | awk '{print $1}'; ",
    "else openssl dgst -sha256 \"$1\" | awk '{print $NF}'; fi; }; ",
    "file_mode(){ stat -c '%a' -- \"$1\" 2>/dev/null || stat -f '%Lp' -- \"$1\" 2>/dev/null || printf '600'; }; ",
    "p=$1; ",
    "check_no_links \"$p\" || exit 77; ",
    "if [ ! -e \"$p\" ]; then printf 'absent\\n'; exit 0; fi; ",
    "if [ -d \"$p\" ]; then printf 'dir\\t0\\t\\t%s\\n' \"$(file_mode \"$p\")\"; exit 0; fi; ",
    "if [ ! -f \"$p\" ]; then printf 'other\\t0\\t\\t0\\n'; exit 0; fi; ",
    "sz=$(wc -c < \"$p\" | tr -d '[:space:]'); ",
    "h=$(hash_file \"$p\"); ",
    "m=$(file_mode \"$p\"); ",
    "printf 'reg\\t%s\\t%s\\t%s\\n' \"$sz\" \"$h\" \"$m\";"
);

const DOWNLOAD_RANGE_SCRIPT: &str = concat!(
    "set -e; ",
    "check_no_links(){ ",
    "p=$1; case \"$p\" in /*) acc=''; rest=${p#/};; *) acc='.'; rest=$p;; esac; ",
    "while [ -n \"$rest\" ]; do ",
    "case \"$rest\" in */*) seg=${rest%%/*}; rest=${rest#*/};; *) seg=$rest; rest='';; esac; ",
    "[ -z \"$seg\" ] || [ \"$seg\" = '.' ] && continue; ",
    "if [ -z \"$acc\" ]; then acc=\"/$seg\"; else acc=\"$acc/$seg\"; fi; ",
    "[ -L \"$acc\" ] && return 1; ",
    "done; return 0; }; ",
    "p=$1; off=$2; len=$3; ",
    "check_no_links \"$p\" || exit 77; ",
    "if [ ! -e \"$p\" ]; then exit 74; fi; ",
    "if [ ! -f \"$p\" ]; then exit 77; fi; ",
    "sz=$(wc -c < \"$p\" | tr -d '[:space:]'); ",
    "printf '%s\\n' \"$sz\"; ",
    "if [ \"$off\" -lt \"$sz\" ] && [ \"$len\" -gt 0 ]; then ",
    "dd if=\"$p\" bs=1 skip=\"$off\" count=\"$len\" 2>/dev/null | base64 | tr -d '\\r\\n'; ",
    "fi;"
);

fn stage_write_script() -> String {
    format!(
        "set -e; umask 077; {CHECK_NO_LINKS} \
         p=$1; id=$2; off=$3; \
         check_parent_links \"$p\" || exit 77; \
         case \"$p\" in */*) d=${{p%/*}}; [ -n \"$d\" ] && mkdir -p -- \"$d\";; esac; \
         check_parent_links \"$p\" || exit 77; \
         st=$(stage_path \"$p\" \"$id\"); \
         [ -L \"$st\" ] && exit 77; \
         if [ \"$off\" -eq 0 ]; then \
           : > \"$st\"; chmod 600 -- \"$st\"; \
         else \
           [ -f \"$st\" ] || exit 75; \
           cur=$(wc -c < \"$st\" | tr -d '[:space:]'); \
           [ \"$cur\" -eq \"$off\" ] || exit 75; \
         fi; \
         base64 -d >> \"$st\" || base64 -D >> \"$st\"; \
         chmod 600 -- \"$st\";"
    )
}

fn commit_staged_script() -> String {
    format!(
        "set -e; umask 077; {CHECK_NO_LINKS} \
         p=$1; id=$2; want_sz=$3; want_sha=$4; mode=$5; \
         check_parent_links \"$p\" || exit 77; \
         st=$(stage_path \"$p\" \"$id\"); \
         if [ ! -f \"$st\" ] || [ -L \"$st\" ]; then exit 74; fi; \
         if [ -L \"$p\" ] || ( [ -e \"$p\" ] && [ ! -f \"$p\" ] ); then rm -f -- \"$st\"; exit 77; fi; \
         got_sz=$(wc -c < \"$st\" | tr -d '[:space:]'); \
         if [ \"$got_sz\" -ne \"$want_sz\" ]; then rm -f -- \"$st\"; exit 76; fi; \
         got_sha=$(hash_file \"$st\" | tr 'A-F' 'a-f'); \
         if [ \"$got_sha\" != \"$want_sha\" ]; then rm -f -- \"$st\"; exit 76; fi; \
         chmod \"$mode\" -- \"$st\"; \
         mv -f -- \"$st\" \"$p\"; \
         printf '%s\\t%s\\n' \"$got_sz\" \"$got_sha\";"
    )
}

fn abort_staged_script() -> String {
    format!(
        "set -e; {CHECK_NO_LINKS} \
         p=$1; id=$2; \
         check_parent_links \"$p\" || exit 0; \
         st=$(stage_path \"$p\" \"$id\"); \
         [ ! -L \"$st\" ] && rm -f -- \"$st\" || true;"
    )
}

fn map_exit_error(machine: &str, path: &str, code: i32, stderr: &[u8]) -> ProviderError {
    let detail = String::from_utf8_lossy(stderr).trim().to_owned();
    let msg = |base: &str| {
        if detail.is_empty() {
            format!("{base} ({path})")
        } else {
            format!("{base} ({path}): {detail}")
        }
    };
    match code {
        77 => ProviderRefusal::new(
            transfer_reason::SW_TRANSFER_PATH_UNSAFE,
            msg("unsafe path or symlink escape refused"),
        )
        .action(Action::EXEC)
        .resource(machine)
        .into(),
        74 => ProviderRefusal::new(
            reason::SW_PROVIDER_TARGET_ABSENT,
            msg("transfer target or staging file is absent"),
        )
        .action(Action::EXEC)
        .resource(machine)
        .into(),
        75 | 76 => ProviderRefusal::new(
            transfer_reason::SW_TRANSFER_INTEGRITY,
            msg("staged file size, offset, or SHA-256 verification failed"),
        )
        .action(Action::EXEC)
        .resource(machine)
        .into(),
        _ => ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message: msg(&format!("transfer fallback command exited {code}")),
        },
    }
}

fn decode_base64_std(text: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let clean: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.is_empty() {
        return Some(Vec::new());
    }
    if !clean.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() / 4 * 3);
    for (idx, quad) in clean.chunks(4).enumerate() {
        let last = idx + 1 == clean.len() / 4;
        let pad = quad.iter().rev().take_while(|b| **b == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return None;
        }
        let mut n = 0u32;
        for (i, b) in quad.iter().enumerate() {
            let v = if i >= 4 - pad {
                0
            } else {
                ALPHABET.iter().position(|a| a == b)? as u32
            };
            n = (n << 6) | v;
        }
        let decoded = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        out.extend_from_slice(&decoded[..3 - pad]);
    }
    Some(out)
}

fn encode_base64_std(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

impl FileTransfer for ExecutorTransferFallback {
    fn capabilities(&self) -> TransferCapabilities {
        let mut caps = TransferCapabilities::bounded_exec_baseline(4);
        caps.max_request_bytes = self.max_chunk_bytes;
        caps
    }

    fn stat_file<'a>(
        &'a self,
        op: &'a OperationContext,
        request: TransferStatRequest,
    ) -> TransferFuture<'a, TransferStatReply> {
        Box::pin(async move {
            let clean = validate_transfer_path(&request.path, &request.machine)?;
            let ran = match self
                .run_script(op, &request.machine, STAT_SCRIPT, vec![clean.clone()], None)
                .await?
            {
                Ok(out) => out,
                Err(state) => return Ok(FileTransferReply::NotRunning(state)),
            };
            let (status, stdout, stderr) = ran;
            if status != 0 {
                return Err(map_exit_error(&request.machine, &clean, status, &stderr));
            }
            let text = String::from_utf8_lossy(&stdout);
            let line = text.trim();
            if line == "absent" {
                return Ok(FileTransferReply::Ok(TransferStatReply {
                    exists: false,
                    kind: None,
                    size: 0,
                    sha256: None,
                    mode: None,
                }));
            }
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() != 4 {
                return Err(ProviderError::Failed {
                    reason: reason::SW_PROVIDER_READ_FAILED,
                    message: format!("malformed transfer stat output for {clean:?}: {line:?}"),
                });
            }
            let kind = match parts[0] {
                "reg" => TransferEntryKind::Regular,
                "dir" => TransferEntryKind::Directory,
                _ => TransferEntryKind::Other,
            };
            let size = parts[1].parse::<u64>().map_err(|_| ProviderError::Failed {
                reason: reason::SW_PROVIDER_READ_FAILED,
                message: format!("malformed transfer file size for {clean:?}"),
            })?;
            let sha256 = if kind == TransferEntryKind::Regular {
                Some(normalize_sha256_hex(parts[2], &request.machine)?)
            } else {
                None
            };
            let mode = u32::from_str_radix(parts[3].trim(), 8)
                .ok()
                .map(|m| m & 0o777);
            Ok(FileTransferReply::Ok(TransferStatReply {
                exists: true,
                kind: Some(kind),
                size,
                sha256,
                mode,
            }))
        })
    }

    fn download_range<'a>(
        &'a self,
        op: &'a OperationContext,
        request: DownloadRangeRequest,
    ) -> TransferFuture<'a, DownloadRangeReply> {
        Box::pin(async move {
            let clean = validate_transfer_path(&request.path, &request.machine)?;
            let bounded_len = request.length.min(self.max_chunk_bytes);
            let ran = match self
                .run_script(
                    op,
                    &request.machine,
                    DOWNLOAD_RANGE_SCRIPT,
                    vec![
                        clean.clone(),
                        request.offset.to_string(),
                        bounded_len.to_string(),
                    ],
                    None,
                )
                .await?
            {
                Ok(out) => out,
                Err(state) => return Ok(FileTransferReply::NotRunning(state)),
            };
            let (status, stdout, stderr) = ran;
            if status != 0 {
                return Err(map_exit_error(&request.machine, &clean, status, &stderr));
            }
            let text = String::from_utf8_lossy(&stdout);
            let mut lines = text.splitn(2, '\n');
            let total_size = lines
                .next()
                .unwrap_or("")
                .trim()
                .parse::<u64>()
                .map_err(|_| ProviderError::Failed {
                    reason: reason::SW_PROVIDER_READ_FAILED,
                    message: format!("malformed download range size for {clean:?}"),
                })?;
            let b64 = lines.next().unwrap_or("");
            let data = decode_base64_std(b64).ok_or_else(|| {
                ProviderRefusal::new(
                    transfer_reason::SW_TRANSFER_INTEGRITY,
                    format!("corrupt base64 range payload for {clean:?}"),
                )
                .action(Action::EXEC)
                .resource(&request.machine)
            })?;
            let chunk_sha256 = sha256_hex(&data);
            let end = request.offset.saturating_add(data.len() as u64);
            let eof = end >= total_size;
            Ok(FileTransferReply::Ok(DownloadRangeReply {
                data,
                offset: request.offset,
                total_size,
                eof,
                chunk_sha256,
            }))
        })
    }

    fn stage_write_range<'a>(
        &'a self,
        op: &'a OperationContext,
        request: StageWriteRequest,
    ) -> TransferFuture<'a, StageWriteReply> {
        Box::pin(async move {
            let clean = validate_transfer_path(&request.path, &request.machine)?;
            let stage_id = validate_stage_id(&request.stage_id, &request.machine)?;
            if request.data.len() as u64 > self.max_chunk_bytes {
                return Err(ProviderRefusal::new(
                    transfer_reason::SW_BROKER_BODY_LIMIT,
                    format!(
                        "staged chunk size {} exceeds fallback limit {}",
                        request.data.len(),
                        self.max_chunk_bytes
                    ),
                )
                .action(Action::EXEC)
                .resource(&request.machine)
                .into());
            }
            let chunk_sha256 = sha256_hex(&request.data);
            let bytes_written = request.data.len() as u64;
            let encoded = encode_base64_std(&request.data).into_bytes();
            let script = stage_write_script();
            let ran = match self
                .run_script(
                    op,
                    &request.machine,
                    &script,
                    vec![
                        clean.clone(),
                        stage_id.to_owned(),
                        request.offset.to_string(),
                    ],
                    Some(encoded),
                )
                .await?
            {
                Ok(out) => out,
                Err(state) => return Ok(FileTransferReply::NotRunning(state)),
            };
            let (status, _stdout, stderr) = ran;
            if status != 0 {
                return Err(map_exit_error(&request.machine, &clean, status, &stderr));
            }
            Ok(FileTransferReply::Ok(StageWriteReply {
                bytes_written,
                chunk_sha256,
            }))
        })
    }

    fn commit_staged_file<'a>(
        &'a self,
        op: &'a OperationContext,
        request: CommitStagedRequest,
    ) -> TransferFuture<'a, CommitStagedReply> {
        Box::pin(async move {
            let clean = validate_transfer_path(&request.path, &request.machine)?;
            let stage_id = validate_stage_id(&request.stage_id, &request.machine)?;
            let expected_sha = normalize_sha256_hex(&request.expected_sha256, &request.machine)?;
            let mode = validate_transfer_mode(request.mode, &request.machine)?;
            let script = commit_staged_script();
            let ran = match self
                .run_script(
                    op,
                    &request.machine,
                    &script,
                    vec![
                        clean.clone(),
                        stage_id.to_owned(),
                        request.expected_size.to_string(),
                        expected_sha.clone(),
                        format!("{mode:04o}"),
                    ],
                    None,
                )
                .await?
            {
                Ok(out) => out,
                Err(state) => return Ok(FileTransferReply::NotRunning(state)),
            };
            let (status, _stdout, stderr) = ran;
            if status != 0 {
                return Err(map_exit_error(&request.machine, &clean, status, &stderr));
            }
            Ok(FileTransferReply::Ok(CommitStagedReply {
                size: request.expected_size,
                sha256: expected_sha,
                mode,
            }))
        })
    }

    fn abort_staged_file<'a>(
        &'a self,
        op: &'a OperationContext,
        request: AbortStagedRequest,
    ) -> TransferFuture<'a, ()> {
        Box::pin(async move {
            let clean = validate_transfer_path(&request.path, &request.machine)?;
            let stage_id = validate_stage_id(&request.stage_id, &request.machine)?;
            let script = abort_staged_script();
            let ran = match self
                .run_script(
                    op,
                    &request.machine,
                    &script,
                    vec![clean.clone(), stage_id.to_owned()],
                    None,
                )
                .await?
            {
                Ok(out) => out,
                Err(state) => return Ok(FileTransferReply::NotRunning(state)),
            };
            let (status, _stdout, stderr) = ran;
            if status != 0 {
                return Err(map_exit_error(&request.machine, &clean, status, &stderr));
            }
            Ok(FileTransferReply::Ok(()))
        })
    }
}
