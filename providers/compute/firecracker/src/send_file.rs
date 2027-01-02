//! Legacy `/usr/local/bin/somewhere internal send-file` pull helper for Firecracker microVMs
//! without `sw-guestd` v2 `transfer.read`.

use serde::Deserialize;
use sw_compute::{
    Action, ExecChunk, Executor, FileTransferReply, OperationContext, ProviderError,
    ProviderRefusal, RunReply, RunRequest, reason, sha256_hex, transfer,
};

pub(crate) const COMPANION_BIN: &str = "/usr/local/bin/somewhere";
const MAX_WIRE_HEADER_BYTES: usize = 4096;
const MAX_STDERR_BYTES: usize = 4096;
const SEND_FILE_TIMEOUT_SECS: i64 = 120;

#[derive(Debug, Deserialize)]
struct SendFileHeader {
    size: u64,
    sha256: String,
    mode: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SendFileOutcome {
    Payload {
        bytes: Vec<u8>,
        sha256: String,
    },
    /// Request-specific fallback (file larger than requested window or path outside `$HOME`).
    Fallback,
    /// Companion missing or older guest without `send-file`; safe to cache per boot generation.
    Unavailable,
}

pub(crate) async fn try_native_send_file(
    executor: &dyn Executor,
    op: &OperationContext,
    machine: &str,
    clean_path: &str,
    max_len: u64,
) -> Result<FileTransferReply<SendFileOutcome>, ProviderError> {
    // `somewhere internal send-file` requires a clean absolute path beneath the executing
    // guest account's home directory (`runtime/internal/guestfiles/send.go:openSourceParent`).
    // For relative paths, resolve canonical home via `pwd -P` in RunRequest::home before exec.
    let argv = if clean_path.starts_with('/') {
        vec![
            COMPANION_BIN.to_owned(),
            "internal".to_owned(),
            "send-file".to_owned(),
            clean_path.to_owned(),
        ]
    } else {
        vec![
            "sh".to_owned(),
            "-c".to_owned(),
            format!(
                "h=$(pwd -P) || exit 1; case \"$h\" in /) p=\"/$1\";; *) p=\"$h/$1\";; esac; exec {COMPANION_BIN} internal send-file \"$p\""
            ),
            "sw-fc-send".to_owned(),
            clean_path.to_owned(),
        ]
    };
    let req = RunRequest::home(
        machine,
        argv,
        jiff::SignedDuration::from_secs(SEND_FILE_TIMEOUT_SECS),
    );
    let mut session = match executor.run(op, req).await? {
        RunReply::Ran(s) => s,
        RunReply::NotRunning { state } => return Ok(FileTransferReply::NotRunning(state)),
    };

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exit_code: Option<i32> = None;
    let max_buf = usize::try_from(max_len)
        .unwrap_or(usize::MAX)
        .saturating_add(MAX_WIRE_HEADER_BYTES);
    let mut overflowed = false;

    while let Some(chunk) = session.stream.next().await {
        match chunk? {
            ExecChunk::Stdout(bytes) => {
                if !overflowed {
                    if stdout.len().saturating_add(bytes.len()) > max_buf {
                        overflowed = true;
                        stdout.clear();
                    } else {
                        stdout.extend_from_slice(&bytes);
                    }
                }
            }
            ExecChunk::Stderr(bytes) => {
                if stderr.len() < MAX_STDERR_BYTES {
                    let take = (MAX_STDERR_BYTES - stderr.len()).min(bytes.len());
                    stderr.extend_from_slice(&bytes[..take]);
                }
            }
            ExecChunk::Exit(code) => {
                exit_code = Some(code);
            }
            ExecChunk::Truncated => {
                overflowed = true;
            }
        }
    }

    if overflowed {
        return Ok(FileTransferReply::Ok(SendFileOutcome::Fallback));
    }

    let outcome = parse_send_file_output(machine, exit_code, &stdout, &stderr, max_len)?;
    Ok(FileTransferReply::Ok(outcome))
}

fn is_companion_unavailable(exit_code: i32, stderr: &str) -> bool {
    if exit_code == 126 || exit_code == 127 {
        return true;
    }
    let lower = stderr.to_ascii_lowercase();
    lower.contains("unknown command")
        || lower.contains("unknown subcommand")
        || lower.contains("no such file or directory") && lower.contains("somewhere")
}

/// Older Go-based guest companions print Cobra parent help text to stdout and exit 0
/// when invoked as `somewhere internal send-file` without that subcommand.
fn is_companion_help_output(stdout: &[u8]) -> bool {
    let head = &stdout[..stdout.len().min(MAX_WIRE_HEADER_BYTES)];
    let text = String::from_utf8_lossy(head);
    let trimmed = text.trim_start();
    trimmed.starts_with("Usage:") && trimmed.contains("help for internal")
}

pub(crate) fn parse_send_file_output(
    machine: &str,
    exit_code: Option<i32>,
    stdout: &[u8],
    stderr: &[u8],
    max_len: u64,
) -> Result<SendFileOutcome, ProviderError> {
    let Some(code) = exit_code else {
        return Err(ProviderError::Failed {
            reason: reason::SW_PROVIDER_READ_FAILED,
            message: "guest send-file stream ended without an exit status".into(),
        });
    };
    let err_text = String::from_utf8_lossy(stderr);
    if code != 0 {
        if is_companion_unavailable(code, &err_text) {
            return Ok(SendFileOutcome::Unavailable);
        }
        let lower = err_text.to_ascii_lowercase();
        if lower.contains("beneath the guest home") {
            // Clean absolute paths outside $HOME (e.g. /workspace/...) are not served by
            // `send-file`; fall back to the bounded executor path which handles them safely.
            return Ok(SendFileOutcome::Fallback);
        }
        if lower.contains("no such file") || lower.contains("not exist") {
            return Err(ProviderRefusal::new(
                reason::SW_PROVIDER_TARGET_ABSENT,
                "remote file does not exist",
            )
            .action(Action::EXEC)
            .resource(machine)
            .into());
        }
        if lower.contains("regular file") || lower.contains("symlink") || lower.contains("escape") {
            return Err(ProviderRefusal::new(
                transfer::reason::SW_TRANSFER_PATH_UNSAFE,
                "remote path is not a regular file under guest home",
            )
            .action(Action::EXEC)
            .resource(machine)
            .into());
        }
        return Err(ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message: format!("guest send-file failed (exit {code})"),
        });
    }

    if is_companion_help_output(stdout) {
        return Ok(SendFileOutcome::Unavailable);
    }

    let Some(nl) = stdout.iter().position(|b| *b == b'\n') else {
        return Err(ProviderError::Failed {
            reason: transfer::reason::SW_TRANSFER_INTEGRITY,
            message: "guest send-file omitted wire metadata header".into(),
        });
    };
    if nl + 1 > MAX_WIRE_HEADER_BYTES {
        return Err(ProviderError::Failed {
            reason: transfer::reason::SW_TRANSFER_INTEGRITY,
            message: "guest send-file header exceeded maximum frame size".into(),
        });
    }
    let header: SendFileHeader =
        serde_json::from_slice(&stdout[..nl]).map_err(|_| ProviderError::Failed {
            reason: transfer::reason::SW_TRANSFER_INTEGRITY,
            message: "guest send-file emitted invalid JSON header".into(),
        })?;
    if header.mode > 0o777
        || header.sha256.len() != 64
        || !header
            .sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ProviderError::Failed {
            reason: transfer::reason::SW_TRANSFER_INTEGRITY,
            message: "guest send-file emitted invalid header metadata".into(),
        });
    }
    if header.size > max_len {
        return Ok(SendFileOutcome::Fallback);
    }
    let payload = &stdout[nl + 1..];
    if payload.len() as u64 != header.size {
        return Err(ProviderError::Failed {
            reason: transfer::reason::SW_TRANSFER_INTEGRITY,
            message: format!(
                "guest send-file returned {} bytes, header promised {}",
                payload.len(),
                header.size
            ),
        });
    }
    let got_sha = sha256_hex(payload);
    if got_sha != header.sha256 {
        return Err(ProviderError::Failed {
            reason: transfer::reason::SW_TRANSFER_INTEGRITY,
            message: "guest send-file payload SHA-256 did not match header".into(),
        });
    }
    Ok(SendFileOutcome::Payload {
        bytes: payload.to_vec(),
        sha256: got_sha,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_send_file_verifies_header_and_binary_payload() {
        let payload = b"\x00\x01\xffhello firecracker\n";
        let sha = sha256_hex(payload);
        let mut wire = format!(
            "{{\"size\":{},\"sha256\":\"{sha}\",\"mode\":420}}\n",
            payload.len()
        )
        .into_bytes();
        wire.extend_from_slice(payload);

        let parsed =
            parse_send_file_output("vm-1", Some(0), &wire, b"", 4096).expect("valid send-file");
        assert_eq!(
            parsed,
            SendFileOutcome::Payload {
                bytes: payload.to_vec(),
                sha256: sha,
            }
        );
    }

    #[test]
    fn parse_send_file_rejects_corrupt_digest_and_falls_back_when_missing_companion() {
        let payload = b"abc";
        let mut bad = format!(
            "{{\"size\":3,\"sha256\":\"{}\",\"mode\":420}}\n",
            "0".repeat(64)
        )
        .into_bytes();
        bad.extend_from_slice(payload);
        let err = parse_send_file_output("vm-1", Some(0), &bad, b"", 4096)
            .expect_err("corrupt digest must fail");
        assert!(matches!(
            err,
            ProviderError::Failed { reason, .. } if reason == transfer::reason::SW_TRANSFER_INTEGRITY
        ));

        let missing = parse_send_file_output(
            "vm-1",
            Some(127),
            b"",
            b"/usr/local/bin/somewhere: not found\n",
            4096,
        )
        .expect("missing companion falls back");
        assert_eq!(missing, SendFileOutcome::Unavailable);

        let no_exit = parse_send_file_output("vm-1", None, b"", b"", 4096)
            .expect_err("missing exit must fail");
        assert!(matches!(
            no_exit,
            ProviderError::Failed { reason, .. } if reason == reason::SW_PROVIDER_READ_FAILED
        ));

        let outside_home = parse_send_file_output(
            "vm-1",
            Some(1),
            b"",
            b"file source must be a clean absolute path beneath the guest home\n",
            4096,
        )
        .expect("path outside guest home falls back");
        assert_eq!(outside_home, SendFileOutcome::Fallback);

        // Exact stdout observed on older Go guest companion images when `internal send-file`
        // is missing: Cobra prints `internal` help to stdout and exits 0.
        let cobra_help = b"Usage:\n\nFlags:\n  -h, --help   help for internal\n\nGlobal Flags:\n      --backend string   Machine provider: apple or firecracker\n";
        let unsupported = parse_send_file_output("vm-1", Some(0), cobra_help, b"", 4096)
            .expect("unsupported companion printing help falls back");
        assert_eq!(unsupported, SendFileOutcome::Unavailable);

        let corrupt_header = parse_send_file_output("vm-1", Some(0), b"not-json\n", b"", 4096)
            .expect_err("corrupt JSON header must still fail");
        assert!(matches!(
            corrupt_header,
            ProviderError::Failed { reason, .. } if reason == transfer::reason::SW_TRANSFER_INTEGRITY
        ));
    }
}
