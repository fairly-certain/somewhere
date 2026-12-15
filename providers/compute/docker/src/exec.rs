//! Verb 5, run a command: [`Executor`] over the engine's exec API. An exec is created with
//! standard output and error attached, in the directory the request names under the guest
//! user's home, and started without a TTY, so the engine hijacks the connection, writes the
//! multiplexed stream until the command ends and closes it. The client reads that answer
//! whole, then the session hands it out chunk by chunk with the command's exit status last.
//!
//! When a request supplies standard input bytes, the kind stages them into a unique file under
//! the container user's home via `PUT /containers/{id}/archive` and runs the command through a
//! minimal POSIX `sh` wrapper that opens the staged file on fd 3, unlinks it immediately, and
//! `exec`s the target argument vector with stdin redirected from fd 3. That keeps every Docker
//! call over single-response [`UnixHttp`](sw_compute::UnixHttp) with no `ARG_MAX` limit and
//! supports arbitrary binary stdin (including `ExecutorFsFallback::patch`).
//!
//! A container that is not running answers [`RunReply::NotRunning`] in its state, and
//! nothing runs and nothing starts.
//!
//! The engine keeps an exec's record but lists it on no container and keeps no attempt
//! identity on it, so the kind keeps no record of runs by key either. Its lookup answers
//! unknown (F147): a run is non-replayable unless the family declares its command a read or
//! idempotent, so the kernel never runs a command again on a lookup's say-so.

use std::sync::atomic::{AtomicU64, Ordering};

use jiff::Timestamp;
use sha2::{Digest as _, Sha256};
use sw_compute::{
    ExecChunk, ExecIo, ExecSession, OperationContext, ProviderError, RunReply, RunRequest,
    Transfer, TtyAttach,
};

use crate::engine::{ANSWER_LIMIT, Call, Engine, EngineError, WRITE_TIMEOUT, query};
use crate::instance::{Docker, Found, before, effect, refuse, unsupported};
use crate::wire::{Config, ContainerStatus, StreamKind, frames};

/// How often, and how many times, an exec that closed its stream is read for its status.
const SETTLE_STEP: jiff::SignedDuration = jiff::SignedDuration::from_millis(100);
const SETTLE_TRIES: usize = 50;

/// Opens the staged stdin file on fd 3, unlinks it immediately, then execs the target command
/// with stdin from fd 3 so no extra process or temp file remains.
const STDIN_WRAPPER: &str =
    r#"set -e; f=$1; shift; exec 3<"$f"; rm -f -- "$f" 2>/dev/null || true; exec "$@" <&3 3<&-"#;

static STDIN_SEQ: AtomicU64 = AtomicU64::new(0);

/// A unique dotfile name in the container user's home for one exec's staged standard input.
fn stdin_filename(op: &OperationContext) -> String {
    let seq = STDIN_SEQ.fetch_add(1, Ordering::Relaxed);
    let digest = Sha256::digest(format!(
        "forge-docker-stdin:{}:{}:{seq}",
        op.attempt.operation,
        op.attempt.restart.get()
    ));
    let hex: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
    format!(".forge-stdin-{hex}")
}

/// Encodes one regular file as a POSIX ustar tar archive (mode `0644`).
pub(crate) fn single_file_tar(name: &str, content: &[u8]) -> Vec<u8> {
    single_file_tar_with_mode(name, content, 0o644)
}

/// Encodes one regular file as a POSIX ustar tar archive with permission bits `mode & 0o777`.
pub(crate) fn single_file_tar_with_mode(name: &str, content: &[u8], mode: u32) -> Vec<u8> {
    let mut header = [0u8; 512];
    let name_bytes = name.as_bytes();
    let copy_len = name_bytes.len().min(100);
    header[..copy_len].copy_from_slice(&name_bytes[..copy_len]);
    let mode_field = format!("{:07o}\0", mode & 0o777);
    header[100..108].copy_from_slice(mode_field.as_bytes());
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    let size_field = format!("{:011o}\0", content.len());
    header[124..136].copy_from_slice(size_field.as_bytes());
    header[136..148].copy_from_slice(b"00000000000\0");
    header[148..156].fill(b' ');
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let checksum: u32 = header.iter().map(|b| u32::from(*b)).sum();
    let checksum_field = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(checksum_field.as_bytes());

    let padded = content.len().next_multiple_of(512);
    let mut out = Vec::with_capacity(512 + padded + 1024);
    out.extend_from_slice(&header);
    out.extend_from_slice(content);
    out.resize(512 + padded + 1024, 0);
    out
}

impl Engine {
    /// `PUT /containers/{id}/archive?path=...`: extracts a tar archive into `path` inside the
    /// container.
    pub(crate) async fn put_archive(
        &self,
        id: &str,
        path: &str,
        tar: Vec<u8>,
        deadline: Option<Timestamp>,
    ) -> Result<(), EngineError> {
        self.exchange(
            Call {
                what: "container put archive",
                method: "PUT",
                path: self.versioned(&format!(
                    "/containers/{}/archive?path={}",
                    query(id),
                    query(path)
                )),
                body: Some(tar),
                default: WRITE_TIMEOUT,
                limit: ANSWER_LIMIT,
                transfer: Transfer::InMemory,
            },
            &[200],
            deadline,
        )
        .await
        .map(|_| ())
    }
}

/// The guest user's home in a container: the image's `HOME`, else root's home when the
/// image runs as root. None when the image names another user and no home.
pub(crate) fn home(config: &Config) -> Option<String> {
    let named = config
        .env
        .iter()
        .find_map(|e| e.strip_prefix("HOME="))
        .filter(|h| h.starts_with('/'));
    match named {
        Some(home) => Some(home.trim_end_matches('/').to_owned()),
        None => matches!(
            config.user.as_str(),
            "" | "root" | "0" | "0:0" | "root:root"
        )
        .then(|| "/root".to_owned()),
    }
}

impl Docker {
    pub(crate) async fn run_command(
        &self,
        op: &OperationContext,
        request: RunRequest,
    ) -> Result<RunReply, ProviderError> {
        let action = request.action();
        let machine = request.machine.as_str();
        if request.argv.first().is_none_or(|a| a.trim().is_empty()) {
            return Err(unsupported(
                &action,
                machine,
                "exec: an argument vector",
                "the command names no executable".into(),
            ));
        }
        self.in_time(op, &action)?;
        let deadline = op.deadline;
        self.engine
            .known(deadline)
            .await
            .map_err(|e| before(&action, e))?;
        let c = match self
            .find(machine, deadline)
            .await
            .map_err(|e| before(&action, e))?
        {
            Found::Ours(c) => c,
            Found::Foreign | Found::Absent => {
                return Err(refuse(
                    &action,
                    sw_compute::reason::SW_PROVIDER_TARGET_ABSENT,
                    machine,
                    format!("{} lists no machine {machine}", self.id),
                ));
            }
        };
        self.fence(op, &action, machine, &c).await?;
        if c.state.status != ContainerStatus::Running {
            return Ok(RunReply::NotRunning {
                state: c.state.status.machine_state(),
            });
        }
        let Some(home) = home(&c.config) else {
            return Err(unsupported(
                &action,
                machine,
                "exec: an image that names its user's home",
                format!(
                    "{machine} runs as {:?} and its image names no HOME, so the kind cannot place the command",
                    c.config.user
                ),
            ));
        };
        let dir = request.dir.under(&home);
        let cmd = match request.stdin.as_deref() {
            Some(bytes) if !bytes.is_empty() => {
                let name = stdin_filename(op);
                let tar = single_file_tar(&name, bytes);
                self.engine
                    .put_archive(&c.id, &home, tar, deadline)
                    .await
                    .map_err(|e| effect(op, &action, machine, e))?;
                let staged = format!("{home}/{name}");
                let mut wrapped = vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    STDIN_WRAPPER.to_owned(),
                    "forge-stdin".to_owned(),
                    staged,
                ];
                wrapped.extend(request.argv);
                wrapped
            }
            _ => request.argv,
        };
        let tty = request.terminal.is_some();
        let interactive_tty = tty && request.io == ExecIo::Stream && request.stdin.is_none();
        let mut create_body = serde_json::json!({
            "AttachStdin": interactive_tty,
            "AttachStdout": true,
            "AttachStderr": true,
            "Tty": tty,
            "Cmd": cmd,
            "WorkingDir": dir,
        });
        if let Some(term) = request.terminal.as_ref() {
            create_body["ConsoleSize"] = serde_json::json!([term.size.rows, term.size.cols]);
        }
        let mut env: Vec<String> = request
            .env
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        if let Some(term) = request
            .terminal
            .as_ref()
            .and_then(|t| t.term.as_deref())
            .filter(|t| !t.trim().is_empty())
            && !request.env.contains_key("TERM")
        {
            env.push(format!("TERM={term}"));
        }
        if !env.is_empty() {
            create_body["Env"] = serde_json::json!(env);
        }
        let exec = self
            .engine
            .exec_create(&c.id, &create_body, deadline)
            .await
            .map_err(|e| before(&action, e))?;
        if interactive_tty {
            let escaped = query(&exec);
            return Ok(RunReply::Ran(ExecSession::attach_tty(TtyAttach {
                socket: self.engine.socket(),
                start_path: self.engine.versioned(&format!("/exec/{escaped}/start")),
                resize_path: self.engine.versioned(&format!("/exec/{escaped}/resize")),
                inspect_path: self.engine.versioned(&format!("/exec/{escaped}/json")),
            })));
        }
        let timeout = deadline
            .map(|d| d.duration_since(self.clock().now()))
            .filter(|s| s.is_positive())
            .map_or(request.timeout, |left| left.min(request.timeout));
        let stream = self
            .engine
            .exec_start(&exec, tty, timeout, deadline)
            .await
            .map_err(|e| effect(op, &action, machine, e))?;
        let unknown = |cause: String| ProviderError::OutcomeUnknown {
            action: action.clone(),
            operation: op.attempt.operation,
            cause,
        };
        let mut chunks: Vec<ExecChunk> = if tty {
            if stream.is_empty() {
                Vec::new()
            } else {
                vec![ExecChunk::Stdout(stream)]
            }
        } else {
            frames(&stream)
                .map_err(|e| unknown(e.to_string()))?
                .into_iter()
                .map(|(kind, bytes)| match kind {
                    StreamKind::Stderr => ExecChunk::Stderr(bytes),
                    StreamKind::Stdout | StreamKind::Stdin => ExecChunk::Stdout(bytes),
                })
                .collect()
        };
        let mut status = None;
        for _ in 0..SETTLE_TRIES {
            let read = self
                .engine
                .exec_inspect(&exec, deadline)
                .await
                .map_err(|e| unknown(e.to_string()))?;
            if !read.running {
                status = read.exit_code;
                break;
            }
            self.clock().sleep(SETTLE_STEP).await;
        }
        let Some(status) = status.and_then(|s| i32::try_from(s).ok()) else {
            return Err(unknown(format!(
                "exec {exec} closed its stream and named no exit status"
            )));
        };
        chunks.push(ExecChunk::Exit(status));
        Ok(RunReply::Ran(ExecSession::replay(chunks)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_file_tar_encodes_valid_ustar_header_and_binary_payload() {
        let payload = b"hello\0world\xff\n";
        let tar = single_file_tar(".forge-stdin-0123456789abcdef", payload);
        assert_eq!(tar.len(), 512 + 512 + 1024);
        assert_eq!(&tar[..29], b".forge-stdin-0123456789abcdef");
        assert_eq!(tar[29], 0);
        assert_eq!(&tar[100..108], b"0000644\0");
        assert_eq!(tar[156], b'0');
        assert_eq!(&tar[257..263], b"ustar\0");
        assert_eq!(&tar[263..265], b"00");
        let size_str = std::str::from_utf8(&tar[124..135]).unwrap();
        assert_eq!(usize::from_str_radix(size_str, 8).unwrap(), payload.len());
        let recorded_sum =
            u32::from_str_radix(std::str::from_utf8(&tar[148..154]).unwrap(), 8).unwrap();
        let mut header = [0u8; 512];
        header.copy_from_slice(&tar[..512]);
        header[148..156].fill(b' ');
        let computed: u32 = header.iter().map(|b| u32::from(*b)).sum();
        assert_eq!(recorded_sum, computed);
        assert_eq!(&tar[512..512 + payload.len()], payload);
        assert!(tar[512 + payload.len()..].iter().all(|b| *b == 0));
    }
}
