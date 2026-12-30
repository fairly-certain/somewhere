//! Durable `0600` file writes and (under tests) a minimal HTTP/1.1-over-Unix-socket helper
//! so `sw-vpn-host` stays free of `swd`'s `approvals` and `http` modules.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempUnlink(Option<PathBuf>);

impl Drop for TempUnlink {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Atomically replaces `path` via an exclusive `0600` sibling temporary file (`O_CREAT | O_EXCL`),
/// fsyncs the file, atomically renames it into place, and fsyncs the parent directory.
pub fn replace_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    let pid = std::process::id();
    let base = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("private");
    let (mut file, tmp_path) = loop {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = dir.join(format!(".{base}.{pid}.{seq}.tmp"));
        match sw_store::durable::create_private(&candidate) {
            Ok(file) => break (file, candidate),
            Err(sw_store::StoreError::Io { source, .. })
                if source.kind() == std::io::ErrorKind::AlreadyExists =>
            {
                continue;
            }
            Err(err) => return Err(std::io::Error::other(err)),
        }
    };
    let mut guard = TempUnlink(Some(tmp_path.clone()));
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    sw_store::durable::rename(&tmp_path, path).map_err(std::io::Error::other)?;
    guard.0 = None;
    Ok(())
}

/// Minimal HTTP/1.1-over-Unix-socket client used exclusively by `sw-vpn-host` unit tests that
/// spin up an in-process `tokio::net::UnixListener` stub.
#[cfg(test)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct TestUnixHttp;

#[cfg(test)]
impl sw_compute::UnixHttp for TestUnixHttp {
    fn request(
        &self,
        req: sw_compute::HttpRequest,
    ) -> sw_kernel::EffectFuture<'_, Result<sw_compute::HttpResponse, sw_compute::ProcessError>>
    {
        Box::pin(async move {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let program = req.socket.display().to_string();
            let timeout = std::time::Duration::try_from(req.timeout)
                .unwrap_or(std::time::Duration::from_secs(5));
            let io_err = |e: std::io::Error| sw_compute::ProcessError::Io {
                program: program.clone(),
                message: e.to_string(),
            };
            let mut stream =
                // ast-grep-ignore: no-real-timeout-in-tests -- bound(timeout): local mock Unix socket connect
                tokio::time::timeout(timeout, tokio::net::UnixStream::connect(&req.socket))
                    .await
                    .map_err(|_| sw_compute::ProcessError::Io {
                        program: program.clone(),
                        message: "connect timeout".into(),
                    })?
                    .map_err(io_err)?;
            let body = req.body.unwrap_or_default();
            let mut head = format!(
                "{} {} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n",
                req.method, req.path
            );
            for (k, v) in &req.headers {
                head.push_str(&format!("{k}: {v}\r\n"));
            }
            if !body.is_empty() {
                head.push_str(&format!("Content-Length: {}\r\n", body.len()));
            }
            head.push_str("\r\n");
            stream.write_all(head.as_bytes()).await.map_err(io_err)?;
            if !body.is_empty() {
                stream.write_all(&body).await.map_err(io_err)?;
            }
            let mut raw = Vec::new();
            // ast-grep-ignore: no-real-timeout-in-tests -- bound(timeout): local mock Unix socket response read
            tokio::time::timeout(timeout, stream.read_to_end(&mut raw))
                .await
                .map_err(|_| sw_compute::ProcessError::Io {
                    program: program.clone(),
                    message: "read timeout".into(),
                })?
                .map_err(io_err)?;
            let split = raw
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .ok_or_else(|| sw_compute::ProcessError::Io {
                    program: program.clone(),
                    message: "malformed HTTP response".into(),
                })?;
            let header_text = String::from_utf8_lossy(&raw[..split]);
            let mut lines = header_text.split("\r\n");
            let status_line = lines.next().unwrap_or("");
            let status = status_line
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(500);
            let mut headers = Vec::new();
            for line in lines {
                if let Some((k, v)) = line.split_once(':') {
                    headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
                }
            }
            Ok(sw_compute::HttpResponse {
                status,
                headers,
                body: raw[split + 4..].to_vec(),
            })
        })
    }
}

#[cfg(all(test, unix))]
mod private_write_tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::replace_private;

    #[test]
    fn replace_private_creates_0600_file_atomically() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("secret.conf");
        replace_private(&target, b"token=abc\n").expect("replace_private");
        let meta = std::fs::metadata(&target).expect("metadata");
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read(&target).expect("read"), b"token=abc\n");
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .expect("read_dir")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "temp files leaked: {leftovers:?}");
    }
}
