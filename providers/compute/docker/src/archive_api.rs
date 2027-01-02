//! Docker Engine `/containers/{id}/archive` HTTP helpers (`HEAD`, `GET`, `PUT`) and
//! container-side confined atomic sibling commit script.

use std::path::Path;

use jiff::Timestamp;
use serde::Deserialize;
use sw_compute::{Action, ProviderError, ProviderRefusal, TransferEntryKind, transfer};

use crate::engine::{ANSWER_LIMIT, Call, Engine, EngineError, WRITE_TIMEOUT, query};

/// Maximum file size fetched/uploaded via Docker Engine `/containers/{id}/archive` (256 MiB).
/// Files above [`MAX_DIRECT_IN_MEMORY_ARCHIVE_BYTES`] stream through disk-backed temp files so
/// multi-megabyte transfers never buffer whole archives in RAM or fall back to 512 KiB exec chunks.
pub(crate) const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;

/// Maximum file size buffered directly in memory over `/containers/{id}/archive` (4 MiB).
pub(crate) const MAX_DIRECT_IN_MEMORY_ARCHIVE_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum raw archive bytes sent via `WireTransfer::InMemory` when running behind the
/// bundle subprocess RPC bridge (whose JSON-RPC frame cap is 4 MiB after base64 expansion).
const MAX_BUNDLE_IN_MEMORY_ARCHIVE_BYTES: u64 = 2 * 1024 * 1024;

/// Maximum raw transfer chunk size safely carried over bundle JSON-RPC frames (2 MiB -> ~2.67 MiB b64).
pub(crate) const DOCKER_TRANSFER_MAX_CHUNK_BYTES: u64 = 2 * 1024 * 1024;

/// Decoded `X-Docker-Container-Path-Stat` JSON payload returned by `HEAD /containers/{id}/archive`.
#[derive(Debug, Deserialize)]
pub(crate) struct PathStatHeader {
    #[serde(default)]
    pub(crate) size: u64,
    #[serde(default)]
    pub(crate) mode: u32,
    #[serde(default)]
    pub(crate) mtime: String,
    #[serde(default, rename = "linkTarget")]
    pub(crate) link_target: String,
}

pub(crate) fn decode_base64_header(raw: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let clean: Vec<u8> = raw.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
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
        let bytes = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        out.extend_from_slice(&bytes[..3 - pad]);
    }
    Some(out)
}

pub(crate) fn classify_docker_mode(
    stat: &PathStatHeader,
    machine: &str,
) -> Result<TransferEntryKind, ProviderError> {
    const GO_MODE_DIR: u32 = 1 << 31;
    const GO_MODE_SYMLINK: u32 = 1 << 27;
    const GO_MODE_SPECIAL_PERM: u32 = (1 << 23) | (1 << 22) | (1 << 20);
    if !stat.link_target.is_empty() || (stat.mode & GO_MODE_SYMLINK) != 0 {
        return Err(ProviderRefusal::new(
            transfer::reason::SW_TRANSFER_PATH_UNSAFE,
            "refusing symbolic link in Docker file transfer",
        )
        .action(Action::EXEC)
        .resource(machine)
        .into());
    }
    if (stat.mode & GO_MODE_DIR) != 0 {
        return Ok(TransferEntryKind::Directory);
    }
    if (stat.mode & GO_MODE_SPECIAL_PERM) != 0 {
        return Err(ProviderRefusal::new(
            transfer::reason::SW_TRANSFER_PATH_UNSAFE,
            "refusing special permission bits in Docker file transfer",
        )
        .action(Action::EXEC)
        .resource(machine)
        .into());
    }
    Ok(TransferEntryKind::Regular)
}

pub(crate) fn split_parent_and_leaf(
    abs_path: &str,
    machine: &str,
) -> Result<(String, String), ProviderError> {
    let trimmed = abs_path.trim_end_matches('/');
    let Some((parent, leaf)) = trimmed.rsplit_once('/') else {
        return Err(ProviderRefusal::new(
            transfer::reason::SW_TRANSFER_PATH_UNSAFE,
            format!("invalid container destination path {abs_path:?}"),
        )
        .action(Action::EXEC)
        .resource(machine)
        .into());
    };
    if leaf.is_empty() || leaf == "." || leaf == ".." {
        return Err(ProviderRefusal::new(
            transfer::reason::SW_TRANSFER_PATH_UNSAFE,
            format!("invalid container destination filename {abs_path:?}"),
        )
        .action(Action::EXEC)
        .resource(machine)
        .into());
    }
    let dir = if parent.is_empty() { "/" } else { parent };
    Ok((dir.to_owned(), leaf.to_owned()))
}

/// Unconditionally verifies every ancestor of `parent_dir` using kernel O_NOFOLLOW (when python3
/// is present, else POSIX checks), refuses non-regular existing destinations, and creates an
/// exclusive `0700` private staging directory inside `parent_dir` BEFORE any archive PUT runs.
pub(crate) const PREPARE_STAGE_SCRIPT: &str = concat!(
    "set -e; umask 077; ",
    "if command -v python3 >/dev/null 2>&1; then exec python3 -c '",
    "import os, stat, sys\n",
    "parent_dir, dest_leaf, stage_dir = sys.argv[1], sys.argv[2], sys.argv[3]\n",
    "if not parent_dir.startswith(\"/\") or any(\"\\0\" in s for s in (parent_dir, dest_leaf, stage_dir)):\n",
    "    sys.exit(77)\n",
    "if any(not s or s in (\".\", \"..\") or \"/\" in s for s in (dest_leaf, stage_dir)):\n",
    "    sys.exit(77)\n",
    "parts = [s for s in parent_dir.split(\"/\") if s and s != \".\"]\n",
    "if any(s == \"..\" for s in parts):\n",
    "    sys.exit(77)\n",
    "dir_flags = os.O_RDONLY | getattr(os, \"O_DIRECTORY\", 0) | getattr(os, \"O_NOFOLLOW\", 0)\n",
    "cur_fd = os.open(\"/\", os.O_RDONLY | getattr(os, \"O_DIRECTORY\", 0))\n",
    "try:\n",
    "    for seg in parts:\n",
    "        try:\n",
    "            nxt = os.open(seg, dir_flags, dir_fd=cur_fd)\n",
    "        except FileNotFoundError:\n",
    "            try:\n",
    "                os.mkdir(seg, 0o755, dir_fd=cur_fd)\n",
    "            except FileExistsError:\n",
    "                pass\n",
    "            except OSError:\n",
    "                sys.exit(77)\n",
    "            try:\n",
    "                nxt = os.open(seg, dir_flags, dir_fd=cur_fd)\n",
    "            except OSError:\n",
    "                sys.exit(77)\n",
    "        except OSError:\n",
    "            sys.exit(77)\n",
    "        os.close(cur_fd)\n",
    "        cur_fd = nxt\n",
    "    try:\n",
    "        dst_info = os.lstat(dest_leaf, dir_fd=cur_fd)\n",
    "        if not stat.S_ISREG(dst_info.st_mode):\n",
    "            sys.exit(77)\n",
    "    except FileNotFoundError:\n",
    "        pass\n",
    "    try:\n",
    "        os.mkdir(stage_dir, 0o700, dir_fd=cur_fd)\n",
    "    except FileExistsError:\n",
    "        sys.exit(79)\n",
    "    except OSError:\n",
    "        sys.exit(77)\n",
    "finally:\n",
    "    os.close(cur_fd)\n",
    "' \"$1\" \"$2\" \"$3\"; fi; ",
    "d=$1; leaf=$2; sdir=$3; ",
    "case \"$d\" in /*) ;; *) exit 77;; esac; ",
    "case \"$leaf\" in ''|'.'|'..'|*/*) exit 77;; esac; ",
    "case \"$sdir\" in ''|'.'|'..'|*/*) exit 77;; esac; ",
    "acc=''; rest=${d#/}; ",
    "while [ -n \"$rest\" ]; do ",
    "case \"$rest\" in */*) seg=${rest%%/*}; rest=${rest#*/};; *) seg=$rest; rest='';; esac; ",
    "if [ -z \"$seg\" ] || [ \"$seg\" = '.' ]; then continue; fi; ",
    "if [ \"$seg\" = '..' ]; then exit 77; fi; ",
    "acc=\"$acc/$seg\"; ",
    "if [ -L \"$acc\" ]; then exit 77; fi; ",
    "if [ -e \"$acc\" ] && [ ! -d \"$acc\" ]; then exit 77; fi; ",
    "if [ ! -e \"$acc\" ]; then mkdir -- \"$acc\" 2>/dev/null || { if [ -L \"$acc\" ] || [ ! -d \"$acc\" ]; then exit 77; fi; }; fi; ",
    "done; ",
    "if [ \"$d\" = '/' ]; then p=\"/$leaf\"; sd=\"/$sdir\"; else p=\"$d/$leaf\"; sd=\"$d/$sdir\"; fi; ",
    "if [ -L \"$p\" ] || ( [ -e \"$p\" ] && [ ! -f \"$p\" ] ); then exit 77; fi; ",
    "if mkdir -m 0700 -- \"$sd\" 2>/dev/null; then :; ",
    "elif [ -e \"$sd\" ] || [ -L \"$sd\" ]; then exit 79; ",
    "else exit 77; fi;"
);

/// Verifies and publishes `stage_leaf` from the exclusive `stage_dir` into `parent_dir/dest_leaf`
/// through held O_NOFOLLOW directory descriptors (when python3 is present, else strict POSIX
/// checks with trap cleanup and `sync`), propagating sync errors (exit 81) and always cleaning
/// up `stage_dir`.
pub(crate) const ATOMIC_COMMIT_SCRIPT: &str = concat!(
    "set -e; umask 077; ",
    "if command -v python3 >/dev/null 2>&1; then exec python3 -c '",
    "import hashlib, os, stat, sys\n",
    "parent_dir, dest_leaf, stage_dir, stage_leaf = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]\n",
    "want_sz, want_sha, mode = int(sys.argv[5]), sys.argv[6].lower(), int(sys.argv[7], 8)\n",
    "if not parent_dir.startswith(\"/\") or any(\"\\0\" in s for s in (parent_dir, dest_leaf, stage_dir, stage_leaf)):\n",
    "    sys.exit(77)\n",
    "if any(not s or s in (\".\", \"..\") or \"/\" in s for s in (dest_leaf, stage_dir, stage_leaf)):\n",
    "    sys.exit(77)\n",
    "if mode & ~0o777:\n",
    "    sys.exit(77)\n",
    "parts = [s for s in parent_dir.split(\"/\") if s and s != \".\"]\n",
    "if any(s == \"..\" for s in parts):\n",
    "    sys.exit(77)\n",
    "dir_flags = os.O_RDONLY | getattr(os, \"O_DIRECTORY\", 0) | getattr(os, \"O_NOFOLLOW\", 0)\n",
    "cur_fd = os.open(\"/\", os.O_RDONLY | getattr(os, \"O_DIRECTORY\", 0))\n",
    "st_dir_fd = -1\n",
    "def cleanup():\n",
    "    if st_dir_fd >= 0:\n",
    "        try:\n",
    "            os.unlink(stage_leaf, dir_fd=st_dir_fd)\n",
    "        except OSError:\n",
    "            pass\n",
    "    try:\n",
    "        os.rmdir(stage_dir, dir_fd=cur_fd)\n",
    "    except OSError:\n",
    "        pass\n",
    "try:\n",
    "    for seg in parts:\n",
    "        try:\n",
    "            nxt = os.open(seg, dir_flags, dir_fd=cur_fd)\n",
    "        except OSError:\n",
    "            sys.exit(77)\n",
    "        os.close(cur_fd)\n",
    "        cur_fd = nxt\n",
    "    try:\n",
    "        st_dir_fd = os.open(stage_dir, dir_flags, dir_fd=cur_fd)\n",
    "    except FileNotFoundError:\n",
    "        sys.exit(74)\n",
    "    except OSError:\n",
    "        sys.exit(77)\n",
    "    try:\n",
    "        st_fd = os.open(stage_leaf, os.O_RDONLY | getattr(os, \"O_NOFOLLOW\", 0), dir_fd=st_dir_fd)\n",
    "    except FileNotFoundError:\n",
    "        cleanup(); sys.exit(74)\n",
    "    except OSError:\n",
    "        cleanup(); sys.exit(77)\n",
    "    try:\n",
    "        info = os.fstat(st_fd)\n",
    "        if not stat.S_ISREG(info.st_mode):\n",
    "            cleanup(); sys.exit(77)\n",
    "        h = hashlib.sha256()\n",
    "        got_sz = 0\n",
    "        while True:\n",
    "            buf = os.read(st_fd, 65536)\n",
    "            if not buf:\n",
    "                break\n",
    "            got_sz += len(buf)\n",
    "            h.update(buf)\n",
    "        if got_sz != want_sz or h.hexdigest() != want_sha:\n",
    "            cleanup(); sys.exit(76)\n",
    "        try:\n",
    "            dst_info = os.lstat(dest_leaf, dir_fd=cur_fd)\n",
    "            if not stat.S_ISREG(dst_info.st_mode):\n",
    "                cleanup(); sys.exit(77)\n",
    "        except FileNotFoundError:\n",
    "            pass\n",
    "        try:\n",
    "            os.fchmod(st_fd, mode)\n",
    "        except OSError:\n",
    "            cleanup(); sys.exit(77)\n",
    "        try:\n",
    "            os.fsync(st_fd)\n",
    "        except OSError:\n",
    "            cleanup(); sys.exit(81)\n",
    "    finally:\n",
    "        os.close(st_fd)\n",
    "    try:\n",
    "        os.replace(stage_leaf, dest_leaf, src_dir_fd=st_dir_fd, dst_dir_fd=cur_fd)\n",
    "    except OSError:\n",
    "        cleanup(); sys.exit(77)\n",
    "    try:\n",
    "        os.fsync(cur_fd)\n",
    "    except OSError:\n",
    "        cleanup(); sys.exit(81)\n",
    "    cleanup()\n",
    "finally:\n",
    "    if st_dir_fd >= 0:\n",
    "        os.close(st_dir_fd)\n",
    "    os.close(cur_fd)\n",
    "' \"$1\" \"$2\" \"$3\" \"$4\" \"$5\" \"$6\" \"$7\"; fi; ",
    "d=$1; leaf=$2; sdir=$3; sleaf=$4; want_sz=$5; want_sha=$6; mode=$7; ",
    "case \"$d\" in /*) ;; *) exit 77;; esac; ",
    "case \"$leaf\" in ''|'.'|'..'|*/*) exit 77;; esac; ",
    "case \"$sdir\" in ''|'.'|'..'|*/*) exit 77;; esac; ",
    "case \"$sleaf\" in ''|'.'|'..'|*/*) exit 77;; esac; ",
    "case \"$mode\" in 0[0-7][0-7][0-7]|[0-7][0-7][0-7]) ;; *) exit 77;; esac; ",
    "case \"$want_sz\" in ''|*[!0-9]*) exit 76;; esac; ",
    "if [ \"$d\" = '/' ]; then p=\"/$leaf\"; sd=\"/$sdir\"; else p=\"$d/$leaf\"; sd=\"$d/$sdir\"; fi; ",
    "st=\"$sd/$sleaf\"; ",
    "acc=''; rest=${d#/}; ",
    "while [ -n \"$rest\" ]; do ",
    "case \"$rest\" in */*) seg=${rest%%/*}; rest=${rest#*/};; *) seg=$rest; rest='';; esac; ",
    "if [ -z \"$seg\" ] || [ \"$seg\" = '.' ]; then continue; fi; ",
    "if [ \"$seg\" = '..' ]; then exit 77; fi; ",
    "acc=\"$acc/$seg\"; ",
    "if [ -L \"$acc\" ] || [ ! -d \"$acc\" ]; then exit 77; fi; ",
    "done; ",
    "if [ -L \"$sd\" ]; then exit 77; fi; ",
    "if [ ! -d \"$sd\" ]; then exit 74; fi; ",
    "cleanup() { if [ -d \"$sd\" ] && [ ! -L \"$sd\" ]; then rm -f -- \"$st\" 2>/dev/null || true; rmdir -- \"$sd\" 2>/dev/null || rm -rf -- \"$sd\" 2>/dev/null || true; fi; }; ",
    "trap cleanup EXIT; ",
    "if [ ! -e \"$st\" ] && [ ! -L \"$st\" ]; then exit 74; fi; ",
    "if [ -L \"$st\" ] || [ ! -f \"$st\" ]; then exit 77; fi; ",
    "if [ -L \"$p\" ] || ( [ -e \"$p\" ] && [ ! -f \"$p\" ] ); then exit 77; fi; ",
    "got_sz=$(wc -c < \"$st\" | tr -d '[:space:]'); ",
    "if [ \"$got_sz\" -ne \"$want_sz\" ]; then exit 76; fi; ",
    "if command -v sha256sum >/dev/null 2>&1; then got_sha=$(sha256sum -- \"$st\" | awk '{print $1}'); ",
    "elif command -v shasum >/dev/null 2>&1; then got_sha=$(shasum -a 256 -- \"$st\" | awk '{print $1}'); ",
    "else got_sha=$(openssl dgst -sha256 -- \"$st\" | awk '{print $NF}'); fi; ",
    "got_sha=$(printf '%s' \"$got_sha\" | tr 'A-F' 'a-f'); ",
    "want_sha=$(printf '%s' \"$want_sha\" | tr 'A-F' 'a-f'); ",
    "if [ \"$got_sha\" != \"$want_sha\" ]; then exit 76; fi; ",
    "chmod \"$mode\" \"$st\" || exit 77; ",
    "sync || exit 81; ",
    "mv -f -- \"$st\" \"$p\" || exit 77; ",
    "sync || exit 81;"
);

pub(crate) const CLEANUP_STAGE_SCRIPT: &str = concat!(
    "d=$1; sdir=$2; ",
    "case \"$d\" in /*) ;; *) exit 0;; esac; ",
    "case \"$sdir\" in ''|'.'|'..'|*/*) exit 0;; esac; ",
    "acc=''; rest=${d#/}; ",
    "while [ -n \"$rest\" ]; do ",
    "case \"$rest\" in */*) seg=${rest%%/*}; rest=${rest#*/};; *) seg=$rest; rest='';; esac; ",
    "if [ -z \"$seg\" ] || [ \"$seg\" = '.' ]; then continue; fi; ",
    "if [ \"$seg\" = '..' ]; then exit 0; fi; ",
    "acc=\"$acc/$seg\"; ",
    "if [ -L \"$acc\" ] || [ ! -d \"$acc\" ]; then exit 0; fi; ",
    "done; ",
    "if [ \"$d\" = '/' ]; then sd=\"/$sdir\"; else sd=\"$d/$sdir\"; fi; ",
    "[ -d \"$sd\" ] && [ ! -L \"$sd\" ] && rm -rf -- \"$sd\" || true;"
);

pub(crate) fn is_transfer_handle_refusal(err: &EngineError) -> bool {
    matches!(
        err,
        EngineError::Unanswered { source, .. }
            if source.to_string().contains("is not a live transfer handle of this call")
    )
}

pub(crate) fn is_transfer_handle_provider_err(err: &ProviderError) -> bool {
    err.to_string()
        .contains("is not a live transfer handle of this call")
}

impl Engine {
    /// `HEAD /containers/{id}/archive?path=...`: returns the raw base64
    /// `X-Docker-Container-Path-Stat` header if present.
    pub(crate) async fn stat_archive(
        &self,
        id: &str,
        path: &str,
        deadline: Option<Timestamp>,
    ) -> Result<Option<String>, EngineError> {
        let answer = self
            .exchange(
                Call {
                    what: "container stat archive",
                    method: "HEAD",
                    path: self.versioned(&format!(
                        "/containers/{}/archive?path={}",
                        query(id),
                        query(path)
                    )),
                    body: None,
                    default: WRITE_TIMEOUT,
                    limit: ANSWER_LIMIT,
                    transfer: sw_compute::Transfer::InMemory,
                },
                &[200],
                deadline,
            )
            .await?;
        let header = answer
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("x-docker-container-path-stat"))
            .map(|(_, v)| v.clone());
        Ok(header)
    }

    /// `GET /containers/{id}/archive?path=...`: fetches a single-entry tar archive from the container.
    pub(crate) async fn get_archive(
        &self,
        id: &str,
        path: &str,
        deadline: Option<Timestamp>,
    ) -> Result<Vec<u8>, EngineError> {
        let answer = self
            .exchange(
                Call {
                    what: "container get archive",
                    method: "GET",
                    path: self.versioned(&format!(
                        "/containers/{}/archive?path={}",
                        query(id),
                        query(path)
                    )),
                    body: None,
                    default: WRITE_TIMEOUT,
                    limit: (MAX_DIRECT_IN_MEMORY_ARCHIVE_BYTES as usize).saturating_add(16 * 1024),
                    transfer: sw_compute::Transfer::InMemory,
                },
                &[200],
                deadline,
            )
            .await?;
        Ok(answer.body)
    }

    /// `GET /containers/{id}/archive?path=...`: streams the tar archive directly to `dest`
    /// without buffering the entire archive in memory. When running behind the bundle RPC
    /// bridge (which rejects non-handle file paths), falls back to bounded in-memory fetch.
    pub(crate) async fn get_archive_to_file(
        &self,
        id: &str,
        path: &str,
        dest: &Path,
        max_bytes: u64,
        deadline: Option<Timestamp>,
    ) -> Result<(), EngineError> {
        let req_path = self.versioned(&format!(
            "/containers/{}/archive?path={}",
            query(id),
            query(path)
        ));
        match self
            .exchange(
                Call {
                    what: "container get archive",
                    method: "GET",
                    path: req_path.clone(),
                    body: None,
                    default: WRITE_TIMEOUT,
                    limit: ANSWER_LIMIT,
                    transfer: sw_compute::Transfer::DownloadBounded {
                        path: dest.to_path_buf(),
                        max_bytes: Some(max_bytes),
                        expected_sha256: None,
                    },
                },
                &[200],
                deadline,
            )
            .await
        {
            Ok(_) => Ok(()),
            Err(err) if is_transfer_handle_refusal(&err) => {
                if max_bytes > MAX_BUNDLE_IN_MEMORY_ARCHIVE_BYTES.saturating_add(64 * 1024) {
                    return Err(err);
                }
                let limit = max_bytes as usize;
                let answer = self
                    .exchange(
                        Call {
                            what: "container get archive",
                            method: "GET",
                            path: req_path,
                            body: None,
                            default: WRITE_TIMEOUT,
                            limit,
                            transfer: sw_compute::Transfer::InMemory,
                        },
                        &[200],
                        deadline,
                    )
                    .await?;
                // Ephemeral private temp file reserved by TempFileGuard and unlinked on drop.
                #[allow(clippy::disallowed_methods)]
                let written = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(dest)
                    .and_then(|mut f| std::io::Write::write_all(&mut f, &answer.body));
                if let Err(io_err) = written {
                    return Err(EngineError::Unanswered {
                        what: "container get archive",
                        socket: self.socket().display().to_string(),
                        source: sw_compute::ProcessError::Io {
                            program: "docker-archive".into(),
                            message: io_err.to_string(),
                        },
                    });
                }
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    /// `PUT /containers/{id}/archive?path=...&noOverwriteDirNonDir=true`: streams a tar archive
    /// from `tar_path` with Docker's dir/non-dir overwrite guard enabled. When running behind the
    /// bundle RPC bridge (which rejects non-handle file paths), falls back to bounded in-memory PUT.
    pub(crate) async fn put_archive_file_checked(
        &self,
        id: &str,
        path: &str,
        tar_path: &Path,
        deadline: Option<Timestamp>,
    ) -> Result<(), EngineError> {
        let req_path = self.versioned(&format!(
            "/containers/{}/archive?path={}&noOverwriteDirNonDir=true",
            query(id),
            query(path)
        ));
        match self
            .exchange(
                Call {
                    what: "container put archive",
                    method: "PUT",
                    path: req_path.clone(),
                    body: None,
                    default: WRITE_TIMEOUT,
                    limit: ANSWER_LIMIT,
                    transfer: sw_compute::Transfer::Upload(tar_path.to_path_buf()),
                },
                &[200],
                deadline,
            )
            .await
        {
            Ok(_) => Ok(()),
            Err(err) if is_transfer_handle_refusal(&err) => {
                let bound = MAX_BUNDLE_IN_MEMORY_ARCHIVE_BYTES.saturating_add(64 * 1024);
                let meta =
                    std::fs::metadata(tar_path).map_err(|io_err| EngineError::Unanswered {
                        what: "container put archive",
                        socket: self.socket().display().to_string(),
                        source: sw_compute::ProcessError::Io {
                            program: "docker-archive".into(),
                            message: io_err.to_string(),
                        },
                    })?;
                if meta.len() > bound {
                    return Err(err);
                }
                let tar_bytes =
                    std::fs::read(tar_path).map_err(|io_err| EngineError::Unanswered {
                        what: "container put archive",
                        socket: self.socket().display().to_string(),
                        source: sw_compute::ProcessError::Io {
                            program: "docker-archive".into(),
                            message: io_err.to_string(),
                        },
                    })?;
                self.exchange(
                    Call {
                        what: "container put archive",
                        method: "PUT",
                        path: req_path,
                        body: Some(tar_bytes),
                        default: WRITE_TIMEOUT,
                        limit: ANSWER_LIMIT,
                        transfer: sw_compute::Transfer::InMemory,
                    },
                    &[200],
                    deadline,
                )
                .await
                .map(|_| ())
            }
            Err(err) => Err(err),
        }
    }
}
