//! Docker Engine `/containers/{id}/archive` HTTP helpers (`HEAD`, `GET`, `PUT`) and
//! container-side confined atomic sibling commit script.

use jiff::Timestamp;
use serde::Deserialize;
use sw_compute::{Action, ProviderError, ProviderRefusal, TransferEntryKind, transfer};

use crate::engine::{ANSWER_LIMIT, Call, Engine, EngineError, WRITE_TIMEOUT, query};

/// Maximum file size fetched/uploaded directly via Docker Engine `/containers/{id}/archive` (4 MiB).
pub(crate) const MAX_DIRECT_ARCHIVE_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum raw transfer chunk size safely carried over bundle JSON-RPC frames (2 MiB -> ~2.67 MiB b64).
pub(crate) const DOCKER_TRANSFER_MAX_CHUNK_BYTES: u64 = 2 * 1024 * 1024;

/// Decoded `X-Docker-Container-Path-Stat` JSON payload returned by `HEAD /containers/{id}/archive`.
#[derive(Debug, Deserialize)]
pub(crate) struct PathStatHeader {
    #[serde(default)]
    pub(crate) size: u64,
    #[serde(default)]
    pub(crate) mode: u32,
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
    "if not parent_dir.startswith(\"/\") or \"\\0\" in parent_dir or \"\\0\" in dest_leaf:\n",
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
    "acc=''; rest=${d#/}; ",
    "while [ -n \"$rest\" ]; do ",
    "case \"$rest\" in */*) seg=${rest%%/*}; rest=${rest#*/};; *) seg=$rest; rest='';; esac; ",
    "[ -z \"$seg\" ] || [ \"$seg\" = '.' ] && continue; ",
    "acc=\"$acc/$seg\"; ",
    "[ -L \"$acc\" ] && exit 77; ",
    "if [ -e \"$acc\" ] && [ ! -d \"$acc\" ]; then exit 77; fi; ",
    "if [ ! -e \"$acc\" ]; then mkdir -- \"$acc\"; fi; ",
    "done; ",
    "if [ \"$d\" = '/' ]; then p=\"/$leaf\"; sd=\"/$sdir\"; else p=\"$d/$leaf\"; sd=\"$d/$sdir\"; fi; ",
    "if [ -L \"$p\" ] || ( [ -e \"$p\" ] && [ ! -f \"$p\" ] ); then exit 77; fi; ",
    "mkdir -m 0700 -- \"$sd\" 2>/dev/null || exit 79;"
);

/// Verifies and publishes `stage_leaf` from the exclusive `stage_dir` into `parent_dir/dest_leaf`
/// through held O_NOFOLLOW directory descriptors (when python3 is present), propagating sync
/// errors (exit 81) and always cleaning up `stage_dir`.
pub(crate) const ATOMIC_COMMIT_SCRIPT: &str = concat!(
    "set -e; umask 077; ",
    "if command -v python3 >/dev/null 2>&1; then exec python3 -c '",
    "import hashlib, os, stat, sys\n",
    "parent_dir, dest_leaf, stage_dir, stage_leaf = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]\n",
    "want_sz, want_sha, mode = int(sys.argv[5]), sys.argv[6].lower(), int(sys.argv[7], 8)\n",
    "parts = [s for s in parent_dir.split(\"/\") if s and s != \".\"]\n",
    "if not parent_dir.startswith(\"/\") or any(s == \"..\" for s in parts):\n",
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
    "        os.fchmod(st_fd, mode)\n",
    "        try:\n",
    "            os.fsync(st_fd)\n",
    "        except OSError:\n",
    "            cleanup(); sys.exit(81)\n",
    "    finally:\n",
    "        os.close(st_fd)\n",
    "    os.replace(stage_leaf, dest_leaf, src_dir_fd=st_dir_fd, dst_dir_fd=cur_fd)\n",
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
    "if [ \"$d\" = '/' ]; then p=\"/$leaf\"; sd=\"/$sdir\"; else p=\"$d/$leaf\"; sd=\"$d/$sdir\"; fi; ",
    "st=\"$sd/$sleaf\"; ",
    "acc=''; rest=${d#/}; ",
    "while [ -n \"$rest\" ]; do ",
    "case \"$rest\" in */*) seg=${rest%%/*}; rest=${rest#*/};; *) seg=$rest; rest='';; esac; ",
    "[ -z \"$seg\" ] || [ \"$seg\" = '.' ] && continue; ",
    "acc=\"$acc/$seg\"; ",
    "[ -L \"$acc\" ] && { rm -rf -- \"$sd\"; exit 77; }; ",
    "done; ",
    "if [ ! -f \"$st\" ] || [ -L \"$st\" ]; then rm -rf -- \"$sd\"; exit 74; fi; ",
    "if [ -L \"$p\" ] || ( [ -e \"$p\" ] && [ ! -f \"$p\" ] ); then rm -rf -- \"$sd\"; exit 77; fi; ",
    "got_sz=$(wc -c < \"$st\" | tr -d '[:space:]'); ",
    "if [ \"$got_sz\" -ne \"$want_sz\" ]; then rm -rf -- \"$sd\"; exit 76; fi; ",
    "if command -v sha256sum >/dev/null 2>&1; then got_sha=$(sha256sum -- \"$st\" | awk '{print $1}'); ",
    "elif command -v shasum >/dev/null 2>&1; then got_sha=$(shasum -a 256 -- \"$st\" | awk '{print $1}'); ",
    "else got_sha=$(openssl dgst -sha256 \"$st\" | awk '{print $NF}'); fi; ",
    "got_sha=$(printf '%s' \"$got_sha\" | tr 'A-F' 'a-f'); ",
    "if [ \"$got_sha\" != \"$want_sha\" ]; then rm -rf -- \"$sd\"; exit 76; fi; ",
    "chmod \"$mode\" -- \"$st\"; ",
    "sync || { rm -rf -- \"$sd\"; exit 81; }; ",
    "mv -f -- \"$st\" \"$p\"; ",
    "sync || { rm -rf -- \"$sd\"; exit 81; }; ",
    "rmdir -- \"$sd\" 2>/dev/null || rm -rf -- \"$sd\";"
);

pub(crate) const CLEANUP_STAGE_SCRIPT: &str = concat!(
    "d=$1; sdir=$2; ",
    "if [ \"$d\" = '/' ]; then sd=\"/$sdir\"; else sd=\"$d/$sdir\"; fi; ",
    "[ -d \"$sd\" ] && [ ! -L \"$sd\" ] && rm -rf -- \"$sd\" || true;"
);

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
                    limit: (MAX_DIRECT_ARCHIVE_BYTES as usize).saturating_add(16 * 1024),
                    transfer: sw_compute::Transfer::InMemory,
                },
                &[200],
                deadline,
            )
            .await?;
        Ok(answer.body)
    }

    /// `PUT /containers/{id}/archive?path=...&noOverwriteDirNonDir=true`: extracts a tar archive
    /// with Docker's dir/non-dir overwrite guard enabled.
    pub(crate) async fn put_archive_checked(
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
                    "/containers/{}/archive?path={}&noOverwriteDirNonDir=true",
                    query(id),
                    query(path)
                )),
                body: Some(tar),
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
}
