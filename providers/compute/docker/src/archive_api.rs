//! Docker Engine `/containers/{id}/archive` HTTP helpers (`HEAD`, `GET`, `PUT`) and
//! container-side confined atomic sibling commit script.

use jiff::Timestamp;
use serde::Deserialize;
use sw_compute::{Action, ProviderError, ProviderRefusal, TransferEntryKind, transfer};

use crate::engine::{ANSWER_LIMIT, Call, Engine, EngineError, WRITE_TIMEOUT, query};

/// Maximum file size fetched directly via in-memory `GET /containers/{id}/archive` (4 MiB).
pub(crate) const MAX_DIRECT_ARCHIVE_BYTES: u64 = 4 * 1024 * 1024;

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

pub(crate) const ENSURE_PARENT_SCRIPT: &str = concat!(
    "set -e; d=$1; ",
    "acc=''; rest=${d#/}; ",
    "while [ -n \"$rest\" ]; do ",
    "case \"$rest\" in */*) seg=${rest%%/*}; rest=${rest#*/};; *) seg=$rest; rest='';; esac; ",
    "[ -z \"$seg\" ] || [ \"$seg\" = '.' ] && continue; ",
    "acc=\"$acc/$seg\"; ",
    "[ -L \"$acc\" ] && exit 77; ",
    "if [ -e \"$acc\" ] && [ ! -d \"$acc\" ]; then exit 77; fi; ",
    "if [ ! -e \"$acc\" ]; then mkdir -- \"$acc\"; fi; ",
    "done;"
);

pub(crate) const ATOMIC_COMMIT_SCRIPT: &str = concat!(
    "set -e; ",
    "p=$1; st=$2; want_sz=$3; want_sha=$4; mode=$5; ",
    "acc=''; rest=${p#/}; ",
    "while [ -n \"$rest\" ]; do ",
    "case \"$rest\" in */*) seg=${rest%%/*}; rest=${rest#*/};; *) seg=''; rest='';; esac; ",
    "[ -z \"$seg\" ] || [ \"$seg\" = '.' ] && continue; ",
    "acc=\"$acc/$seg\"; ",
    "[ -L \"$acc\" ] && { rm -f -- \"$st\"; exit 77; }; ",
    "done; ",
    "if [ ! -f \"$st\" ] || [ -L \"$st\" ]; then exit 74; fi; ",
    "if [ -L \"$p\" ] || ( [ -e \"$p\" ] && [ ! -f \"$p\" ] ); then rm -f -- \"$st\"; exit 77; fi; ",
    "got_sz=$(wc -c < \"$st\" | tr -d '[:space:]'); ",
    "if [ \"$got_sz\" -ne \"$want_sz\" ]; then rm -f -- \"$st\"; exit 76; fi; ",
    "if command -v sha256sum >/dev/null 2>&1; then got_sha=$(sha256sum -- \"$st\" | awk '{print $1}'); ",
    "elif command -v shasum >/dev/null 2>&1; then got_sha=$(shasum -a 256 -- \"$st\" | awk '{print $1}'); ",
    "else got_sha=$(openssl dgst -sha256 \"$st\" | awk '{print $NF}'); fi; ",
    "got_sha=$(printf '%s' \"$got_sha\" | tr 'A-F' 'a-f'); ",
    "if [ \"$got_sha\" != \"$want_sha\" ]; then rm -f -- \"$st\"; exit 76; fi; ",
    "chmod \"$mode\" -- \"$st\"; ",
    "sync 2>/dev/null || true; ",
    "mv -f -- \"$st\" \"$p\"; ",
    "sync 2>/dev/null || true;"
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
