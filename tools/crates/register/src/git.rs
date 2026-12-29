//! Git repository helpers for `sw-register`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use sw_tools_core::process::{CommandSpec, run_captured};

use crate::RegisterError;

/// SHA-1 of the empty Git tree.
pub const EMPTY_TREE_SHA: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

/// Opened Git checkout holding a register root.
#[derive(Debug, Clone)]
pub(crate) struct Repo {
    pub(crate) top: PathBuf,
    pub(crate) rel: String,
    pub(crate) timeout: Option<Duration>,
}

impl Repo {
    pub(crate) fn open(root: &Path) -> Result<Self, RegisterError> {
        let abs = if root.is_absolute() {
            root.to_path_buf()
        } else {
            std::env::current_dir()
                .map_err(|e| RegisterError::Message(format!("getcwd: {e}")))?
                .join(root)
        };
        let top_raw = git_in(&abs, &["rev-parse", "--show-toplevel"], None)?;
        let top = fs::canonicalize(&top_raw)
            .map_err(|e| RegisterError::Message(format!("{top_raw}: {e}")))?;
        let resolved = fs::canonicalize(&abs)
            .map_err(|e| RegisterError::Message(format!("{}: {e}", abs.display())))?;
        let rel_path = relative_path(&top, &resolved);
        let rel = rel_path
            .components()
            .filter_map(|c| match c {
                Component::CurDir => None,
                other => Some(other.as_os_str().to_string_lossy().into_owned()),
            })
            .collect::<Vec<_>>()
            .join("/");
        Ok(Self {
            top,
            rel: if rel.is_empty() { ".".into() } else { rel },
            timeout: None,
        })
    }

    pub(crate) fn rel_path(&self, name: &str) -> String {
        if self.rel == "." {
            name.to_owned()
        } else if name.is_empty() {
            self.rel.clone()
        } else {
            format!("{}/{name}", self.rel)
        }
    }

    pub(crate) fn git(&self, args: &[&str]) -> Result<String, RegisterError> {
        git_in(&self.top, args, self.timeout)
    }

    pub(crate) fn merge_base(&self, r: &str) -> Result<String, RegisterError> {
        if r == EMPTY_TREE_SHA {
            return Ok(r.to_owned());
        }
        let target = if r.is_empty() {
            if self
                .git(&["rev-parse", "--verify", "--quiet", "origin/main"])
                .is_ok()
            {
                "origin/main"
            } else {
                "main"
            }
        } else {
            r
        };
        self.git(&["merge-base", "HEAD", target])
    }

    pub(crate) fn blobs(&self, specs: &[String]) -> Result<Vec<Vec<u8>>, RegisterError> {
        let mut stdin = specs.join("\n").into_bytes();
        stdin.push(b'\n');
        let mut spec = CommandSpec::new("git")
            .cwd(&self.top)
            .args(["cat-file", "--batch"])
            .stdin(stdin);
        if let Some(t) = self.timeout {
            spec = spec.timeout(t);
        }
        let out = run_captured(&spec)?;
        if !out.success {
            return Err(RegisterError::Message(format!(
                "git cat-file --batch: exit {}: {}",
                out.code,
                out.stderr_trimmed()
            )));
        }
        let mut buf: &[u8] = &out.stdout;
        let mut list = Vec::with_capacity(specs.len());
        for spec_name in specs {
            let Some(nl) = buf.iter().position(|&b| b == b'\n') else {
                return Err(RegisterError::Message(format!(
                    "git cat-file --batch: short answer for {spec_name}"
                )));
            };
            let header = String::from_utf8_lossy(&buf[..nl]);
            let parts: Vec<&str> = header.split_whitespace().collect();
            let size = parts.get(2).and_then(|s| s.parse::<usize>().ok());
            if parts.len() != 3 || parts[1] != "blob" {
                return Err(RegisterError::Message(format!(
                    "{spec_name}: not a file ({header})"
                )));
            }
            let Some(size) = size else {
                return Err(RegisterError::Message(format!(
                    "{spec_name}: not a file ({header})"
                )));
            };
            if nl + 1 + size > buf.len() {
                return Err(RegisterError::Message(format!(
                    "{spec_name}: not a file ({header})"
                )));
            }
            list.push(buf[nl + 1..nl + 1 + size].to_vec());
            buf = &buf[nl + 1 + size..];
            if let Some(rest) = buf.strip_prefix(b"\n") {
                buf = rest;
            }
        }
        Ok(list)
    }

    pub(crate) fn folder_at(
        &self,
        commit: &str,
        dir: &str,
    ) -> Result<BTreeMap<String, Vec<u8>>, RegisterError> {
        let names = self.git(&["ls-tree", "--name-only", &format!("{commit}:{dir}")])?;
        let list = lines(&names);
        if list.is_empty() {
            return Ok(BTreeMap::new());
        }
        let specs: Vec<String> = list
            .iter()
            .map(|name| format!("{commit}:{dir}/{name}"))
            .collect();
        let data = self.blobs(&specs)?;
        let mut files = BTreeMap::new();
        for (name, bytes) in list.into_iter().zip(data) {
            files.insert(name, bytes);
        }
        Ok(files)
    }

    pub(crate) fn shared(&self) -> Result<PathBuf, RegisterError> {
        let common = self.git(&["rev-parse", "--path-format=absolute", "--git-common-dir"])?;
        Ok(PathBuf::from(common).join("somewhere"))
    }

    pub(crate) fn exists(&self, commit: &str, path: &str) -> bool {
        self.git(&["cat-file", "-e", &format!("{commit}:{path}")])
            .is_ok()
    }
}

pub(crate) fn git_in(
    dir: &Path,
    args: &[&str],
    timeout: Option<Duration>,
) -> Result<String, RegisterError> {
    let mut spec = CommandSpec::new("git").cwd(dir).args(args.iter().copied());
    if let Some(t) = timeout {
        spec = spec.timeout(t);
    }
    let out = run_captured(&spec)?;
    if !out.success {
        return Err(RegisterError::Message(format!(
            "git {}: exit {}: {}",
            args.join(" "),
            out.code,
            out.stderr_trimmed()
        )));
    }
    let text = String::from_utf8(out.stdout).map_err(|e| {
        RegisterError::Message(format!("git {}: invalid UTF-8: {e}", args.join(" ")))
    })?;
    Ok(text.trim().to_owned())
}

pub(crate) fn lines(out: &str) -> Vec<String> {
    out.split('\n')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn relative_path(base: &Path, target: &Path) -> PathBuf {
    let b: Vec<Component<'_>> = base.components().collect();
    let t: Vec<Component<'_>> = target.components().collect();
    let mut common = 0;
    while common < b.len() && common < t.len() && b[common] == t[common] {
        common += 1;
    }
    let mut out = PathBuf::new();
    for _ in common..b.len() {
        out.push("..");
    }
    for comp in &t[common..] {
        out.push(comp);
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}
