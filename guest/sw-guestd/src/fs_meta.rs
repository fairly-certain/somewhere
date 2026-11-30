//! `fs.stat` and `fs.list` in the workspace worker. A symbolic link is described, not
//! followed; a listing is a bounded depth-first walk in name order that never descends through
//! a link and skips `.git` and `node_modules` unless asked.

use crate::fs_read;
use crate::fsys::{self, Stat};
use crate::path_guard::{self, Root};
use std::os::fd::{AsRawFd, OwnedFd};
use sw_guest_protocol::sha256;
use sw_guest_protocol::wire::fs_meta::{
    DEFAULT_LIST_DEPTH, DEFAULT_LIST_ENTRIES, DEFAULT_SKIP, MAX_LIST_DEPTH, MAX_LIST_ENTRIES,
};
use sw_guest_protocol::wire::{
    ListRequest, ListResponse, Meta, Problem, StatRequest, StatResponse,
};

fn meta(path: &str, stat: &Stat) -> Meta {
    Meta {
        path: path.to_owned(),
        exists: true,
        kind: Some(stat.kind().to_owned()),
        size: Some(stat.size),
        mode: Some(stat.permissions()),
        mtime_ms: Some(stat.mtime_ms),
        sha256: None,
        error: None,
    }
}

fn stat_one(root: &Root, path: &str, digest: bool) -> Meta {
    let failed = |problem: Problem| Meta {
        path: path.to_owned(),
        error: Some(problem),
        ..Meta::default()
    };
    let target = match root.resolve(path, false, false) {
        Ok(target) => target,
        Err(problem) => return failed(problem),
    };
    let Some(stat) = target.stat else {
        return Meta {
            path: path.to_owned(),
            ..Meta::default()
        };
    };
    let mut found = meta(path, &stat);
    if digest && stat.is_file() {
        match fs_read::load(root, path) {
            Ok((data, _, _)) => found.sha256 = Some(sha256::tagged(&data)),
            Err(problem) => found.error = Some(problem),
        }
    }
    found
}

pub(crate) fn stat(home: &str, request: &StatRequest) -> Result<StatResponse, Problem> {
    let root = path_guard::open_root(home, &request.root)?;
    let items = request
        .paths
        .iter()
        .map(|path| stat_one(&root, path, request.include_sha256))
        .collect();
    Ok(StatResponse { items })
}

struct Walk {
    skip: Vec<String>,
    hidden: bool,
    depth: u64,
    limit: usize,
    response: ListResponse,
}

impl Walk {
    fn visit(&mut self, dir: &OwnedFd, prefix: &str, level: u64) {
        // The descriptor names the directory itself, so no path is walked again.
        let listing = match std::fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd())) {
            Ok(listing) => listing,
            Err(e) => {
                self.response
                    .error
                    .get_or_insert(path_guard::io_problem(&e, prefix));
                return;
            }
        };
        let mut names: Vec<String> = listing
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .collect();
        names.sort_unstable();
        for name in names {
            let path = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            if self.skip.contains(&name) {
                self.response.skipped.push(path);
                continue;
            }
            if !self.hidden && name.starts_with('.') {
                continue;
            }
            if self.response.entries.len() >= self.limit {
                self.response.truncated = true;
                return;
            }
            let Ok(stat) = fsys::lstat_at(dir, &name) else {
                continue; // Removed while listed.
            };
            self.response.entries.push(meta(&path, &stat));
            if stat.is_dir() && level < self.depth {
                let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;
                if let Ok(child) = fsys::openat(dir, &name, flags, 0) {
                    self.visit(&child, &path, level + 1);
                }
                if self.response.truncated {
                    return;
                }
            }
        }
    }
}

pub(crate) fn list(home: &str, request: &ListRequest) -> Result<ListResponse, Problem> {
    let root = path_guard::open_root(home, &request.root)?;
    let mut walk = Walk {
        skip: request
            .skip
            .clone()
            .unwrap_or_else(|| DEFAULT_SKIP.iter().map(|s| (*s).to_owned()).collect()),
        hidden: request.include_hidden.unwrap_or(true),
        depth: request
            .depth
            .unwrap_or(DEFAULT_LIST_DEPTH)
            .clamp(1, MAX_LIST_DEPTH),
        limit: request
            .max_entries
            .unwrap_or(DEFAULT_LIST_ENTRIES)
            .min(MAX_LIST_ENTRIES) as usize,
        response: ListResponse::default(),
    };
    let (dir, canonical) = match root.open_dir(&request.path) {
        Ok(opened) => opened,
        Err(problem) => {
            walk.response.error = Some(problem);
            return Ok(walk.response);
        }
    };
    walk.visit(&dir, &canonical, 1);
    Ok(walk.response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    fn fixture(name: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!("forge-meta-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        for dir in ["src/deep", ".git/objects", "node_modules/x", ".hidden"] {
            std::fs::create_dir_all(base.join(dir)).unwrap();
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "test fixture under the temporary directory"
        )]
        let write = |path: &str| std::fs::write(base.join(path), path).unwrap();
        write("src/a.rs");
        write("src/deep/b.rs");
        write("top.txt");
        symlink("/etc", base.join("src/out")).unwrap();
        base
    }

    #[test]
    fn stat_describes_without_following() {
        let base = fixture("t1");
        let request = StatRequest {
            root: base.to_str().unwrap().into(),
            paths: vec![
                "src/a.rs".into(),
                "src/out".into(),
                "missing".into(),
                "".into(),
                "../x".into(),
            ],
            include_sha256: true,
        };
        let items = stat("/", &request).unwrap().items;
        assert_eq!(items[0].kind.as_deref(), Some("file"));
        assert_eq!(items[0].sha256, Some(sha256::tagged(b"src/a.rs")));
        assert_eq!(items[1].kind.as_deref(), Some("symlink"));
        assert!(!items[2].exists && items[2].error.is_none());
        assert_eq!(items[3].kind.as_deref(), Some("directory"));
        assert_eq!(items[4].error.as_ref().unwrap().code, "escape_refused");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn list_walks_in_order_and_skips_heavy_directories() {
        let base = fixture("t2");
        let list_with = |request: ListRequest| {
            let request = ListRequest {
                root: base.to_str().unwrap().into(),
                ..request
            };
            list("/", &request).unwrap()
        };
        let all = list_with(ListRequest {
            depth: Some(3),
            include_hidden: Some(false),
            ..ListRequest::default()
        });
        let paths: Vec<&str> = all.entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(
            paths,
            [
                "src",
                "src/a.rs",
                "src/deep",
                "src/deep/b.rs",
                "src/out",
                "top.txt"
            ]
        );
        assert_eq!(all.skipped, [".git", "node_modules"]);
        let shallow = list_with(ListRequest {
            path: "src".into(),
            max_entries: Some(2),
            ..ListRequest::default()
        });
        let paths: Vec<&str> = shallow.entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(
            (paths, shallow.truncated),
            (vec!["src/a.rs", "src/deep"], true)
        );
        let through_link = list_with(ListRequest {
            path: "src/out".into(),
            ..ListRequest::default()
        });
        assert_eq!(through_link.error.unwrap().code, "escape_refused");
        let _ = std::fs::remove_dir_all(&base);
    }
}
