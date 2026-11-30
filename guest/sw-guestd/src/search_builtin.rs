//! The built-in literal search for guests without `rg`: a depth-first walk in name order
//! that, as `rg` does by default, skips hidden entries and never follows links, plus
//! `node_modules`; binary files and files over 4 MiB are skipped. Globs follow `rg --glob`:
//! a glob without `/` matches the file name, one with `/` the path, `*` stops at `/`, `**`
//! crosses it, and `!` excludes; matching is linear in the pattern times the path. A regular
//! expression is searched as a literal string and the response's engine says so.
//! `.gitignore` is not read. One search reads at most [`MAX_SCAN_BYTES`] over at most
//! [`MAX_SCAN_FILES`] files, and keeps only the context lines around its matches.

use crate::fs_read::is_binary;
use crate::fs_search::{Collector, Limits, line_text};
use crate::fsys;
use crate::path_guard::Root;
use std::collections::VecDeque;
use std::fs::File;
use std::io::Read;
use std::os::fd::{AsRawFd, OwnedFd};
use sw_guest_protocol::wire::{SearchRequest, SearchResponse};

const MAX_FILE: u64 = 4 << 20;
const MAX_DEPTH: usize = 64;
const SKIP: &[&str] = &["node_modules"];
/// The longest glob pattern, in bytes.
pub(crate) const MAX_GLOB: usize = 1024;
/// The most bytes one search reads.
pub(crate) const MAX_SCAN_BYTES: u64 = 256 << 20;
/// The most files and directory entries one search looks at.
pub(crate) const MAX_SCAN_FILES: u64 = 100_000;

/// `rg`-style glob match over bytes: `*` within one component, `**` across them, `**/` for
/// zero or more whole directories and `?` for one byte other than `/`. It keeps the set of text
/// positions the pattern so far can reach, so it runs in O(pattern x text) whatever the stars.
/// A pattern over [`MAX_GLOB`] bytes matches nothing.
pub(crate) fn glob(pattern: &[u8], text: &[u8]) -> bool {
    if pattern.len() > MAX_GLOB {
        return false;
    }
    let n = text.len();
    let mut live = vec![false; n + 1];
    live[0] = true;
    let mut next = vec![false; n + 1];
    let mut at = 0;
    while at < pattern.len() {
        next.fill(false);
        let mut reach = false;
        match &pattern[at..] {
            [b'*', b'*', b'/', ..] => {
                at += 3;
                for q in 0..=n {
                    next[q] = live[q] || (reach && q > 0 && text[q - 1] == b'/');
                    reach |= live[q];
                }
            }
            [b'*', b'*', ..] => {
                at += 2;
                for q in 0..=n {
                    reach |= live[q];
                    next[q] = reach;
                }
            }
            [b'*', ..] => {
                at += 1;
                for q in 0..=n {
                    if q > 0 && text[q - 1] == b'/' {
                        reach = false;
                    }
                    reach |= live[q];
                    next[q] = reach;
                }
            }
            [c, ..] => {
                at += 1;
                for q in 0..n {
                    next[q + 1] = live[q]
                        && if *c == b'?' {
                            text[q] != b'/'
                        } else {
                            text[q] == *c
                        };
                }
            }
            [] => break,
        }
        std::mem::swap(&mut live, &mut next);
        if !live.contains(&true) {
            return false;
        }
    }
    live[n]
}

/// Whether `path` passes the globs: not excluded, and included when any glob includes.
pub(crate) fn selected(globs: &[String], path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    let hit = |pattern: &str| {
        let subject = if pattern.contains('/') { path } else { name };
        glob(
            pattern.trim_start_matches('/').as_bytes(),
            subject.as_bytes(),
        )
    };
    let mut included = !globs.iter().any(|g| !g.starts_with('!'));
    for pattern in globs {
        match pattern.strip_prefix('!') {
            Some(excluded) if hit(excluded) => return false,
            Some(_) => {}
            None => included |= hit(pattern),
        }
    }
    included
}

struct Search<'a> {
    needle: Vec<u8>,
    fold: bool,
    globs: &'a [String],
    limits: Limits,
    collected: Collector,
    cut: bool,
    /// Bytes read and entries looked at so far, against the scan budget.
    scanned: u64,
    entries: u64,
}

impl Search<'_> {
    fn file(&mut self, dir: &OwnedFd, name: &str, path: &str) {
        // Held with O_PATH first: an entry swapped for a FIFO or device is never opened.
        let fd = match fsys::open_regular(dir, name) {
            Ok(Ok((fd, stat))) if stat.size <= MAX_FILE => fd,
            _ => return,
        };
        let mut data = Vec::new();
        if File::from(fd)
            .take(MAX_FILE.min(MAX_SCAN_BYTES - self.scanned))
            .read_to_end(&mut data)
            .is_err()
            || is_binary(&data)
        {
            return;
        }
        self.scanned += data.len() as u64;
        self.collected.response.files_searched += 1;
        // Only the lines that can be a match's context are kept: a ring of the last few before
        // one, and a count of those still due after one.
        let context = self.limits.context as usize;
        let mut before: VecDeque<(u64, String)> = VecDeque::with_capacity(context);
        let mut after = 0;
        let mut number = 0;
        let body = data.strip_suffix(b"\n").unwrap_or(&data);
        for line in body.split(|b| *b == b'\n') {
            number += 1;
            let at = if self.fold {
                find(&line.to_ascii_lowercase(), &self.needle)
            } else {
                find(line, &self.needle)
            };
            let text = || line_text(&String::from_utf8_lossy(line));
            if let Some(at) = at {
                if self.collected.count() >= self.limits.matches {
                    self.cut = true;
                    break;
                }
                while let Some((earlier, kept)) = before.pop_front() {
                    self.collected.line(path, earlier, &kept, None, self.limits);
                }
                self.collected
                    .line(path, number, &text(), Some(at as u64 + 1), self.limits);
                after = context;
            } else if after > 0 {
                self.collected
                    .line(path, number, &text(), None, self.limits);
                after -= 1;
            } else if context > 0 {
                if before.len() == context {
                    before.pop_front();
                }
                before.push_back((number, text()));
            }
        }
        if !self.collected.flush(self.limits) {
            self.cut = true;
        }
    }

    /// Counts one entry against the scan budget; false once the budget is spent.
    fn budget(&mut self) -> bool {
        self.entries += 1;
        if self.entries > MAX_SCAN_FILES || self.scanned >= MAX_SCAN_BYTES {
            self.cut = true;
        }
        !self.cut
    }

    fn walk(&mut self, dir: &OwnedFd, prefix: &str, depth: usize) {
        let Ok(listing) = std::fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd())) else {
            return;
        };
        let mut names: Vec<String> = listing
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .filter(|name| !name.starts_with('.') && !SKIP.contains(&name.as_str()))
            .collect();
        names.sort_unstable();
        for name in names {
            if !self.budget() {
                return;
            }
            // Links are never followed; other special files are skipped.
            let is_dir = match fsys::lstat_at(dir, &name) {
                Ok(stat) if stat.is_dir() => true,
                Ok(stat) if stat.is_file() => false,
                _ => continue,
            };
            let path = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            if !is_dir {
                if selected(self.globs, &path) {
                    self.file(dir, &name, &path);
                }
            } else if depth < MAX_DEPTH {
                let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;
                if let Ok(child) = fsys::openat(dir, &name, flags, 0) {
                    self.walk(&child, &path, depth + 1);
                }
            }
        }
    }
}

/// The offset of the first occurrence of `needle` in `line`.
fn find(line: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > line.len() {
        return None;
    }
    line.windows(needle.len()).position(|w| w == needle)
}

pub(crate) fn search(root: &Root, request: &SearchRequest, limits: Limits) -> SearchResponse {
    let fold = request.case_sensitive == Some(false);
    let mut needle = request.pattern.as_bytes().to_vec();
    if fold {
        needle.make_ascii_lowercase();
    }
    let mut search = Search {
        needle,
        fold,
        globs: &request.globs,
        limits,
        collected: Collector::default(),
        cut: false,
        scanned: 0,
        entries: 0,
    };
    search.walk(root.fd(), "", 0);
    let mut response = search.collected.response;
    response.truncated = search.cut;
    response.engine = if request.literal {
        "builtin"
    } else {
        "builtin-literal"
    }
    .into();
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globs_follow_rg() {
        assert!(glob(b"*.rs", b"main.rs"));
        assert!(!glob(b"*.rs", b"src/main.rs"));
        assert!(glob(b"src/**", b"src/a/b.rs"));
        assert!(glob(b"**/b.rs", b"b.rs") && glob(b"**/b.rs", b"a/c/b.rs"));
        assert!(glob(b"a?c", b"abc") && !glob(b"a?c", b"a/c"));
        let globs = |list: &[&str]| list.iter().map(|g| (*g).to_owned()).collect::<Vec<_>>();
        assert!(selected(&[], "src/a.ts"));
        assert!(selected(&globs(&["*.ts"]), "src/a.ts"));
        assert!(!selected(&globs(&["*.ts"]), "src/a.rs"));
        assert!(!selected(&globs(&["*.ts", "!dist/**"]), "dist/a.ts"));
        assert!(selected(&globs(&["!*.min.js"]), "a.js"));
        assert!(!selected(&globs(&["!*.min.js"]), "a.min.js"));
        assert!(glob(b"**", b"") && glob(b"*", b"") && !glob(b"?", b""));
        assert!(glob(b"src/**/*.rs", b"src/main.rs") && glob(b"src/**/*.rs", b"src/a/b/c.rs"));
        assert!(!glob(b"src/**/*.rs", b"lib/a.rs") && !glob(b"a*b", b"a/b"));
    }

    #[test]
    fn overlapping_stars_match_in_linear_time() {
        // Exponential for a backtracking matcher: many stars that each could take any run.
        let pattern = "*a".repeat(60) + "b";
        let text = "a".repeat(4000);
        assert!(!glob(pattern.as_bytes(), text.as_bytes()));
        let deep = "**/".repeat(100) + "x";
        assert!(!glob(deep.as_bytes(), "a/".repeat(2000).as_bytes()));
        assert!(glob(deep.as_bytes(), ("a/".repeat(2000) + "x").as_bytes()));
        assert!(!glob(&vec![b'*'; MAX_GLOB + 1], b"a"));
    }

    #[test]
    fn context_is_kept_only_around_matches_and_the_scan_is_budgeted() {
        let base = std::env::temp_dir().join(format!("forge-builtin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let mut text = String::new();
        for line in 1..=1000 {
            text.push_str(if line == 500 { "needle\n" } else { "hay\n" });
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "test fixture under the temporary directory"
        )]
        std::fs::write(base.join("f.txt"), &text).unwrap();
        let root = crate::path_guard::open_root("/", base.to_str().unwrap()).unwrap();
        let request = SearchRequest {
            pattern: "needle".into(),
            literal: true,
            ..SearchRequest::default()
        };
        let limits = Limits {
            matches: 10,
            context: 2,
            bytes: 1 << 20,
        };
        let found = search(&root, &request, limits);
        let hit = &found.matches[0];
        assert_eq!(hit.line, 500);
        assert_eq!((hit.context_before.len(), hit.context_after.len()), (2, 2));
        let mut walk = Search {
            needle: b"needle".to_vec(),
            fold: false,
            globs: &[],
            limits,
            collected: Collector::default(),
            cut: false,
            scanned: MAX_SCAN_BYTES,
            entries: 0,
        };
        walk.walk(root.fd(), "", 0);
        assert!(walk.cut && walk.collected.response.matches.is_empty());
        // A FIFO among the files is skipped without opening it, which would block.
        let fifo = std::ffi::CString::new(base.join("pipe").to_str().unwrap()).unwrap();
        #[expect(
            unsafe_code,
            reason = "test: mkfifo makes the FIFO a plain open would block on"
        )]
        // SAFETY: the path is a live C string.
        let made = unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) };
        assert_eq!(made, 0);
        let mut walk = Search {
            needle: b"needle".to_vec(),
            fold: false,
            globs: &[],
            limits,
            collected: Collector::default(),
            cut: false,
            scanned: 0,
            entries: 0,
        };
        walk.file(root.fd(), "pipe", "pipe");
        assert_eq!(walk.collected.response.files_searched, 0);
        let _ = std::fs::remove_dir_all(&base);
    }
}
