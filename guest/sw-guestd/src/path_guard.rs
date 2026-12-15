//! Root-confined paths for the workspace worker. A request names a root and paths relative to
//! it. The root is the guest user's home, a directory under it (home-relative, or absolute
//! below the home), or in local test mode one under a root the agent was started with: the
//! trusted base is opened by path and every component after it is walked as a request path is.
//! A path may not be absolute or hold `..`; it is walked one component at a time with
//! `openat(O_NOFOLLOW)`, so the kernel never follows a link for us. A symbolic link inside the
//! root is resolved by hand and only while it stays inside the root: an absolute target, or one
//! that climbs above the root, is refused. FIFOs, sockets and devices are refused where a file
//! is wanted, and are never opened.

use crate::fsys::{self, Stat};
use std::collections::VecDeque;
use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::sync::OnceLock;
use sw_guest_protocol::wire::Problem;

const MAX_LINK_HOPS: usize = 40;

/// Extra trusted bases, set once by a worker the agent started in local test mode.
static TEST_BASES: OnceLock<Vec<String>> = OnceLock::new();

/// Trusts `bases` beside the home, for local test mode only.
pub(crate) fn allow_bases(bases: Vec<String>) {
    let _ = TEST_BASES.set(bases);
}

/// The extra trusted bases, which the agent passes on to the workers it starts.
pub(crate) fn test_bases() -> &'static [String] {
    TEST_BASES.get().map_or(&[], Vec::as_slice)
}

pub(crate) fn problem(code: &str, message: impl Into<String>) -> Problem {
    Problem::new(code, message)
}

/// Maps an I/O error to the protocol's codes.
pub(crate) fn io_problem(error: &io::Error, path: &str) -> Problem {
    let code = match error.raw_os_error() {
        Some(libc::ENOENT) => "not_found",
        Some(libc::EACCES | libc::EPERM) => "permission_denied",
        Some(libc::ELOOP) => "escape_refused",
        Some(libc::ENOTDIR) => "not_a_directory",
        Some(libc::EISDIR) => "is_directory",
        _ => "io",
    };
    problem(code, format!("{path}: {error}"))
}

/// The components of a request path. Empty and `.` components are dropped; an empty path
/// is the root itself.
pub(crate) fn split(path: &str) -> Result<Vec<String>, Problem> {
    if path.contains('\0') {
        return Err(problem("invalid_path", "a path may not contain NUL"));
    }
    if path.starts_with('/') {
        return Err(problem(
            "escape_refused",
            format!("{path}: paths are relative to the root"),
        ));
    }
    let mut parts = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                return Err(problem(
                    "escape_refused",
                    format!("{path}: `..` is refused"),
                ));
            }
            _ => parts.push(part.to_owned()),
        }
    }
    Ok(parts)
}

/// A file operation's path: a trailing `/` says the path is a directory, so it is refused
/// rather than dropped.
pub(crate) fn file_path(path: &str) -> Result<(), Problem> {
    if path.ends_with('/') {
        return Err(problem(
            "invalid_path",
            format!("{path}: a file path may not end in `/`"),
        ));
    }
    Ok(())
}

/// An open, confining root directory.
#[derive(Debug)]
pub(crate) struct Root {
    fd: OwnedFd,
    /// The absolute path the root was opened by, for working directories and messages.
    pub(crate) display: String,
}

/// Where a path led: the directory holding its last component and that component's name
/// (`None` when the path names a directory reached in full, such as the root itself), its
/// canonical path relative to the root, and its metadata (`None` when it does not exist).
/// `missing` names the directories between `dir` and `name` that do not exist yet, when the
/// walk was asked to allow them.
#[derive(Debug)]
pub(crate) struct Target {
    pub(crate) dir: OwnedFd,
    pub(crate) name: Option<String>,
    pub(crate) path: String,
    pub(crate) stat: Option<Stat>,
    pub(crate) missing: Vec<String>,
}

/// The trusted base an absolute `root` lies under, and the rest of it: the home, or in local
/// test mode one of the agent's test bases. The longest base wins.
fn base_of<'a>(home: &'a str, root: &'a str) -> Option<(&'a str, &'a str)> {
    let bases = test_bases().iter().map(String::as_str);
    std::iter::once(home)
        .chain(bases)
        .filter_map(|base| {
            let base = base.trim_end_matches('/');
            let rest = root.strip_prefix(base)?;
            (rest.is_empty() || rest.starts_with('/')).then_some((base, rest))
        })
        .max_by_key(|(base, _)| base.len())
}

pub(crate) fn open_root(home: &str, root: &str) -> Result<Root, Problem> {
    if root.contains('\0') || root.split('/').any(|part| part == "..") {
        return Err(problem(
            "escape_refused",
            format!("root {root:?} may not hold `..`"),
        ));
    }
    let (base, rest) = if root.starts_with('/') {
        base_of(home, root).ok_or_else(|| {
            problem(
                "escape_refused",
                format!("root {root} is outside the guest user's home"),
            )
        })?
    } else {
        (home.trim_end_matches('/'), root)
    };
    let base = if base.is_empty() { "/" } else { base };
    let not_found = |mut found: Problem| {
        if matches!(found.code.as_str(), "not_found" | "parent_not_found") {
            found.code = "root_not_found".into();
        }
        found
    };
    // The base comes from the account database or the agent's own arguments, never a request.
    let fd = fsys::open_dir_path(base).map_err(|e| not_found(io_problem(&e, base)))?;
    let trusted = Root {
        fd,
        display: base.to_owned(),
    };
    let (fd, canonical) = trusted
        .open_dir(rest.trim_start_matches('/'))
        .map_err(not_found)?;
    let display = match canonical.as_str() {
        "" => base.to_owned(),
        _ => format!("{}/{canonical}", base.trim_end_matches('/')),
    };
    Ok(Root { fd, display })
}

impl Root {
    pub(crate) fn fd(&self) -> &OwnedFd {
        &self.fd
    }

    pub(crate) fn path(&self) -> &str {
        &self.display
    }

    /// Walks `path` inside the root. With `follow_final` a link in the last component is
    /// resolved too. With `allow_missing` a missing directory on the way ends the walk with
    /// the rest of the path in [`Target::missing`], unless a link named it: a link to a
    /// directory that does not exist is refused, so nothing is ever made through one.
    pub(crate) fn resolve(
        &self,
        path: &str,
        follow_final: bool,
        allow_missing: bool,
    ) -> Result<Target, Problem> {
        let fail = |e: io::Error| io_problem(&e, path);
        let mut queue: VecDeque<String> = split(path)?.into();
        let mut stack = vec![self.fd.try_clone().map_err(fail)?];
        let mut names: Vec<String> = Vec::new();
        let mut hops = 0;
        // How many components at the front of the queue came from a link's target.
        let mut linked = 0usize;
        while let Some(part) = queue.pop_front() {
            let from_link = linked > 0;
            linked = linked.saturating_sub(1);
            if part.is_empty() || part == "." {
                continue;
            }
            if part == ".." {
                // Only a link's target reaches here.
                if names.pop().is_none() {
                    return Err(problem(
                        "escape_refused",
                        format!("{path}: a link leaves the root"),
                    ));
                }
                stack.pop();
                continue;
            }
            let last = queue.is_empty();
            let Some(top) = stack.last() else {
                return Err(problem(
                    "escape_refused",
                    format!("{path}: a link leaves the root"),
                ));
            };
            let canonical = |names: &[String]| {
                let mut all = names.to_vec();
                all.push(part.clone());
                all.join("/")
            };
            let stat = match fsys::lstat_at(top, &part) {
                Ok(stat) => Some(stat),
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => None,
                Err(e) => return Err(fail(e)),
            };
            match stat {
                None if last => {
                    return Ok(Target {
                        dir: top.try_clone().map_err(fail)?,
                        name: Some(part.clone()),
                        path: canonical(&names),
                        stat: None,
                        missing: Vec::new(),
                    });
                }
                None if allow_missing && from_link => {
                    return Err(problem(
                        "dangling_link",
                        format!(
                            "{path}: a link names directory {} that does not exist",
                            canonical(&names)
                        ),
                    ));
                }
                None if allow_missing => {
                    let mut missing = vec![part.clone()];
                    while let Some(rest) = queue.pop_front() {
                        if !rest.is_empty() && rest != "." {
                            missing.push(rest);
                        }
                    }
                    let name = missing.pop();
                    let mut all = names.clone();
                    all.extend(missing.iter().cloned());
                    all.extend(name.clone());
                    return Ok(Target {
                        dir: top.try_clone().map_err(fail)?,
                        name,
                        path: all.join("/"),
                        stat: None,
                        missing,
                    });
                }
                None => {
                    return Err(problem(
                        "parent_not_found",
                        format!("{path}: directory {} does not exist", canonical(&names)),
                    ));
                }
                Some(stat) if stat.is_symlink() && (follow_final || !last) => {
                    hops += 1;
                    if hops > MAX_LINK_HOPS {
                        return Err(problem("escape_refused", format!("{path}: too many links")));
                    }
                    let target = fsys::readlinkat(top, &part).map_err(fail)?;
                    let target = String::from_utf8(target).map_err(|_| {
                        problem("invalid_path", format!("{path}: a link is not UTF-8"))
                    })?;
                    if target.starts_with('/') {
                        return Err(problem(
                            "escape_refused",
                            format!("{path}: link {} points outside the root", canonical(&names)),
                        ));
                    }
                    let pieces: Vec<&str> = target.split('/').collect();
                    linked += pieces.len();
                    for piece in pieces.into_iter().rev() {
                        queue.push_front(piece.to_owned());
                    }
                    continue;
                }
                Some(stat) if last => {
                    return Ok(Target {
                        dir: top.try_clone().map_err(fail)?,
                        name: Some(part.clone()),
                        path: canonical(&names),
                        stat: Some(stat),
                        missing: Vec::new(),
                    });
                }
                Some(stat) if !stat.is_dir() => {
                    return Err(problem(
                        "not_a_directory",
                        format!("{path}: {} is not a directory", canonical(&names)),
                    ));
                }
                Some(_) => {}
            }
            let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;
            let next = fsys::openat(top, &part, flags, 0).map_err(fail)?;
            stack.push(next);
            names.push(part);
        }
        let Some(dir) = stack.pop() else {
            return Err(problem(
                "escape_refused",
                format!("{path}: a link leaves the root"),
            ));
        };
        let stat = fsys::fstat(&dir).map_err(fail)?;
        Ok(Target {
            dir,
            name: None,
            path: names.join("/"),
            stat: Some(stat),
            missing: Vec::new(),
        })
    }

    /// Opens a regular file, following links inside the root.
    pub(crate) fn open_file(&self, path: &str) -> Result<(File, Stat, String), Problem> {
        file_path(path)?;
        let target = self.resolve(path, true, false)?;
        let name = match (&target.name, target.stat) {
            (_, None) => return Err(problem("not_found", format!("{path}: no such file"))),
            (None, _) => return Err(problem("is_directory", format!("{path} is a directory"))),
            (Some(_), Some(stat)) if stat.is_dir() => {
                return Err(problem("is_directory", format!("{path} is a directory")));
            }
            (Some(_), Some(stat)) if !stat.is_file() => {
                return Err(problem(
                    "not_regular",
                    format!("{path} is a {}, not a regular file", stat.kind()),
                ));
            }
            (Some(name), Some(_)) => name,
        };
        match fsys::open_regular(&target.dir, name).map_err(|e| io_problem(&e, path))? {
            Ok((fd, stat)) => Ok((File::from(fd), stat, target.path)),
            Err(stat) => Err(problem(
                "not_regular",
                format!("{path} changed into a {}", stat.kind()),
            )),
        }
    }

    /// Opens a directory, following links inside the root.
    pub(crate) fn open_dir(&self, path: &str) -> Result<(OwnedFd, String), Problem> {
        let target = self.resolve(path, true, false)?;
        match (target.name, target.stat) {
            (None, _) => Ok((target.dir, target.path)),
            (Some(_), None) => Err(problem("not_found", format!("{path}: no such directory"))),
            (Some(name), Some(stat)) if stat.is_dir() => {
                let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;
                let fd =
                    fsys::openat(&target.dir, &name, flags, 0).map_err(|e| io_problem(&e, path))?;
                Ok((fd, target.path))
            }
            (Some(_), Some(_)) => Err(problem(
                "not_a_directory",
                format!("{path} is not a directory"),
            )),
        }
    }
}

/// Makes the directories `parts` under `dir` (mode 0755), each opened without following a
/// link, and returns the last. Each directory this call made is added to `made` with its
/// parent, so a failed batch can remove it again; one that appeared meanwhile is used as found.
pub(crate) fn make_dirs(
    dir: &OwnedFd,
    parts: &[String],
    made: &mut Vec<(OwnedFd, String)>,
) -> io::Result<OwnedFd> {
    let mut current = dir.try_clone()?;
    for part in parts {
        match fsys::mkdirat(&current, part, 0o755) {
            Ok(()) => made.push((current.try_clone()?, part.clone())),
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {}
            Err(e) => return Err(e),
        }
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;
        current = fsys::openat(&current, part, flags, 0)?;
    }
    Ok(current)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::unix::fs::symlink;
    use std::path::{Path, PathBuf};

    fn fixture(name: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!("forge-guard-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("root/src/deep")).unwrap();
        std::fs::create_dir_all(base.join("outside")).unwrap();
        #[expect(
            clippy::disallowed_methods,
            reason = "test fixture under the temporary directory"
        )]
        let write = |path: &Path, text: &str| std::fs::write(path, text).unwrap();
        write(&base.join("root/src/a.txt"), "inside\n");
        write(&base.join("outside/secret"), "secret\n");
        symlink("../a.txt", base.join("root/src/deep/up")).unwrap();
        symlink("../../outside/secret", base.join("root/src/escape")).unwrap();
        symlink(base.join("outside/secret"), base.join("root/src/absolute")).unwrap();
        symlink("deep", base.join("root/src/alias")).unwrap();
        symlink("loop", base.join("root/src/loop")).unwrap();
        base
    }

    fn read(root: &Root, path: &str) -> Result<String, Problem> {
        let (mut file, _, _) = root.open_file(path)?;
        let mut text = String::new();
        file.read_to_string(&mut text).unwrap();
        Ok(text)
    }

    #[test]
    fn paths_stay_inside_the_root() {
        let base = fixture("escape");
        let root = open_root("/", base.join("root").to_str().unwrap()).unwrap();
        assert_eq!(read(&root, "src/a.txt").unwrap(), "inside\n");
        assert_eq!(read(&root, "./src//a.txt").unwrap(), "inside\n");
        // A link that stays inside resolves, through directories too.
        assert_eq!(read(&root, "src/deep/up").unwrap(), "inside\n");
        assert_eq!(read(&root, "src/alias/up").unwrap(), "inside\n");
        let (_, _, canonical) = root.open_file("src/alias/up").unwrap();
        assert_eq!(canonical, "src/a.txt");
        for (path, code) in [
            ("../outside/secret", "escape_refused"),
            ("src/../../outside/secret", "escape_refused"),
            ("/etc/passwd", "escape_refused"),
            ("src/escape", "escape_refused"),
            ("src/absolute", "escape_refused"),
            ("src/loop", "escape_refused"),
            ("src/missing", "not_found"),
            ("src/missing/x", "parent_not_found"),
            ("src/a.txt/x", "not_a_directory"),
            ("src", "is_directory"),
            ("", "is_directory"),
            ("a\0b", "invalid_path"),
        ] {
            assert_eq!(read(&root, path).unwrap_err().code, code, "{path}");
        }
        assert!(matches!(open_root("/x", "a/../b"), Err(p) if p.code == "escape_refused"));
        assert!(
            matches!(open_root("/nonexistent-forge", ""), Err(p) if p.code == "root_not_found")
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn special_files_are_refused_without_blocking() {
        let base = fixture("special");
        let made = std::process::Command::new("mkfifo")
            .arg(base.join("root/src/pipe"))
            .status()
            .unwrap();
        assert!(made.success());
        let root = open_root("/", base.join("root").to_str().unwrap()).unwrap();
        assert_eq!(read(&root, "src/pipe").unwrap_err().code, "not_regular");
        assert_eq!(read(&root, "/dev/null").unwrap_err().code, "escape_refused");
        let dev = open_root("/", "/dev").unwrap();
        assert_eq!(read(&dev, "null").unwrap_err().code, "not_regular");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn missing_parents_resolve_canonically_and_are_made_without_links() {
        let base = fixture("create");
        let root = open_root("/", base.join("root").to_str().unwrap()).unwrap();
        // Through an in-root link to an existing directory, the canonical path is the real one.
        let target = root
            .resolve("src/alias/new/dir/file.txt", true, true)
            .unwrap();
        assert_eq!(target.path, "src/deep/new/dir/file.txt");
        assert_eq!(target.missing, ["new", "dir"]);
        assert_eq!(target.name.as_deref(), Some("file.txt"));
        assert!(target.stat.is_none());
        let mut made = Vec::new();
        make_dirs(&target.dir, &target.missing, &mut made).unwrap();
        assert!(base.join("root/src/deep/new/dir").is_dir());
        assert_eq!(made.len(), 2);
        // A link to a directory that does not exist is never made through.
        symlink("nowhere", base.join("root/src/dangling")).unwrap();
        let refused = root.resolve("src/dangling/f.txt", true, true).unwrap_err();
        assert_eq!(refused.code, "dangling_link");
        assert!(!base.join("root/src/nowhere").exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn roots_are_confined_to_trusted_bases() {
        let base = fixture("roots");
        let home = base.join("root");
        let home = home.to_str().unwrap();
        // Home-relative and absolute-under-home roots open; the display is canonical.
        assert_eq!(
            open_root(home, "src").unwrap().display,
            format!("{home}/src")
        );
        assert_eq!(
            open_root(home, &format!("{home}/src/alias"))
                .unwrap()
                .display,
            format!("{home}/src/deep")
        );
        assert_eq!(open_root(home, "").unwrap().display, home);
        // Outside the home, or out through a link in the root itself: refused.
        let outside = base.join("outside");
        let outside = outside.to_str().unwrap();
        assert_eq!(open_root(home, outside).unwrap_err().code, "escape_refused");
        assert_eq!(open_root(home, "/").unwrap_err().code, "escape_refused");
        assert_eq!(
            open_root(home, &format!("{home}x")).unwrap_err().code,
            "escape_refused"
        );
        symlink("../outside", base.join("root/out")).unwrap();
        assert_eq!(open_root(home, "out").unwrap_err().code, "escape_refused");
        assert_eq!(
            open_root(home, &format!("{home}/out")).unwrap_err().code,
            "escape_refused"
        );
        assert_eq!(open_root(home, "nope").unwrap_err().code, "root_not_found");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_trailing_slash_on_a_file_is_refused() {
        let base = fixture("slash");
        let root = open_root("/", base.join("root").to_str().unwrap()).unwrap();
        assert_eq!(read(&root, "src/a.txt/").unwrap_err().code, "invalid_path");
        assert!(root.open_dir("src/").is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }
}
