//! The guest command a request describes, prepared as the Go agent's
//! `guestCommand` prepares it: login defaults plus the selected environment,
//! the executable resolved through the selected PATH, and the login identity
//! applied in the child before it changes directory.

use crate::account::{self, Account};
use crate::request::Request;
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

/// Both request commands and workspace workers start without the root
/// agent's environment. Each caller supplies the target user's environment.
#[expect(
    clippy::disallowed_methods,
    reason = "home(process): the guest's command and worker runner"
)]
pub(crate) fn clean_command(program: &str) -> Command {
    let mut command = Command::new(program);
    command.env_clear();
    command
}

pub(crate) struct Prepared {
    program: String,
    argv: Vec<String>,
    directory: String,
    environment: BTreeMap<String, String>,
    credential: Option<(u32, u32, Vec<u32>)>,
}

pub(crate) enum Mode {
    /// A new process group with piped stdio.
    Pipes,
    /// A new session whose controlling terminal is the given slave.
    Terminal,
}

/// Go's `filepath.Clean`.
pub(crate) fn clean(path: &str) -> String {
    if path.is_empty() {
        return ".".into();
    }
    let rooted = path.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|last| *last != "..") {
                    parts.pop();
                } else if !rooted {
                    parts.push("..");
                }
            }
            _ => parts.push(part),
        }
    }
    let joined = parts.join("/");
    match (rooted, joined.is_empty()) {
        (true, _) => format!("/{joined}"),
        (false, true) => ".".into(),
        (false, false) => joined,
    }
}

/// Go's `filepath.Join`: empty elements are ignored and the result cleaned.
pub(crate) fn join(first: &str, second: &str) -> String {
    match (first.is_empty(), second.is_empty()) {
        (true, true) => String::new(),
        (true, false) => clean(second),
        (false, true) => clean(first),
        (false, false) => clean(&format!("{first}/{second}")),
    }
}

fn executable(path: &str) -> bool {
    std::fs::metadata(path)
        .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

pub(crate) fn prepare(request: &Request) -> Result<Prepared, String> {
    let file =
        File::open("/etc/passwd").map_err(|e| format!("guest login user is unavailable: {e}"))?;
    let account = account::lookup(&request.user, file).ok_or_else(|| {
        format!(
            "guest login user is unavailable: user: unknown user {}",
            request.user
        )
    })?;
    let uid = account::parse_id(&account.uid)?;
    let gid = account::parse_id(&account.gid)?;
    // SAFETY: geteuid takes no arguments, cannot fail and touches no memory.
    let euid = unsafe { libc::geteuid() };
    if euid != 0 && account.uid != euid.to_string() {
        return Err("guest agent cannot change the requested login identity".into());
    }
    let directory = if request.directory.is_empty() {
        account.home.clone()
    } else {
        request.directory.clone()
    };
    if !directory.starts_with('/') {
        return Err("guest command directory must be absolute".into());
    }
    let environment = environment(&account, request)?;
    let program = resolve(&request.argv[0], &environment, &directory)?;
    let credential = if euid == 0 {
        let groups = File::open("/etc/group")
            .map_err(|e| format!("open /etc/group: {e}"))
            .and_then(|file| account::group_ids(&account, file))?
            .iter()
            .map(|value| account::parse_id(value))
            .collect::<Result<Vec<u32>, String>>()?;
        Some((uid, gid, groups))
    } else {
        None
    };
    Ok(Prepared {
        program,
        argv: request.argv.clone(),
        directory,
        environment,
        credential,
    })
}

fn parse_semver_key(name: &str) -> Option<(u64, u64, u64)> {
    let trimmed = name.strip_prefix('v').unwrap_or(name);
    let mut parts = trimmed.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().ok()?;
    let patch = parts
        .next()
        .unwrap_or("0")
        .split(['-', '+'])
        .next()
        .unwrap_or("0")
        .parse()
        .ok()?;
    Some((major, minor, patch))
}

/// Discovers an nvm node `bin` directory under `home/.nvm`, honoring
/// `.nvm/alias/default` when it points at an installed version and otherwise
/// choosing the newest installed `versions/node/v*/bin` directory.
fn discover_nvm_bin(home: &str) -> Option<String> {
    let versions_dir = format!("{home}/.nvm/versions/node");
    if let Ok(alias_raw) = std::fs::read_to_string(format!("{home}/.nvm/alias/default")) {
        let mut target = alias_raw.trim().to_owned();
        // Follow one level of simple alias indirection (e.g. default -> lts/* or 22 -> v22.x).
        if !target.is_empty() && !target.starts_with("lts/") {
            let exact = if target.starts_with('v') {
                format!("{versions_dir}/{target}/bin")
            } else {
                format!("{versions_dir}/v{target}/bin")
            };
            if std::path::Path::new(&exact).is_dir() {
                return Some(exact);
            }
            if !target.starts_with('v') {
                target = format!("v{target}");
            }
            if let Ok(entries) = std::fs::read_dir(&versions_dir) {
                // max_by_key keeps the last of equal keys, as a stable sort and pop did, without
                // a sort's code in the binary.
                let newest = entries
                    .flatten()
                    .filter_map(|e| {
                        let name = e.file_name().into_string().ok()?;
                        if name == target || name.starts_with(&format!("{target}.")) {
                            let bin = format!("{versions_dir}/{name}/bin");
                            if std::path::Path::new(&bin).is_dir() {
                                return Some((parse_semver_key(&name).unwrap_or((0, 0, 0)), bin));
                            }
                        }
                        None
                    })
                    .max_by_key(|(k, _)| *k);
                if let Some((_, bin)) = newest {
                    return Some(bin);
                }
            }
        }
    }
    let entries = std::fs::read_dir(&versions_dir).ok()?;
    entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let key = parse_semver_key(&name)?;
            let bin = format!("{versions_dir}/{name}/bin");
            std::path::Path::new(&bin).is_dir().then_some((key, bin))
        })
        .max_by_key(|(k, _)| *k)
        .map(|(_, bin)| bin)
}

/// Builds the default guest `PATH`: `~/.local/bin`, any installed user dev
/// toolchains (mise shims, nvm node/pnpm, volta, fnm, sdkman java/maven/gradle,
/// cargo, go), and the standard system bin directories.
pub(crate) fn default_toolchain_path(home: &str) -> String {
    let mut entries = vec![format!("{home}/.local/bin")];
    let optional = [
        format!("{home}/.local/share/mise/shims"),
        format!("{home}/.local/share/pnpm"),
        format!("{home}/.volta/bin"),
        format!("{home}/.fnm/current/bin"),
        format!("{home}/.sdkman/candidates/java/current/bin"),
        format!("{home}/.sdkman/candidates/maven/current/bin"),
        format!("{home}/.sdkman/candidates/gradle/current/bin"),
        format!("{home}/.cargo/bin"),
        format!("{home}/go/bin"),
    ];
    if let Some(nvm_bin) = discover_nvm_bin(home) {
        entries.push(nvm_bin);
    }
    for dir in optional {
        if std::path::Path::new(&dir).is_dir() && !entries.contains(&dir) {
            entries.push(dir);
        }
    }
    for sys in [
        "/usr/local/sbin",
        "/usr/local/bin",
        "/usr/sbin",
        "/usr/bin",
        "/sbin",
        "/bin",
    ] {
        entries.push(sys.to_owned());
    }
    entries.join(":")
}

/// The login defaults a command's environment starts from. Inserted one by one: a map built
/// from an array sorts it, and that sort's code is budgeted bytes in the guest binary.
pub(crate) fn login_defaults(home: &str, user: &str, path: &str) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for (key, value) in [
        ("HOME", home),
        ("USER", user),
        ("LOGNAME", user),
        ("SHELL", "/bin/bash"),
        ("PATH", path),
    ] {
        env.insert(key.to_owned(), value.to_owned());
    }
    env
}

/// Minimal guest `PATH` used when `SOMEWHERE_CLEAN_ENV=1` opts out of toolchain enrichment.
pub(crate) fn minimal_path(home: &str) -> String {
    format!("{home}/.local/bin:/usr/local/bin:/usr/bin:/bin")
}

/// Whether `env` requests clean-environment mode (`SOMEWHERE_CLEAN_ENV=1` or `true`).
pub(crate) fn is_clean_env(env: &BTreeMap<String, String>) -> bool {
    env.get("SOMEWHERE_CLEAN_ENV")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

fn environment(account: &Account, request: &Request) -> Result<BTreeMap<String, String>, String> {
    let minimal_default = minimal_path(&account.home);
    let toolchain_path = default_toolchain_path(&account.home);
    let mut environment = login_defaults(&account.home, &account.username, &toolchain_path);
    for (key, value) in request.environment.iter().flatten() {
        if key.is_empty() || key.contains(['=', '\0']) || value.contains('\0') {
            return Err("invalid guest environment entry".into());
        }
        environment.insert(key.clone(), value.clone());
    }
    if !is_clean_env(&environment)
        && environment
            .get("PATH")
            .is_some_and(|p| p == &minimal_default)
    {
        environment.insert("PATH".to_owned(), toolchain_path);
    }
    for key in &request.unset_env {
        environment.remove(key);
    }
    if request.terminal.is_some() && environment.get("TERM").is_none_or(String::is_empty) {
        environment.insert("TERM".into(), "xterm-256color".into());
    }
    Ok(environment)
}

fn resolve(
    name: &str,
    environment: &BTreeMap<String, String>,
    directory: &str,
) -> Result<String, String> {
    if name.contains('/') {
        return Ok(name.to_owned());
    }
    let path = environment.get("PATH").map(String::as_str).unwrap_or("");
    // filepath.SplitList: nothing for an empty PATH, otherwise every entry,
    // empty entries included.
    let entries = if path.is_empty() {
        Vec::new()
    } else {
        path.split(':').collect()
    };
    for entry in entries {
        let mut candidate = join(entry, name);
        if !candidate.starts_with('/') {
            candidate = join(directory, &candidate);
        }
        if executable(&candidate) {
            return Ok(candidate);
        }
    }
    Err("guest executable was not found in the selected PATH".into())
}

/// What the child passes to `execve`, built before the fork so the child
/// allocates nothing.
struct Image {
    program: CString,
    _strings: (Vec<CString>, Vec<CString>),
    argv: Vec<*const libc::c_char>,
    environment: Vec<*const libc::c_char>,
}

// SAFETY: the pointers refer to the CStrings the Image owns, which are never changed, moved
// out or freed while it lives, so sending it to another thread keeps them valid.
unsafe impl Send for Image {}
// SAFETY: shared access only reads the pointers and the strings they name.
unsafe impl Sync for Image {}

impl Image {
    fn new(program: CString, argv: Vec<CString>, environment: Vec<CString>) -> Self {
        let pointers = |strings: &[CString]| {
            strings
                .iter()
                .map(|value| value.as_ptr())
                .chain(std::iter::once(std::ptr::null()))
                .collect()
        };
        Self {
            program,
            argv: pointers(&argv),
            environment: pointers(&environment),
            _strings: (argv, environment),
        }
    }

    /// Returns only when `execve` fails.
    unsafe fn execute(&self) {
        // SAFETY: every pointer is a NUL-terminated string the Image owns, and argv and the
        // environment end with a null pointer, as execve requires.
        unsafe {
            libc::execve(
                self.program.as_ptr(),
                self.argv.as_ptr(),
                self.environment.as_ptr(),
            )
        };
    }
}

impl Prepared {
    /// A command ready to spawn. std forks and connects stdio; then, in the
    /// child, this starts a process group or a session, applies the login
    /// identity, enters the directory, for a terminal takes the slave on
    /// stdin as its controlling terminal, and calls `execve` itself, in the
    /// order Go's `forkExec` takes these steps. Calling `execve` here keeps
    /// Go's environment order (sorted `KEY=value` strings) and its refusal
    /// of a file without an interpreter line, where std would run `/bin/sh`.
    pub(crate) fn command(&self, mode: Mode, stdio: [Stdio; 3]) -> io::Result<Command> {
        let invalid = |_| io::Error::from(io::ErrorKind::InvalidInput);
        let directory = CString::new(self.directory.as_str()).map_err(invalid)?;
        let program = CString::new(self.program.as_str()).map_err(invalid)?;
        let argv = self
            .argv
            .iter()
            .map(|arg| CString::new(arg.as_str()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(invalid)?;
        let mut pairs: Vec<String> = self
            .environment
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect();
        // The keys are unique, so an unstable sort orders them as a stable one would.
        pairs.sort_unstable();
        let environment = pairs
            .into_iter()
            .map(CString::new)
            .collect::<Result<Vec<_>, _>>()
            .map_err(invalid)?;
        let image = Image::new(program, argv, environment);
        let credential = self.credential.clone();
        let terminal = matches!(mode, Mode::Terminal);
        let mut command = clean_command(&self.program);
        let [stdin, stdout, stderr] = stdio;
        command.stdin(stdin).stdout(stdout).stderr(stderr);
        // SAFETY: the closure runs in the forked child before exec. It calls only async-signal-safe
        // functions and allocates nothing: the Image, the directory and the groups were built before
        // the fork, and an io::Error from errno does not allocate.
        unsafe {
            command.pre_exec(move || {
                use crate::sys::check;
                // The agent blocks SIGINT and SIGTERM and ignores SIGPIPE;
                // a command starts with neither, as a Go child does.
                let mut empty: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut empty);
                libc::pthread_sigmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut());
                libc::signal(libc::SIGPIPE, libc::SIG_DFL);
                if terminal {
                    check(libc::setsid())?;
                } else {
                    check(libc::setpgid(0, 0))?;
                }
                if let Some((uid, gid, groups)) = &credential {
                    check(libc::setgroups(groups.len(), groups.as_ptr()))?;
                    check(libc::setgid(*gid))?;
                    check(libc::setuid(*uid))?;
                }
                check(libc::chdir(directory.as_ptr()))?;
                if terminal {
                    check(libc::ioctl(0, libc::TIOCSCTTY, 1))?;
                }
                image.execute();
                Err(io::Error::last_os_error())
            });
        }
        Ok(command)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_clean_and_join_as_go_does() {
        for (path, want) in [
            ("", "."),
            ("/", "/"),
            ("a/../..", ".."),
            ("/../a//b/./c/", "/a/b/c"),
            ("a/b/../../..", ".."),
        ] {
            assert_eq!(clean(path), want, "{path}");
        }
        assert_eq!(join("", "x"), "x");
        assert_eq!(join("/usr/bin", ".."), "/usr");
        assert_eq!(join("", ""), "");
    }

    #[test]
    fn programs_resolve_through_the_selected_path() {
        let environment = |path: &str| BTreeMap::from([("PATH".to_owned(), path.to_owned())]);
        assert_eq!(
            resolve("sh", &environment("/nowhere::/bin"), "/"),
            Ok("/bin/sh".into())
        );
        assert!(resolve("sh", &environment(""), "/").is_err());
        assert!(resolve("sh", &BTreeMap::new(), "/").is_err());
        // An empty entry is the working directory.
        assert_eq!(
            resolve("sh", &environment(":"), "/bin"),
            Ok("/bin/sh".into())
        );
        assert_eq!(resolve("./x", &environment(""), "/"), Ok("./x".into()));
    }

    #[test]
    fn default_toolchain_path_discovers_nvm_mise_pnpm_and_sdkman() {
        let base = std::env::temp_dir().join(format!("sw-guestd-path-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let nvm_old = base.join(".nvm/versions/node/v20.11.0/bin");
        let nvm_new = base.join(".nvm/versions/node/v26.13.0/bin");
        let mise = base.join(".local/share/mise/shims");
        let pnpm = base.join(".local/share/pnpm");
        let java = base.join(".sdkman/candidates/java/current/bin");
        for dir in [&nvm_old, &nvm_new, &mise, &pnpm, &java] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let home = base.to_str().unwrap();
        let path = default_toolchain_path(home);
        let parts: Vec<&str> = path.split(':').collect();
        assert_eq!(parts[0], format!("{home}/.local/bin"));
        assert!(parts.contains(&nvm_new.to_str().unwrap()));
        assert!(!parts.contains(&nvm_old.to_str().unwrap()));
        assert!(parts.contains(&mise.to_str().unwrap()));
        assert!(parts.contains(&pnpm.to_str().unwrap()));
        assert!(parts.contains(&java.to_str().unwrap()));

        // Explicit .nvm/alias/default selects the pinned node version.
        std::fs::create_dir_all(base.join(".nvm/alias")).unwrap();
        #[expect(
            clippy::disallowed_methods,
            reason = "test fixture: writes a temporary nvm alias under /tmp"
        )]
        std::fs::write(base.join(".nvm/alias/default"), "20\n").unwrap();
        let aliased = default_toolchain_path(home);
        let aliased_parts: Vec<&str> = aliased.split(':').collect();
        assert!(aliased_parts.contains(&nvm_old.to_str().unwrap()));

        // Minimal default PATH from provider-firecracker is enriched unless SOMEWHERE_CLEAN_ENV=1.
        let account = Account {
            username: "dev".into(),
            uid: "1000".into(),
            gid: "1000".into(),
            home: home.to_owned(),
        };
        let req = |env: BTreeMap<String, String>| Request {
            expected_boot_id: String::new(),
            protocol: 1,
            method: "exec".into(),
            user: "dev".into(),
            argv: vec!["node".into()],
            directory: home.to_owned(),
            environment: Some(env),
            unset_env: Vec::new(),
            sensitive_args: Vec::new(),
            public_env: Vec::new(),
            terminal: None,
        };
        let minimal = format!("{home}/.local/bin:/usr/local/bin:/usr/bin:/bin");
        let enriched = environment(
            &account,
            &req(BTreeMap::from([("PATH".into(), minimal.clone())])),
        )
        .unwrap();
        assert!(enriched["PATH"].contains(nvm_old.to_str().unwrap()));
        let clean = environment(
            &account,
            &req(BTreeMap::from([
                ("PATH".into(), minimal.clone()),
                ("SOMEWHERE_CLEAN_ENV".into(), "1".into()),
            ])),
        )
        .unwrap();
        assert_eq!(clean["PATH"], minimal);
        let custom = environment(
            &account,
            &req(BTreeMap::from([("PATH".into(), "/custom/bin".into())])),
        )
        .unwrap();
        assert_eq!(custom["PATH"], "/custom/bin");
        let _ = std::fs::remove_dir_all(&base);
    }
}
