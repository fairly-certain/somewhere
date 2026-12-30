//! The box a bundle's process runs in (F141): a view of the filesystem without the
//! daemon's socket, state and runtime directories, and with its configuration directory
//! read-only, so a process of the owner's user cannot reach the socket and be taken as the
//! owner, nor rewrite what the daemon reads at its next start.
//!
//! On Linux the process runs inside Bubblewrap, `bwrap`, which needs no root at each start:
//!
//! ```text
//! bwrap --bind / / --dev /dev --proc /proc --unshare-pid --die-with-parent
//!       --tmpfs <hidden directory>... --bind <private> <private>
//!       --ro-bind <configuration directory> <configuration directory>
//!       --ro-bind /dev/null <each other socket> --chdir <private> -- <private>/<copy>
//! ```
//!
//! The hidden directories are the state directory, the socket's directory when it is outside
//! the state directory, and the user's runtime directory, which holds the session bus and
//! the user's service manager. `--unshare-pid` hides the daemon's and the person's processes,
//! and `--die-with-parent` with the PID namespace ends every process of the box when the
//! daemon dies.
//!
//! On macOS it runs under `sandbox-exec` with a profile that allows by default and denies
//! reads and writes under the state directory except the private directory, writes under
//! the configuration directory, a connect to each of the daemon's sockets, and signals to
//! other processes. The paths reach the profile as parameters, never as profile text.
//!
//! A provider bundle's process has no network of its own (K3 decision 5): on Linux its box
//! adds `--unshare-net`, so a TCP connect fails `ENETUNREACH` and a name lookup fails, while a
//! Unix socket in its private directory still answers. On macOS the profile denies it every
//! outbound connection to an IP address. It reaches a Unix socket through `deps.http` on its
//! pipe, and an HTTPS destination through the broker's socket in its private directory.
//!
//! The first tier's box does not stop a capability bundle's process from reaching TCP, a
//! process that may reach the Docker engine or abstract sockets, files of the user that others
//! run later, or reads outside the hidden directories.
//!
//! An untrusted bundle runs in the second tier (provider-kinds-k4.md, decision 1): every
//! namespace unshared, its own session, no capability, a cleared environment, `/usr`
//! read-only with its links, `/proc`, a minimal `/dev`, a private `/tmp`, and its private
//! directory as the only path of the user's:
//!
//! ```text
//! bwrap --unshare-all --die-with-parent --new-session --cap-drop ALL --clearenv
//!       --ro-bind /usr /usr --symlink usr/lib /lib ... --proc /proc --dev /dev --tmpfs /tmp
//!       --bind <private> <private> --chdir <private> -- <private>/<copy>
//! ```
//!
//! The broker's socket is in the private directory, so it still answers. The home, the
//! configuration, state and runtime directories are not in the box at all. The box runs
//! inside a systemd user scope that limits its memory, CPU and processes ([`crate::scope`]).
//! macOS has no per-tree limit without root, so it refuses an untrusted bundle.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use sw_kernel::reason::Reason;

/// Typed reason returned when a host OS confinement mechanism cannot satisfy the requested
/// bundle isolation tier (for example, Tier-2 untrusted execution on macOS `sandbox-exec`).
pub const CONFINEMENT_UNSUPPORTED_HOST: Reason = Reason::new("SW_CONFINEMENT_UNSUPPORTED_HOST");

/// Typed refusal from confinement planning or host-matrix enforcement.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct ConfineError {
    pub reason: Reason,
    pub message: String,
}

impl ConfineError {
    pub fn unsupported_host(message: impl Into<String>) -> Self {
        Self {
            reason: CONFINEMENT_UNSUPPORTED_HOST,
            message: message.into(),
        }
    }

    pub fn isolation(message: impl Into<String>) -> Self {
        Self {
            reason: crate::host::ISOLATION,
            message: message.into(),
        }
    }
}

/// The daemon's own paths a bundle's process must not reach.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Confine {
    /// The state directory: the store, the log, the socket by default and every process's
    /// private directory.
    pub state: PathBuf,
    /// The daemon's socket.
    pub socket: PathBuf,
    /// The configuration directory: `forge.yaml`, the policy, the saved approvals and the
    /// installed bundles.
    pub config: PathBuf,
    /// The user's runtime directory, `XDG_RUNTIME_DIR`, when the daemon has one.
    pub runtime: Option<PathBuf>,
    /// The daemon's other sockets, such as the harness's control socket.
    pub sockets: Vec<PathBuf>,
}

/// Whether a boxed process shares the host's network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    /// The host's network: a capability bundle's, until K4.
    Host,
    /// None of its own: a provider bundle's, whose every call out goes through its pipe or
    /// the broker's socket.
    Unshared,
}

/// Which box a bundle's process runs in: the operator's trust decides it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    /// A trusted bundle's: the user's view less the daemon's own directories (K2).
    First,
    /// An untrusted bundle's: its private directory and `/usr` read-only, nothing else (K4).
    Second,
}

/// Which role confinement profile governs a bundle's execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoleProfile {
    /// Standard compute provider bundle (no host binary argv actuation).
    Compute,
    /// Separate `IngressActuator` role carrying an explicit single-binary argv allowlist.
    IngressActuator(sw_bundle::ingress_role::IngressActuatorProfile),
}

/// Checks whether a bundle running at `(tier, role_profile)` may invoke `argv` as an ingress
/// actuator command. Tier-2 compute bundles are always refused, and `IngressActuator` bundles
/// are restricted strictly to their explicit single-binary argv allowlist.
pub fn authorize_actuator_exec(
    tier: Tier,
    profile: &RoleProfile,
    argv: &[String],
) -> Result<(), ConfineError> {
    match (tier, profile) {
        (Tier::Second, _) => Err(ConfineError::isolation(
            "Tier-2 compute bundles cannot invoke IngressActuator exec",
        )),
        (Tier::First, RoleProfile::Compute) => Err(ConfineError::isolation(
            "compute bundles cannot invoke IngressActuator exec; declare the separate IngressActuator role",
        )),
        (Tier::First, RoleProfile::IngressActuator(actuator)) => actuator
            .authorize(argv)
            .map_err(|e| ConfineError::isolation(e.to_string())),
    }
}

/// Validates a bundle's host confinement matrix and `IngressActuator` role profile (plus
/// optional actuator command `argv`) before allocating or spawning any process in `host.rs`.
pub(crate) fn check_launch_actuator(
    installed: &crate::installed::Installed,
    actuator_argv: Option<&[String]>,
) -> Result<(), ConfineError> {
    let declares_cap = installed
        .manifest
        .caps()
        .contains(&sw_bundle::role::BundleCap::IngressActuator);
    if !declares_cap {
        if let Some(argv) = actuator_argv {
            authorize_actuator_exec(installed.tier(), &RoleProfile::Compute, argv)?;
        }
    } else {
        if installed.manifest.ingress_role().is_none() {
            return Err(ConfineError::isolation(
                "ingress_actuator bundle must declare ingress_role",
            ));
        }
        if installed.tier() == Tier::Second {
            return Err(ConfineError::isolation(
                "Tier-2 untrusted bundles cannot launch with the ingress_actuator cap",
            ));
        }
        let profile = installed.manifest.ingress_actuator().ok_or_else(|| {
            ConfineError::isolation(
                "ingress_actuator bundle must declare an ingress_actuator binary/argv allowlist profile",
            )
        })?;
        if !profile.binary.is_absolute() {
            return Err(ConfineError::isolation(format!(
                "ingress_actuator binary must be an absolute path, got {:?}",
                profile.binary
            )));
        }
        let role_profile = RoleProfile::IngressActuator(profile.clone());
        match actuator_argv {
            Some(argv) => authorize_actuator_exec(installed.tier(), &role_profile, argv)?,
            None => {
                if profile.allowed_argv_prefixes.is_empty() {
                    return Err(ConfineError::isolation(
                        "ingress_actuator bundle allowlist is empty; refusing launch",
                    ));
                }
            }
        }
    }
    if !cfg!(feature = "planted") {
        Confine::check_matrix(Mechanism::here(), installed.tier(), installed.limits.any())?;
    }
    Ok(())
}

/// The directories of `/usr` the second tier links at the root, as a merged `/usr` has them.
const USR_LINKS: [&str; 4] = ["lib", "lib64", "bin", "sbin"];

/// A boxed command: the program, its arguments and the environment it starts with, which
/// the box clears again before the bundle's executable runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Boxed {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub env: Vec<(&'static str, OsString)>,
}

/// What confines a bundle's process on this host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mechanism {
    Bwrap,
    SandboxExec,
}

impl Mechanism {
    /// This host's mechanism.
    pub fn here() -> Mechanism {
        if cfg!(target_os = "macos") {
            Mechanism::SandboxExec
        } else {
            Mechanism::Bwrap
        }
    }

    /// The name the module row's isolation gives it.
    pub fn as_str(self) -> &'static str {
        match self {
            Mechanism::Bwrap => "bwrap",
            Mechanism::SandboxExec => "sandbox-exec",
        }
    }
}

/// Where `sandbox-exec` is on every macOS that has it.
pub const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

/// A path as the kernel resolves it, where it exists: macOS's sandbox matches resolved
/// paths, so `/var` must be `/private/var`.
fn resolved(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

impl Confine {
    /// The directories the box hides with an empty directory, ancestors first: the state
    /// directory, the socket's directory when it is outside the state directory and is not
    /// the root, and the runtime directory. A directory that does not exist hides nothing
    /// and is left out, so the box never creates one on the host.
    pub fn hidden(&self) -> Vec<PathBuf> {
        let mut hidden = vec![self.state.clone()];
        if let Some(dir) = self.socket.parent()
            && !self.socket.starts_with(&self.state)
            && dir.parent().is_some()
        {
            hidden.push(dir.to_path_buf());
        }
        hidden.extend(self.runtime.clone());
        hidden.retain(|d| d.is_dir());
        hidden.sort_by_key(|d| d.components().count());
        hidden.dedup();
        hidden
    }

    /// The daemon's sockets outside the hidden directories, each hidden by `/dev/null` bound
    /// over it. One that does not exist is left out, so the box never creates one. Each is
    /// named by its path with every link resolved, since `bwrap` binds over the path it is
    /// given and cannot through a link, as `/var/run` is one to `/run` (K2 phase 3).
    fn covered(&self, hidden: &[PathBuf]) -> Vec<PathBuf> {
        let mut covered: Vec<PathBuf> = std::iter::once(&self.socket)
            .chain(&self.sockets)
            .filter_map(|s| s.canonicalize().ok())
            .filter(|s| !hidden.iter().any(|d| s.starts_with(d)))
            .collect();
        covered.dedup();
        covered
    }

    /// The arguments to `bwrap` that run `executable` boxed, with `private` as its
    /// working directory.
    pub fn bwrap_args(&self, private: &Path, executable: &Path, network: Network) -> Vec<OsString> {
        let mut args: Vec<OsString> = [
            "--bind",
            "/",
            "/",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--unshare-pid",
            "--die-with-parent",
            "--clearenv",
        ]
        .into_iter()
        .map(OsString::from)
        .collect();
        if network == Network::Unshared {
            args.push("--unshare-net".into());
        }
        let hidden = self.hidden();
        for dir in &hidden {
            args.push("--tmpfs".into());
            args.push(dir.into());
        }
        args.extend(["--bind".into(), private.into(), private.into()]);
        if self.config.is_dir() {
            args.extend([
                "--ro-bind".into(),
                self.config.clone().into(),
                self.config.clone().into(),
            ]);
        }
        for socket in self.covered(&hidden) {
            args.extend(["--ro-bind".into(), "/dev/null".into(), socket.into()]);
        }
        args.extend([
            "--chdir".into(),
            private.into(),
            "--".into(),
            executable.into(),
        ]);
        args
    }

    /// The arguments to `bwrap` that run `executable` in the second tier's box, with
    /// `private` as its working directory and the only path of the user's it sees.
    pub fn narrow_args(private: &Path, executable: &Path) -> Vec<OsString> {
        let mut args: Vec<OsString> = [
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--cap-drop",
            "ALL",
            "--clearenv",
            "--ro-bind",
            "/usr",
            "/usr",
        ]
        .into_iter()
        .map(OsString::from)
        .collect();
        for link in USR_LINKS {
            if Path::new("/usr").join(link).is_dir() {
                args.extend([
                    "--symlink".into(),
                    format!("usr/{link}").into(),
                    format!("/{link}").into(),
                ]);
            }
        }
        args.extend(
            ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]
                .into_iter()
                .map(OsString::from),
        );
        args.extend([
            "--bind".into(),
            private.into(),
            private.into(),
            "--chdir".into(),
            private.into(),
            "--".into(),
            executable.into(),
        ]);
        args
    }

    /// The `sandbox-exec` profile, its paths as parameters: `STATE`, `PRIVATE`, `CONFIG` and
    /// `SOCKET_<n>` for each socket.
    pub fn sandbox_profile(&self, network: Network) -> String {
        let mut profile = String::from(
            "(version 1)\n(allow default)\n\
             (deny file-read* file-write* (subpath (param \"STATE\")))\n\
             (allow file-read* file-write* (subpath (param \"PRIVATE\")))\n\
             (deny file-write* (subpath (param \"CONFIG\")))\n\
             (deny signal (target others))\n",
        );
        if network == Network::Unshared {
            profile.push_str("(deny network-outbound (remote ip))\n");
        }
        for n in 0..=self.sockets.len() {
            profile.push_str(&format!(
                "(deny network-outbound (remote unix-socket (path-literal (param \"SOCKET_{n}\"))))\n"
            ));
        }
        profile
    }

    /// The arguments to `sandbox-exec` that run `executable` under the profile.
    pub fn sandbox_args(
        &self,
        private: &Path,
        executable: &Path,
        network: Network,
    ) -> Vec<OsString> {
        let param = |name: &str, path: &Path| {
            let mut arg = OsString::from(format!("{name}="));
            arg.push(resolved(path));
            ["-D".into(), arg]
        };
        let mut args: Vec<OsString> = vec!["-p".into(), self.sandbox_profile(network).into()];
        args.extend(param("STATE", &self.state));
        args.extend(param("PRIVATE", private));
        args.extend(param("CONFIG", &self.config));
        for (n, socket) in std::iter::once(&self.socket)
            .chain(&self.sockets)
            .enumerate()
        {
            args.extend(param(&format!("SOCKET_{n}"), socket));
        }
        args.push(executable.into());
        args
    }

    /// Checks the explicit Linux (`bwrap`) vs. macOS (`sandbox-exec`) confinement matrix:
    /// - Linux (`Bwrap`): runs both Tier-1 trusted/signed and Tier-2 untrusted bundles.
    /// - macOS (`SandboxExec`): runs Tier-1 trusted/signed bundles without a cgroup scope;
    ///   refuses Tier-2 untrusted bundles (and scoped limits) fail-closed with
    ///   [`CONFINEMENT_UNSUPPORTED_HOST`].
    pub fn check_matrix(
        mechanism: Mechanism,
        tier: Tier,
        scoped: bool,
    ) -> Result<(), ConfineError> {
        match (mechanism, tier, scoped) {
            (Mechanism::Bwrap, Tier::First | Tier::Second, _) => Ok(()),
            (Mechanism::SandboxExec, Tier::First, false) => Ok(()),
            (Mechanism::SandboxExec, Tier::Second, _) => Err(ConfineError::unsupported_host(
                "macOS (sandbox-exec) cannot enforce Tier-2 untrusted process-tree memory, CPU or PID isolation without root; run untrusted bundles inside a Linux container or VM with bwrap + cgroup v2",
            )),
            (Mechanism::SandboxExec, Tier::First, true) => Err(ConfineError::unsupported_host(
                "macOS (sandbox-exec) cannot limit one process tree's memory, CPU or processes without root; run scoped bundles inside a Linux container or VM, or omit limits for macOS Tier-1",
            )),
        }
    }

    /// Builds the boxed command for an explicit `mechanism`, enforcing [`Self::check_matrix`]
    /// before checking host binaries.
    pub fn program_for(
        &self,
        mechanism: Mechanism,
        private: &Path,
        executable: &Path,
        network: Network,
        tier: Tier,
        scope: Option<(&str, &crate::scope::Limits)>,
    ) -> Result<Boxed, ConfineError> {
        Self::check_matrix(mechanism, tier, scope.is_some())?;
        match mechanism {
            Mechanism::Bwrap => {
                let bwrap = bwrap().ok_or_else(|| {
                    ConfineError::isolation(
                        "bubblewrap (bwrap) is not installed on this host, so a bundle's process cannot be boxed",
                    )
                })?;
                let args = match tier {
                    Tier::First => self.bwrap_args(private, executable, network),
                    Tier::Second => Confine::narrow_args(private, executable),
                };
                let Some((unit, limits)) = scope else {
                    return Ok(Boxed {
                        program: bwrap,
                        args,
                        env: Vec::new(),
                    });
                };
                let systemd_run = crate::scope::available(self.runtime.as_deref())
                    .map_err(ConfineError::isolation)?;
                let runtime = self.runtime.as_deref().unwrap_or(Path::new("/"));
                let mut scoped = crate::scope::args(unit, limits);
                scoped.push(bwrap.into());
                scoped.extend(args);
                Ok(Boxed {
                    program: systemd_run,
                    args: scoped,
                    env: crate::scope::environment(runtime).into_iter().collect(),
                })
            }
            Mechanism::SandboxExec => {
                let program = PathBuf::from(SANDBOX_EXEC);
                if !program.is_file() {
                    return Err(ConfineError::isolation(format!(
                        "{SANDBOX_EXEC} is not on this host, so a bundle's process cannot be boxed"
                    )));
                }
                Ok(Boxed {
                    program,
                    args: self.sandbox_args(private, executable, network),
                    env: Vec::new(),
                })
            }
        }
    }

    /// The command that runs `executable` boxed on this host in `tier`'s box, inside a scope
    /// named `scope`'s unit with its limits when it names one, or why this host cannot.
    pub fn program(
        &self,
        private: &Path,
        executable: &Path,
        network: Network,
        tier: Tier,
        scope: Option<(&str, &crate::scope::Limits)>,
    ) -> Result<Boxed, ConfineError> {
        self.program_for(Mechanism::here(), private, executable, network, tier, scope)
    }
}

/// Where `bwrap` is: the first on the daemon's `PATH`, else `/usr/bin/bwrap`.
pub fn bwrap() -> Option<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .chain([PathBuf::from("/usr/bin")])
        .map(|dir| dir.join("bwrap"))
        .find(|p| p.is_file())
}

/// Whether a boxed start's standard error says the box itself failed, not the bundle:
/// `bwrap` prefixes its own failures with its name.
pub fn box_failed(line: &str) -> bool {
    line.starts_with("bwrap: ") || line.starts_with("sandbox-exec: ") || crate::scope::failed(line)
}

#[cfg(test)]
#[path = "confine_tests.rs"]
mod tests;
