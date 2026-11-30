//! The limits a bundle's process runs under (provider-kinds-k4.md, decision 2): a transient
//! systemd user scope around its box, made at each start with
//!
//! ```text
//! systemd-run --user --scope --quiet --collect --unit sw-bundle-<bundle>-<start>
//!     -p MemoryMax=<memory>M -p MemorySwapMax=0 -p OOMPolicy=continue -p CPUQuota=<cpu>%
//!     -p TasksMax=<tasks> -- bwrap ...
//! ```
//!
//! `systemd-run --scope` runs its command in place, so `bwrap` keeps the daemon's process as
//! its parent, its process group and `--die-with-parent`. The user's service manager
//! delegates the `memory`, `cpu` and `pids` controllers, so no root is needed. A process
//! past its memory is killed by the kernel; a fork past its tasks fails; its CPU time is at
//! most its share. A host without the user's service manager refuses a start that needs a
//! scope, `SW_EXTENSION_ISOLATION`, before anything runs.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// The resources one process may use. A member that is none is not limited.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct Limits {
    /// Memory in MiB, swap none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u32>,
    /// CPU as a percentage of one CPU.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_percent: Option<u32>,
    /// Processes and threads together.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tasks: Option<u32>,
}

/// What an untrusted bundle that names no limit takes.
pub const UNTRUSTED_DEFAULT: Ceilings = Ceilings {
    memory_mib: 256,
    cpu_percent: 100,
    tasks: 32,
};

/// The operator's ceilings for an untrusted bundle, from `forge.yaml`'s
/// `extensions.untrusted`. A manifest that asks for more is refused at load, naming the
/// member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ceilings {
    pub memory_mib: u32,
    pub cpu_percent: u32,
    pub tasks: u32,
}

impl Default for Ceilings {
    /// 512 MiB, one CPU and 64 tasks.
    fn default() -> Ceilings {
        Ceilings {
            memory_mib: 512,
            cpu_percent: 100,
            tasks: 64,
        }
    }
}

impl Limits {
    /// Whether any member is limited.
    pub fn any(&self) -> bool {
        self.memory_mib.is_some() || self.cpu_percent.is_some() || self.tasks.is_some()
    }

    /// These limits with each member left out filled from `defaults`.
    pub fn or(self, defaults: Ceilings) -> Limits {
        Limits {
            memory_mib: self.memory_mib.or(Some(defaults.memory_mib)),
            cpu_percent: self.cpu_percent.or(Some(defaults.cpu_percent)),
            tasks: self.tasks.or(Some(defaults.tasks)),
        }
    }

    /// The first member past `ceilings`, as `(member, asked, ceiling)`.
    pub fn past(&self, ceilings: &Ceilings) -> Option<(&'static str, u32, u32)> {
        [
            ("memory_mib", self.memory_mib, ceilings.memory_mib),
            ("cpu_percent", self.cpu_percent, ceilings.cpu_percent),
            ("tasks", self.tasks, ceilings.tasks),
        ]
        .into_iter()
        .find_map(|(member, asked, ceiling)| {
            asked
                .filter(|asked| *asked > ceiling)
                .map(|asked| (member, asked, ceiling))
        })
    }

    /// The limits as the module row names them.
    pub fn describe(&self) -> Vec<String> {
        let mut named = Vec::new();
        if let Some(m) = self.memory_mib {
            named.push(format!("memory at most {m} MiB, no swap"));
        }
        if let Some(c) = self.cpu_percent {
            named.push(format!("CPU at most {c} per cent of one CPU"));
        }
        if let Some(t) = self.tasks {
            named.push(format!("at most {t} processes and threads"));
        }
        named
    }
}

/// The scope's unit name for the start `start` of `bundle`: unique, since the start
/// Operation's ID is, and only of the characters a unit name takes.
pub fn unit(bundle: &str, start: &str) -> String {
    let clean = |s: &str| -> String {
        s.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    };
    format!("sw-bundle-{}-{}", clean(bundle), clean(start))
}

/// The arguments to `systemd-run` that run the command after them in a scope named `unit`
/// under `limits`.
pub fn args(unit: &str, limits: &Limits) -> Vec<OsString> {
    let mut args: Vec<OsString> = ["--user", "--scope", "--quiet", "--collect", "--unit"]
        .into_iter()
        .map(OsString::from)
        .collect();
    args.push(format!("{unit}.scope").into());
    let mut property = |p: String| {
        args.push("-p".into());
        args.push(p.into());
    };
    if let Some(m) = limits.memory_mib {
        property(format!("MemoryMax={m}M"));
        property("MemorySwapMax=0".into());
        // The kernel kills the process past its memory; the scope does not stop the rest of
        // the box with it, so the exit reads as that kill.
        property("OOMPolicy=continue".into());
    }
    if let Some(c) = limits.cpu_percent {
        property(format!("CPUQuota={c}%"));
    }
    if let Some(t) = limits.tasks {
        property(format!("TasksMax={t}"));
    }
    args.push("--".into());
    args
}

/// Where `systemd-run` is: the first on the daemon's `PATH`, else `/usr/bin/systemd-run`.
pub fn systemd_run() -> Option<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .chain([PathBuf::from("/usr/bin")])
        .map(|dir| dir.join("systemd-run"))
        .find(|p| p.is_file())
}

/// The environment `systemd-run --user` needs to reach the user's service manager from a
/// cleared environment: the runtime directory and the session bus in it. The box clears it
/// again before the bundle's executable runs.
pub fn environment(runtime: &Path) -> [(&'static str, OsString); 2] {
    let mut bus = OsString::from("unix:path=");
    bus.push(runtime.join("bus"));
    [
        ("XDG_RUNTIME_DIR", runtime.as_os_str().to_owned()),
        ("DBUS_SESSION_BUS_ADDRESS", bus),
    ]
}

/// The program that makes a scope on this host, or why none can be made: Linux, with
/// `systemd-run` and the user's service manager reachable through `runtime`'s bus.
pub fn available(runtime: Option<&Path>) -> Result<PathBuf, String> {
    if !cfg!(target_os = "linux") {
        return Err(
            "this host has no systemd to limit a bundle's memory, CPU and processes".into(),
        );
    }
    let program = systemd_run()
        .ok_or("systemd-run is not on this host, so a bundle's memory, CPU and processes cannot be limited")?;
    let runtime = runtime.ok_or(
        "the daemon has no XDG_RUNTIME_DIR, so the user's service manager that limits a bundle's memory, CPU and processes cannot be reached",
    )?;
    let bus = runtime.join("bus");
    if !bus.exists() {
        return Err(format!(
            "the user's service manager's bus {} is not there, so a bundle's memory, CPU and processes cannot be limited",
            bus.display()
        ));
    }
    Ok(program)
}

/// Whether a scoped start's standard error says the scope failed, not the bundle.
pub fn failed(line: &str) -> bool {
    line.starts_with("Failed to start transient scope unit")
        || line.starts_with("Failed to connect to")
        || line.starts_with("Failed to create bus connection")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(args: &[OsString]) -> String {
        args.iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(" ")
    }

    #[test]
    fn the_scope_names_each_limit_and_the_unit() {
        let limits = Limits::default().or(UNTRUSTED_DEFAULT);
        assert_eq!(
            text(&args("sw-bundle-hostile-op_1", &limits)),
            "--user --scope --quiet --collect --unit sw-bundle-hostile-op_1.scope \
             -p MemoryMax=256M -p MemorySwapMax=0 -p OOMPolicy=continue -p CPUQuota=100% -p TasksMax=32 --"
        );
        let memory = Limits {
            memory_mib: Some(64),
            ..Limits::default()
        };
        assert_eq!(
            text(&args("u", &memory)),
            "--user --scope --quiet --collect --unit u.scope -p MemoryMax=64M -p MemorySwapMax=0 -p OOMPolicy=continue --"
        );
    }

    #[test]
    fn a_unit_name_takes_only_what_systemd_takes() {
        assert_eq!(
            unit("acme.cloud", "op_01J/x"),
            "sw-bundle-acme_cloud-op_01J_x"
        );
    }

    #[test]
    fn a_member_past_its_ceiling_is_named() {
        let ceilings = Ceilings::default();
        let asked = Limits {
            memory_mib: Some(256),
            cpu_percent: Some(100),
            tasks: Some(65),
        };
        assert_eq!(asked.past(&ceilings), Some(("tasks", 65, 64)));
        assert_eq!(
            Limits::default().or(UNTRUSTED_DEFAULT).past(&ceilings),
            None
        );
    }

    #[test]
    fn a_scope_failure_is_told_from_the_bundles_output() {
        assert!(failed(
            "Failed to start transient scope unit: Unit sw-bundle-x.scope already exists."
        ));
        assert!(!failed("hostile: allocating"));
    }
}
