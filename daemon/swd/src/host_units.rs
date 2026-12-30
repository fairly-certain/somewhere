//! The systemd user units forged writes for its host services (`artifacts.serve.v1` writes
//! `forge-artifact-cache.service`, `mirror.serve.v1` writes `forge-git-mirror.service` and its
//! access hook), and the readiness step that finds one this build would not write.
//!
//! A unit is written once, when a person runs `sw host artifacts serve` or `sw host
//! mirror serve`, and then outlives the build that wrote it. When a later build changes what
//! it writes, or drops the command an old unit runs, the old unit keeps running unchanged: on
//! 26 November 2026 the artefact cache restarted 8,539 times on a removed `sw host
//! artifacts listen`, and the mirror's hook ran a removed `sw host mirror admit`, so `git
//! daemon` refused every guest while systemd called it active. The `host services` step
//! renders each installed unit again from its own settings and says which one differs.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

/// The artefact cache's unit.
pub const ARTIFACT_UNIT: &str = crate::artifacts::UNIT;
/// The Git mirrors' unit.
pub const MIRROR_UNIT: &str = "sw-git-mirror.service";
/// The command that writes the artefact cache's unit again.
pub const ARTIFACT_SERVE: &str = "sw host artifacts serve";
/// The command that writes the mirrors' unit and hook again.
pub const MIRROR_SERVE: &str = "sw host mirror serve";

/// The directory systemd reads a person's user units from.
pub fn unit_dir(home: &Path) -> PathBuf {
    home.join(".config").join("systemd").join("user")
}

/// The `forged` a host unit runs: the build symlink `sw daemon install` repoints, so the
/// unit runs each new build after a restart, or the running executable where there is no
/// link (a harness or a build run in place).
pub fn forged_program(home: &Path) -> PathBuf {
    let link = home.join(".local").join("bin").join("swd");
    if link.exists() {
        return link;
    }
    std::env::current_exe().unwrap_or(link)
}

/// The bridge's `/24` and the address prefix its clients share.
pub fn bridge_network(ip: Ipv4Addr) -> (String, String) {
    let [a, b, c, _] = ip.octets();
    (format!("{a}.{b}.{c}.0/24"), format!("{a}.{b}.{c}."))
}

/// `forge-artifact-cache.service`, which runs `forged --serve-artifacts`.
pub fn artifact_unit(forged: &str, ip: Ipv4Addr, port: u16, root: &str) -> String {
    let (network, _) = bridge_network(ip);
    format!(
        "[Unit]\n\
         Description=Forge artefact cache, read-only, for guests on the Forge bridge\n\
         After=network.target\n\
         ConditionPathExists={root}\n\
         # Rate-limit restart loops so a broken unit or missing command stops retrying.\n\
         StartLimitIntervalSec=300\n\
         StartLimitBurst=5\n\n\
         [Service]\n\
         Type=simple\n\
         ExecStart={forged} --serve-artifacts --address {ip} --port {port} --network {network} --root {root}\n\
         Restart=always\n\
         RestartSec=15\n\
         RestartPreventExitStatus=78\n\
         NoNewPrivileges=yes\n\
         UMask=0077\n\n\
         [Install]\n\
         WantedBy=default.target\n"
    )
}

/// `forge-git-mirror.service`, which runs `git daemon` with the access hook.
pub fn mirror_unit(git: &str, root: &str, address: &str, port: u16, hook: &str) -> String {
    format!(
        "[Unit]\n\
         Description=Forge Git mirrors, read-only, for guests on the Forge bridge\n\
         After=network.target\n\
         ConditionPathExists={root}\n\
         # Rate-limit restart loops so a broken unit or missing command stops retrying.\n\
         StartLimitIntervalSec=300\n\
         StartLimitBurst=5\n\n\
         [Service]\n\
         Type=simple\n\
         Environment=GIT_CONFIG_NOSYSTEM=1\n\
         Environment=GIT_CONFIG_GLOBAL=/dev/null\n\
         ExecStart={git} daemon --reuseaddr --export-all --base-path={root} --listen={address} --port={port} --max-connections=32 --init-timeout=30 --timeout=600 --disable=receive-pack --forbid-override=receive-pack --disable=upload-archive --forbid-override=upload-archive \"--access-hook={hook}\" {root}\n\
         Restart=always\n\
         RestartSec=15\n\
         RestartPreventExitStatus=78\n\
         NoNewPrivileges=yes\n\
         UMask=0077\n\n\
         [Install]\n\
         WantedBy=default.target\n"
    )
}

/// The mirrors' access hook: `git daemon` serves `upload-pack` to clients on the bridge only.
pub fn mirror_admit_hook(prefix: &str, network: &str) -> String {
    format!(
        "#!/bin/sh\n\
         set -eu\n\
         if [ \"$#\" -lt 5 ]; then\n\
           echo 'the access hook needs git daemon service, path, host names and client address' >&2\n\
           exit 1\n\
         fi\n\
         if [ \"$1\" != \"upload-pack\" ]; then\n\
           echo \"the mirrors are read-only; $1 is refused\" >&2\n\
           exit 1\n\
         fi\n\
         case \"$5\" in\n\
           {prefix}*) exit 0 ;;\n\
           *) echo \"client $5 is not on the Forge network {network}\" >&2; exit 1 ;;\n\
         esac\n"
    )
}

/// The words of a unit's `ExecStart=` line, a double-quoted word kept whole.
pub fn exec_start(unit: &str) -> Option<Vec<String>> {
    let line = unit.lines().find_map(|l| l.strip_prefix("ExecStart="))?;
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quoted = false;
    for c in line.chars() {
        match c {
            '"' => quoted = !quoted,
            ' ' | '\t' if !quoted => {
                if !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
            }
            _ => word.push(c),
        }
    }
    if !word.is_empty() {
        words.push(word);
    }
    Some(words)
}

/// The value of `--name value` or `--name=value` among `words`.
fn flag<'a>(words: &'a [String], name: &str) -> Option<&'a str> {
    let long = format!("--{name}");
    let eq = format!("--{name}=");
    words.iter().enumerate().find_map(|(i, w)| {
        if let Some(v) = w.strip_prefix(&eq) {
            Some(v)
        } else if *w == long {
            words.get(i + 1).map(String::as_str)
        } else {
            None
        }
    })
}

/// One installed host unit that differs from what this build writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stale {
    /// The unit's file name.
    pub unit: &'static str,
    /// Why, in a sentence.
    pub why: String,
    /// The command that writes it again.
    pub fix: &'static str,
}

/// The installed host units under `home` that differ from what this build would write for
/// the same settings. A unit that is not installed is not stale.
pub fn stale(home: &Path) -> Vec<Stale> {
    let dir = unit_dir(home);
    let mut out = Vec::new();
    if let Ok(text) = std::fs::read_to_string(dir.join(ARTIFACT_UNIT))
        && let Some(why) = artifact_drift(home, &text)
    {
        out.push(Stale {
            unit: ARTIFACT_UNIT,
            why,
            fix: ARTIFACT_SERVE,
        });
    }
    if let Ok(text) = std::fs::read_to_string(dir.join(MIRROR_UNIT))
        && let Some(why) = mirror_drift(&text)
    {
        out.push(Stale {
            unit: MIRROR_UNIT,
            why,
            fix: MIRROR_SERVE,
        });
    }
    out
}

/// The `host services` readiness step for the home of the build symlink `link`
/// (`<home>/.local/bin/forged`): whether it holds, why, and the fix.
pub fn reading(link: &Path) -> (bool, String, Option<serde_json::Value>) {
    let home = link.ancestors().nth(3).unwrap_or(Path::new("/"));
    let stale = stale(home);
    if stale.is_empty() {
        return (
            true,
            "Each host service unit forged wrote is the one this build writes.".into(),
            None,
        );
    }
    let detail = stale
        .iter()
        .map(|s| format!("{}.", s.why))
        .collect::<Vec<_>>()
        .join(" ");
    let command = stale.iter().map(|s| s.fix).collect::<Vec<_>>().join(" && ");
    let fix = serde_json::json!({"kind": "settings", "title": "Write the host service units again", "account": "daemon", "args": [command]});
    (false, detail, Some(fix))
}

fn runs(words: &[String]) -> String {
    words.iter().take(2).cloned().collect::<Vec<_>>().join(" ")
}

fn artifact_drift(home: &Path, text: &str) -> Option<String> {
    let Some(words) = exec_start(text) else {
        return Some(format!("{ARTIFACT_UNIT} has no ExecStart line"));
    };
    let ip = flag(&words, "address").and_then(|a| a.parse::<Ipv4Addr>().ok());
    let root = flag(&words, "root");
    let (Some(ip), Some(root)) = (ip, root) else {
        return Some(format!(
            "{ARTIFACT_UNIT} runs `{}`, which this forged does not write",
            runs(&words)
        ));
    };
    let port = flag(&words, "port")
        .and_then(|p| p.parse().ok())
        .unwrap_or(crate::artifacts::PORT);
    let forged = forged_program(home);
    let want = artifact_unit(&forged.to_string_lossy(), ip, port, root);
    if text == want {
        return None;
    }
    let program = words.first().map(String::as_str).unwrap_or("");
    Some(if program != forged.to_string_lossy() {
        format!(
            "{ARTIFACT_UNIT} runs {program}, not {}, so it does not follow forged upgrades",
            forged.display()
        )
    } else {
        format!("{ARTIFACT_UNIT} differs from what this forged writes")
    })
}

fn mirror_drift(text: &str) -> Option<String> {
    let Some(words) = exec_start(text) else {
        return Some(format!("{MIRROR_UNIT} has no ExecStart line"));
    };
    let git = words.first().map(String::as_str).unwrap_or("");
    let (Some(root), Some(address), Some(hook)) = (
        flag(&words, "base-path"),
        flag(&words, "listen"),
        flag(&words, "access-hook"),
    ) else {
        return Some(format!(
            "{MIRROR_UNIT} runs `{}`, which this forged does not write",
            runs(&words)
        ));
    };
    let Ok(ip) = address.parse::<Ipv4Addr>() else {
        return Some(format!(
            "{MIRROR_UNIT} listens on {address}, not an IPv4 bridge address"
        ));
    };
    let port = flag(&words, "port")
        .and_then(|p| p.parse().ok())
        .unwrap_or(crate::mirror::serve::PORT);
    if !Path::new(hook).is_absolute() || hook.contains(' ') {
        return Some(format!(
            "{MIRROR_UNIT}'s access hook is `{hook}`, a command and not the hook script this forged writes, so git daemon may refuse every guest"
        ));
    }
    if text != mirror_unit(git, root, address, port, hook) {
        return Some(format!(
            "{MIRROR_UNIT} differs from what this forged writes"
        ));
    }
    let (network, prefix) = bridge_network(ip);
    match std::fs::read_to_string(hook) {
        Err(e) => Some(format!(
            "{MIRROR_UNIT}'s access hook {hook} cannot be read: {e}"
        )),
        Ok(script) if script != mirror_admit_hook(&prefix, &network) => Some(format!(
            "{MIRROR_UNIT}'s access hook {hook} differs from what this forged writes"
        )),
        Ok(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(unit_dir(dir.path())).unwrap();
        dir
    }

    fn write(home: &Path, unit: &str, text: &str) {
        std::fs::write(unit_dir(home).join(unit), text).unwrap();
    }

    /// The unit's command line must stay one forged parses: dropping or renaming a flag the
    /// unit passes fails here, not on a host after an upgrade (the removed `sw host
    /// artifacts listen` of 26 November 2026).
    #[test]
    fn the_artifact_unit_runs_a_command_forged_parses() {
        let text = artifact_unit(
            "/x/forged",
            "172.31.240.1".parse().unwrap(),
            9419,
            "/x/artifacts",
        );
        let words = exec_start(&text).unwrap();
        assert_eq!(words[0], "/x/forged");
        let flags = crate::flags::parse(words[1..].iter().map(Into::into), false).unwrap();
        assert!(flags.serve_artifacts);
        assert_eq!(flags.address.as_deref(), Some("172.31.240.1"));
        assert_eq!(flags.port, Some(9419));
        assert_eq!(flags.network.as_deref(), Some("172.31.240.0/24"));
        assert_eq!(flags.root.as_deref(), Some(Path::new("/x/artifacts")));
    }

    /// The hook the mirror unit names is a script that admits the bridge only, never a
    /// command line (the removed `sw host mirror admit` of 26 November 2026).
    #[test]
    fn the_mirror_hook_admits_the_bridge_and_refuses_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let hook = dir.path().join("hook.sh");
        std::fs::write(&hook, mirror_admit_hook("172.31.240.", "172.31.240.0/24")).unwrap();
        let run = |service: &str, client: &str| {
            #[expect(clippy::disallowed_methods, reason = "test: runs the rendered hook")]
            let status = crate::output_std(
                std::process::Command::new("sh")
                    .arg(&hook)
                    .args([service, "/r.git", "host", "host", client, "9418"]),
            )
            .unwrap()
            .status;
            status.success()
        };
        assert!(run("upload-pack", "172.31.240.5"));
        assert!(!run("upload-pack", "10.0.0.5"));
        assert!(!run("receive-pack", "172.31.240.5"));
    }

    #[test]
    fn the_step_reads_the_home_of_the_build_symlink() {
        let h = home();
        write(
            h.path(),
            ARTIFACT_UNIT,
            "[Service]\nExecStart=/x/sw host artifacts listen\n",
        );
        let link = h.path().join(".local").join("bin").join("swd");
        let (holds, detail, fix) = reading(&link);
        assert!(!holds, "{detail}");
        assert_eq!(fix.unwrap()["args"][0], ARTIFACT_SERVE);
    }

    #[test]
    fn no_installed_unit_is_not_stale() {
        let h = home();
        assert!(stale(h.path()).is_empty());
    }

    #[test]
    fn a_unit_this_build_writes_is_not_stale() {
        let h = home();
        let forged = forged_program(h.path());
        let ip = "172.31.240.1".parse().unwrap();
        write(
            h.path(),
            ARTIFACT_UNIT,
            &artifact_unit(&forged.to_string_lossy(), ip, 9419, "/x/artifacts"),
        );
        let hook = h.path().join("mirror-admit.sh");
        std::fs::write(&hook, mirror_admit_hook("172.31.240.", "172.31.240.0/24")).unwrap();
        write(
            h.path(),
            MIRROR_UNIT,
            &mirror_unit(
                "/usr/bin/git",
                "/x/mirrors",
                "172.31.240.1",
                9418,
                &hook.to_string_lossy(),
            ),
        );
        assert_eq!(stale(h.path()), Vec::new());
    }

    #[test]
    fn the_units_of_26_november_are_stale() {
        let h = home();
        write(
            h.path(),
            ARTIFACT_UNIT,
            "[Service]\nExecStart=/home/u/.local/bin/sw host artifacts listen --address 172.31.240.1 --port 9419 --network 172.31.240.0/24 --root /x/artifacts\n",
        );
        write(
            h.path(),
            MIRROR_UNIT,
            "[Service]\nExecStart=/usr/bin/git daemon --base-path=/x/mirrors --listen=172.31.240.1 --port=9418 \"--access-hook=/home/u/.local/bin/sw host mirror admit --network 172.31.240.0/24\" /x/mirrors\n",
        );
        let found = stale(h.path());
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].unit, ARTIFACT_UNIT);
        assert_eq!(found[0].fix, ARTIFACT_SERVE);
        assert!(
            found[0].why.contains("/home/u/.local/bin/sw"),
            "{}",
            found[0].why
        );
        assert_eq!(found[1].unit, MIRROR_UNIT);
        assert!(
            found[1].why.contains("refuse every guest"),
            "{}",
            found[1].why
        );
    }

    #[test]
    fn a_unit_pinned_to_one_release_is_stale_where_the_link_exists() {
        let h = home();
        let bin = h.path().join(".local").join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(bin.join("swd"), "").unwrap();
        let ip = "172.31.240.1".parse().unwrap();
        write(
            h.path(),
            ARTIFACT_UNIT,
            &artifact_unit("/x/releases/old/forged", ip, 9419, "/x/artifacts"),
        );
        let found = stale(h.path());
        assert_eq!(found.len(), 1);
        assert!(
            found[0].why.contains("does not follow forged upgrades"),
            "{}",
            found[0].why
        );
    }

    #[test]
    fn an_edited_hook_is_stale() {
        let h = home();
        let hook = h.path().join("mirror-admit.sh");
        std::fs::write(&hook, "#!/bin/sh\nexit 0\n").unwrap();
        write(
            h.path(),
            MIRROR_UNIT,
            &mirror_unit(
                "/usr/bin/git",
                "/x/mirrors",
                "172.31.240.1",
                9418,
                &hook.to_string_lossy(),
            ),
        );
        let found = stale(h.path());
        assert_eq!(found.len(), 1);
        assert!(found[0].why.contains("access hook"), "{}", found[0].why);
    }

    #[test]
    fn units_enforce_restart_rate_limits_and_exit_status_78() {
        let artifact = artifact_unit(
            "/x/forged",
            "172.31.240.1".parse().unwrap(),
            9419,
            "/x/artifacts",
        );
        let mirror = mirror_unit(
            "/usr/bin/git",
            "/x/mirrors",
            "172.31.240.1",
            9418,
            "/x/hook.sh",
        );
        for (name, unit, root) in [
            ("artifact", artifact, "/x/artifacts"),
            ("mirror", mirror, "/x/mirrors"),
        ] {
            assert!(
                !unit.contains("StartLimitIntervalSec=0"),
                "{name} must never disable systemd restart rate limiting:\n{unit}"
            );
            assert!(
                unit.contains("StartLimitIntervalSec=300"),
                "{name} missing StartLimitIntervalSec=300:\n{unit}"
            );
            assert!(
                unit.contains("StartLimitBurst=5"),
                "{name} missing StartLimitBurst=5:\n{unit}"
            );
            assert!(
                unit.contains("RestartPreventExitStatus=78"),
                "{name} missing RestartPreventExitStatus=78:\n{unit}"
            );
            assert!(
                unit.contains(&format!("ConditionPathExists={root}")),
                "{name} missing ConditionPathExists={root}:\n{unit}"
            );
        }
    }
}
