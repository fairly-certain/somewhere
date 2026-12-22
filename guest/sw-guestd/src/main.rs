//! `sw-guestd`, the Forge guest control agent, in Rust. It speaks guest
//! control protocol version 1 (matching `cli/internal/guestcontrol`) and, on a v2 session,
//! multiplexed workspace calls served by per-user workers ([`mux`], [`worker`]). It has
//! no logger.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

mod account;
#[expect(
    unsafe_code,
    reason = "fork, exec and the login identity go through libc"
)]
mod command;
mod exec_warm;
#[cfg(test)]
mod fake_program;
mod forward;
#[expect(unsafe_code, reason = "vsock send and recv go through libc")]
mod frame;
mod fs_cas;
mod fs_cas_apply;
mod fs_meta;
mod fs_patch;
mod fs_read;
mod fs_search;
mod fs_stat_cache;
mod fs_transfer;
#[expect(
    unsafe_code,
    reason = "the worker's *at file calls, waits and group kills go through libc"
)]
mod fsys;
pub(crate) use sw_guest_protocol::{json, request};
#[expect(
    unsafe_code,
    reason = "vsock sockets, peer credentials and signal masks go through libc"
)]
mod listener;
mod mux;
mod patch_commit;
mod patch_ops;
mod path_guard;
#[expect(
    unsafe_code,
    reason = "core limits and the dumpable flag go through libc"
)]
mod protect;
mod search_builtin;
#[expect(
    unsafe_code,
    reason = "process groups, waits and terminals go through libc"
)]
mod session;
#[expect(
    unsafe_code,
    reason = "poll, pipes and raw reads and writes go through libc"
)]
mod sys;
mod worker;
#[expect(
    unsafe_code,
    reason = "a worker's login identity is applied through libc before exec"
)]
mod workers;

use std::io::Write;

/// Release builds set these, as the Go build's linker flags do.
const VERSION: &str = match option_env!("SOMEWHERE_VERSION") {
    Some(value) => value,
    None => "dev",
};
const COMMIT: &str = match option_env!("SOMEWHERE_COMMIT") {
    Some(value) => value,
    None => "none",
};
const BUILD_DATE: &str = match option_env!("SOMEWHERE_BUILD_DATE") {
    Some(value) => value,
    None => "unknown",
};
const PORT: u32 = 1024;

/// Static ELF identity verified offline by `version.VerifyGuestAgentFile`
/// without executing the binary (for example, on an x86_64 host verifying an
/// arm64 release artifact). Kept in an allocated read-only section so `--profile
/// dist` stripping preserves it.
#[expect(
    unsafe_code,
    reason = "link_section is unsafe in edition 2024; places static identity bytes in a read-only ELF section"
)]
#[used]
#[unsafe(link_section = ".sw.guestd")]
static ELF_IDENTITY: [u8; 31] = *b"somewhere:sw-guestd:protocol=1\0";

const USAGE: &str = "usage: sw-guestd [--version] [--vsock-port PORT]
       sw-guestd --listen-unix PATH [--allow-root DIR]...
       sw-guestd --forward-broker SOCKET|vsock:PORT
       sw-guestd --expose-local VSOCK_PORT:LOCAL_PORT
       sw-guestd --expose-local-unix PATH:LOCAL_PORT

  --version           print build identity and protocol without starting the agent
  --vsock-port PORT   listen on this vsock port instead of 1024, to run beside
                      another agent for measurement
  --listen-unix PATH  local test mode: serve on a new private Unix socket as the
                      current user, without the guest checks or dump protection
  --allow-root DIR    local test mode only: also accept workspace roots under this
                      absolute directory, beside the user's home
  --forward-broker SOCKET|vsock:PORT
                      forward 127.0.0.1:7700 to the broker's socket, or to the
                      host's vsock PORT on a Firecracker guest (7700), as git and
                      npm in the guest reach brokered access, and serve nothing else
  --expose-local VSOCK_PORT:LOCAL_PORT
                      listen on host-only vsock VSOCK_PORT and splice each stream
                      strictly to 127.0.0.1:LOCAL_PORT (bounded concurrency), and
                      serve nothing else
  --expose-local-unix PATH:LOCAL_PORT
                      local test mode: listen on a new private Unix socket at
                      absolute PATH and splice each stream strictly to
                      127.0.0.1:LOCAL_PORT
  --worker            internal: the per-user workspace worker the agent starts for
                      protocol v2 calls, serving the socket on stdin; never as root
";

enum Mode {
    Version,
    /// The worker, with the agent's test bases.
    Worker(Vec<String>),
    Vsock(u32),
    /// Local test mode: the socket path and the extra trusted bases for workspace roots.
    Unix(String, Vec<String>),
    Forward(forward::Target),
    Expose(forward::Expose),
}

fn set_mode(slot: &mut Option<Mode>, next: Mode) -> Option<()> {
    if slot.is_some() {
        return None;
    }
    *slot = Some(next);
    Some(())
}

fn parse(args: &[String]) -> Option<Mode> {
    let mut mode = None;
    let mut port = None;
    let mut bases = Vec::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let (name, inline) = match arg.split_once('=') {
            Some((name, value)) => (name, Some(value.to_owned())),
            None => (arg.as_str(), None),
        };
        let mut value = || inline.clone().or_else(|| iter.next().cloned());
        match name.trim_start_matches('-') {
            "version" if inline.is_none() || inline.as_deref() == Some("true") => {
                set_mode(&mut mode, Mode::Version)?;
            }
            "worker" if inline.is_none() => set_mode(&mut mode, Mode::Worker(Vec::new()))?,
            "vsock-port" => {
                if port.is_some() {
                    return None;
                }
                port = Some(value()?.parse::<u32>().ok().filter(|p| *p > 0)?);
            }
            "listen-unix" => {
                set_mode(
                    &mut mode,
                    Mode::Unix(value().filter(|p| !p.is_empty())?, Vec::new()),
                )?;
            }
            "allow-root" => bases.push(value().filter(|p| p.starts_with('/'))?),
            "forward-broker" => {
                set_mode(&mut mode, Mode::Forward(forward::Target::parse(&value()?)?))?;
            }
            "expose-local" => {
                set_mode(
                    &mut mode,
                    Mode::Expose(forward::Expose::parse_vsock(&value()?)?),
                )?;
            }
            "expose-local-unix" => {
                set_mode(
                    &mut mode,
                    Mode::Expose(forward::Expose::parse_unix(&value()?)?),
                )?;
            }
            _ => return None,
        }
        if !arg.starts_with('-') {
            return None;
        }
    }
    let mode = match (mode, port) {
        (Some(_), Some(_)) => return None,
        (Some(mode), None) => mode,
        (None, port) => Mode::Vsock(port.unwrap_or(PORT)),
    };
    // Extra roots exist only for local test mode and the workers it starts.
    match mode {
        Mode::Unix(path, _) => Some(Mode::Unix(path, bases)),
        Mode::Worker(_) => Some(Mode::Worker(bases)),
        mode if bases.is_empty() => Some(mode),
        _ => None,
    }
}

fn version_json() -> String {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    let mut out = Vec::new();
    let fields = [
        ("product", "somewhere"),
        ("command", "sw-guestd"),
        ("version", VERSION),
        ("commit", COMMIT),
        ("build_date", BUILD_DATE),
        ("os", std::env::consts::OS),
        ("arch", arch),
    ];
    out.push(b'{');
    for (name, value) in fields {
        json::write_string(&mut out, name.as_bytes());
        out.push(b':');
        json::write_string(&mut out, value.as_bytes());
        out.push(b',');
    }
    out.extend_from_slice(format!("\"protocol\":{}}}\n", session::PROTOCOL).as_bytes());
    String::from_utf8_lossy(&out).into_owned()
}

/// The checks `ServeAgent` makes before it listens.
#[expect(unsafe_code, reason = "the effective user ID comes from libc")]
fn guest_listener(port: u32) -> Result<listener::Listener, String> {
    // SAFETY: geteuid takes no arguments, cannot fail and touches no memory.
    if unsafe { libc::geteuid() } != 0 || std::process::id() == 1 {
        return Err("guest control must run as a root service under the guest init".into());
    }
    let cid = listener::local_cid().map_err(|e| format!("vsock context: {e}"))?;
    if cid <= 2 {
        return Err("guest control refuses to run in the host vsock context".into());
    }
    protect::protect().map_err(|e| e.to_string())?;
    listener::listen_vsock(port).map_err(|e| format!("vsock listen: {e}"))
}

fn run(args: &[String]) -> i32 {
    let Some(mode) = parse(args) else {
        let _ = std::io::stderr().write_all(USAGE.as_bytes());
        return 2;
    };
    let listener = match mode {
        Mode::Version => {
            return match std::io::stdout().write_all(version_json().as_bytes()) {
                Ok(()) => 0,
                Err(_) => 1,
            };
        }
        Mode::Worker(bases) => return worker::run(bases),
        Mode::Forward(target) => {
            return match forward::serve(forward::LISTEN_PORT, &target) {
                Ok(()) => 0,
                Err(e) => {
                    let _ = writeln!(std::io::stderr(), "forward {target:?}: {e}");
                    1
                }
            };
        }
        Mode::Expose(expose) => {
            return match forward::serve_expose(&expose) {
                Ok(()) => 0,
                Err(e) => {
                    let _ = writeln!(std::io::stderr(), "expose :{}: {e}", expose.local_port);
                    1
                }
            };
        }
        Mode::Vsock(port) => guest_listener(port),
        Mode::Unix(path, bases) => {
            path_guard::allow_bases(bases);
            listener::listen_unix(&path).map_err(|e| format!("listen {path}: {e}"))
        }
    };
    let result =
        listener.and_then(|listener| listener::serve(listener, VERSION).map_err(|e| e.to_string()));
    match result {
        Ok(()) => 0,
        Err(message) => {
            let _ = writeln!(std::io::stderr(), "{message}");
            1
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(run(&args));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| v.to_string()).collect()
    }

    #[test]
    fn flags_parse_as_documented() {
        assert!(matches!(parse(&args(&[])), Some(Mode::Vsock(1024))));
        assert!(matches!(parse(&args(&["-version"])), Some(Mode::Version)));
        assert!(matches!(
            parse(&args(&["--vsock-port", "1025"])),
            Some(Mode::Vsock(1025))
        ));
        assert!(matches!(
            parse(&args(&["--listen-unix=/tmp/x"])),
            Some(Mode::Unix(_, bases)) if bases.is_empty()
        ));
        assert!(matches!(
            parse(&args(&["--listen-unix", "/tmp/x", "--allow-root", "/srv/t"])),
            Some(Mode::Unix(_, bases)) if bases == ["/srv/t"]
        ));
        // Extra roots are for local test mode only, and must be absolute.
        assert!(parse(&args(&["--allow-root", "/srv/t"])).is_none());
        assert!(parse(&args(&["--vsock-port", "5", "--allow-root", "/srv/t"])).is_none());
        assert!(parse(&args(&["--listen-unix", "/tmp/x", "--allow-root", "rel"])).is_none());
        assert!(parse(&args(&["--listen-unix", "/tmp/x", "--vsock-port", "5"])).is_none());
        assert!(parse(&args(&["--vsock-port", "0"])).is_none());
        assert!(matches!(
            parse(&args(&["--forward-broker", "/run/sw/broker.sock"])),
            Some(Mode::Forward(_))
        ));
        assert!(matches!(
            parse(&args(&["--forward-broker", "vsock:7700"])),
            Some(Mode::Forward(forward::Target::Vsock(7700)))
        ));
        assert!(parse(&args(&["--forward-broker", "vsock:"])).is_none());
        assert!(parse(&args(&["--forward-broker", "/x", "--vsock-port", "5"])).is_none());
        assert!(matches!(
            parse(&args(&["--expose-local", "7710:3773"])),
            Some(Mode::Expose(forward::Expose {
                source: forward::ExposeSource::Vsock(7710),
                local_port: 3773,
            }))
        ));
        assert!(matches!(
            parse(&args(&["--expose-local=7710:3773"])),
            Some(Mode::Expose(forward::Expose {
                source: forward::ExposeSource::Vsock(7710),
                local_port: 3773,
            }))
        ));
        assert!(matches!(
            parse(&args(&["--expose-local-unix", "/tmp/w.sock:3773"])),
            Some(Mode::Expose(forward::Expose {
                source: forward::ExposeSource::Unix(path),
                local_port: 3773,
            })) if path == "/tmp/w.sock"
        ));
        // Reject port 0, non-numeric ports, host overrides, and conflicting flags.
        for bad in [
            &["--expose-local", "0:3773"][..],
            &["--expose-local", "7710:0"],
            &["--expose-local", "7710:65536"],
            &["--expose-local", "7710:127.0.0.1:3773"],
            &["--expose-local", "7710:10.0.0.1:3773"],
            &["--expose-local", "host:3773"],
            &["--expose-local-unix", "/tmp/w.sock:0"],
            &["--expose-local-unix", "127.0.0.1:3773"],
            &["--expose-local-unix", "/tmp/w.sock:10.0.0.1:3773"],
            &["--expose-local", "7710:3773", "--vsock-port", "1025"],
            &["--expose-local", "7710:3773", "--listen-unix", "/tmp/a"],
            &["--expose-local", "7710:3773", "--allow-root", "/tmp"],
            &[
                "--expose-local",
                "7710:3773",
                "--forward-broker",
                "vsock:7700",
            ],
            &[
                "--expose-local",
                "7710:3773",
                "--expose-local-unix",
                "/tmp/w.sock:3773",
            ],
            &["--expose-local", "7710:3773", "--expose-local", "7711:3774"],
            &["--expose-local", "7710:3773", "--worker"],
            &["--expose-local", "7710:3773", "--version"],
            &[
                "--expose-local-unix",
                "/tmp/w.sock:3773",
                "--allow-root",
                "/tmp",
            ],
        ] {
            assert!(parse(&args(bad)).is_none(), "{bad:?}");
        }
        assert!(matches!(parse(&args(&["--worker"])), Some(Mode::Worker(_))));
        assert!(parse(&args(&["--worker", "--vsock-port", "5"])).is_none());
        assert!(parse(&args(&["extra"])).is_none());
        assert!(parse(&args(&["--unknown"])).is_none());
    }

    #[test]
    fn version_reports_the_protocol() {
        let text = version_json();
        assert!(text.starts_with(r#"{"product":"somewhere","command":"sw-guestd","#));
        assert!(text.ends_with("\"protocol\":1}\n"));
        assert_eq!(&ELF_IDENTITY, b"somewhere:sw-guestd:protocol=1\0");
    }

    #[test]
    fn dump_protection_is_reported_from_kernel_state() {
        // Applying it to the test process only disables its core files.
        protect::protect().unwrap();
        assert!(protect::protected());
    }
}
