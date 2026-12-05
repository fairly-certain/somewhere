//! Five network path kinds implementing `sw_bundle::network_role::NetworkKind`
//! (facts-and-offers.md, "The network path" and F3):
//! - `RoutedKind` (`routed`)
//! - `SshForwardKind` (`ssh-forward`)
//! - `TailscaleGuestKind` (`tailscale-guest`)
//! - `HostRoutesKind` (`host-routes`)
//! - `HostGatewayKind` (`host-gateway`)

mod guest;
mod host;

use std::collections::BTreeMap;
use std::sync::Mutex;

use sw_bundle::network_role::{GuestRunner, OwnedResource, ServiceTarget, VerifyRow};
use sw_compute::{ProviderError, ProviderRefusal, reason};
use sw_conditions::{Carries, ConditionClause, REACH_V1};

pub use guest::{RoutedKind, SshForwardKind, TailscaleGuestKind, WireGuardKind};
pub use host::{HostGatewayKind, HostRoutesKind};

pub(super) fn check_carries(
    carries: &Carries,
    services: &[ServiceTarget],
) -> Result<(), ProviderError> {
    for svc in services {
        if !carries.covers(Some(&svc.protocol), Some(&svc.dns)) {
            return Err(ProviderRefusal::new(
                reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                format!(
                    "network path does not carry protocol={:?} dns={:?} for service {:?}",
                    svc.protocol, svc.dns, svc.service
                ),
            )
            .into());
        }
    }
    Ok(())
}

pub(super) fn reach_clauses(protocols: &[&str], dns: &str) -> Vec<ConditionClause> {
    protocols
        .iter()
        .map(|proto| ConditionClause {
            condition_type: REACH_V1.into(),
            arguments: BTreeMap::from([
                ("from".into(), "$guest".into()),
                ("service".into(), "$service".into()),
                ("protocol".into(), (*proto).into()),
                ("dns".into(), dns.into()),
            ]),
        })
        .collect()
}

/// Portable POSIX `sh` connectivity probe.
///
/// Receives `host` as `$1` and `port` as `$2` so hostnames are never interpolated into shell syntax.
/// Avoids top-level `exec 3<>/dev/tcp/...` (which aborts POSIX `dash` with exit 2 before any
/// fallback runs) and never swallows failures with `|| true`.
const GUEST_PROBE_SCRIPT: &str = r#"case "$1" in
  ""|-*)
    printf 'invalid host: %s\n' "$1" >&2
    exit 1
    ;;
esac
if command -v nc >/dev/null 2>&1; then
  if nc -z -w 3 "$1" "$2" >/dev/null 2>&1; then
    exit 0
  fi
  if command -v getent >/dev/null 2>&1 && ! getent hosts "$1" >/dev/null 2>&1; then
    printf 'dns lookup failed for %s\n' "$1" >&2
  else
    printf 'tcp connect failed for %s:%s\n' "$1" "$2" >&2
  fi
  exit 1
fi
if command -v python3 >/dev/null 2>&1; then
  python3 -c 'import socket,sys
h,p=sys.argv[1],int(sys.argv[2])
try:
 with socket.create_connection((h,p),3): pass
except socket.gaierror as e:
 sys.stderr.write(f"dns lookup failed for {h}: {e}\n"); sys.exit(1)
except OSError as e:
 sys.stderr.write(f"tcp connect failed for {h}:{p}: {e}\n"); sys.exit(1)' "$1" "$2"
  exit $?
fi
if command -v bash >/dev/null 2>&1; then
  if command -v timeout >/dev/null 2>&1; then
    (timeout 3 bash -c 'exec 3<>/dev/tcp/"$1"/"$2"' _ "$1" "$2") >/dev/null 2>&1 && exit 0
  else
    (bash -c 'exec 3<>/dev/tcp/"$1"/"$2"' _ "$1" "$2") >/dev/null 2>&1 && exit 0
  fi
  if command -v getent >/dev/null 2>&1 && ! getent hosts "$1" >/dev/null 2>&1; then
    printf 'dns lookup failed for %s\n' "$1" >&2
  else
    printf 'tcp connect failed for %s:%s\n' "$1" "$2" >&2
  fi
  exit 1
fi
printf 'no supported tcp probe tool (nc, python3, bash) available in guest\n' >&2
exit 127"#;

/// Runs a guest-side connectivity check for each requested service via [`GuestRunner`].
pub(super) async fn verify_from_guest(
    guest: &str,
    services: &[ServiceTarget],
    runner: &dyn GuestRunner,
) -> Result<Vec<VerifyRow>, ProviderError> {
    let mut rows = Vec::with_capacity(services.len());
    for svc in services {
        let out = runner
            .run_in_guest(
                guest,
                &[
                    "sh".into(),
                    "-c".into(),
                    GUEST_PROBE_SCRIPT.into(),
                    "sw-net-probe".into(),
                    svc.host.clone(),
                    svc.port.to_string(),
                ],
            )
            .await?;
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        let evidence = if out.succeeded() {
            format!(
                "guest probe reached {}:{} ({})",
                svc.host, svc.port, svc.protocol
            )
        } else if stderr.is_empty() {
            format!(
                "guest probe exited {} for {}:{}",
                out.status, svc.host, svc.port
            )
        } else {
            stderr
        };
        rows.push(VerifyRow {
            service: svc.service.clone(),
            protocol: svc.protocol.clone(),
            dns: svc.dns.clone(),
            holds: out.succeeded(),
            evidence,
        });
    }
    Ok(rows)
}

#[derive(Debug, Default)]
pub(super) struct OwnedLedger {
    entries: Mutex<Vec<OwnedResource>>,
}

impl OwnedLedger {
    pub(super) fn with_seeded(resources: Vec<OwnedResource>) -> Self {
        Self {
            entries: Mutex::new(resources),
        }
    }

    pub(super) fn all(&self) -> Vec<OwnedResource> {
        self.entries.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub(super) fn by_attempt(&self, attempt_key: &str) -> Vec<OwnedResource> {
        self.entries
            .lock()
            .map(|g| {
                g.iter()
                    .filter(|r| r.owner_attempt == attempt_key)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    pub(super) fn insert_if_absent(
        &self,
        attempt_key: &str,
        make: impl FnOnce() -> Vec<OwnedResource>,
    ) -> Vec<OwnedResource> {
        let Ok(mut guard) = self.entries.lock() else {
            return Vec::new();
        };
        let existing: Vec<OwnedResource> = guard
            .iter()
            .filter(|r| r.owner_attempt == attempt_key)
            .cloned()
            .collect();
        if !existing.is_empty() {
            return existing;
        }
        let created = make();
        guard.extend(created.clone());
        created
    }

    pub(super) fn remove_attempt(&self, attempt_key: &str) -> Vec<OwnedResource> {
        let Ok(mut guard) = self.entries.lock() else {
            return Vec::new();
        };
        let mut removed = Vec::new();
        guard.retain(|r| {
            if r.owner_attempt == attempt_key {
                removed.push(r.clone());
                false
            } else {
                true
            }
        });
        removed
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::path::Path;
    use std::process::Command;

    use sw_bundle::network_role::{GuestRunner, ServiceTarget};
    use sw_compute::{ProviderError, RunOutput};
    use sw_kernel_types::EffectFuture;

    use super::{GUEST_PROBE_SCRIPT, verify_from_guest};

    #[derive(Debug)]
    struct LocalShellRunner {
        shell: Option<String>,
        path_override: Option<String>,
    }

    impl LocalShellRunner {
        fn default_sh() -> Self {
            Self {
                shell: None,
                path_override: None,
            }
        }

        fn with_shell(shell: impl Into<String>) -> Self {
            Self {
                shell: Some(shell.into()),
                path_override: None,
            }
        }
    }

    impl GuestRunner for LocalShellRunner {
        fn run_in_guest<'a>(
            &'a self,
            _guest: &'a str,
            argv: &'a [String],
        ) -> EffectFuture<'a, Result<RunOutput, ProviderError>> {
            Box::pin(async move {
                let program = self
                    .shell
                    .as_deref()
                    .unwrap_or_else(|| argv.first().map_or("sh", String::as_str));
                let mut cmd = Command::new(program);
                if argv.len() > 1 {
                    cmd.args(&argv[1..]);
                }
                if let Some(path) = &self.path_override {
                    cmd.env("PATH", path);
                }
                let out = cmd.output().map_err(|e| ProviderError::Failed {
                    reason: sw_compute::reason::SW_PROVIDER_FAILED,
                    message: e.to_string(),
                })?;
                Ok(RunOutput {
                    status: out.status.code().unwrap_or(1),
                    stdout: out.stdout,
                    stderr: out.stderr,
                    truncated: false,
                })
            })
        }
    }

    #[derive(Debug, Default)]
    struct CapturingRunner {
        captured: std::sync::Mutex<Vec<Vec<String>>>,
    }

    impl GuestRunner for CapturingRunner {
        fn run_in_guest<'a>(
            &'a self,
            _guest: &'a str,
            argv: &'a [String],
        ) -> EffectFuture<'a, Result<RunOutput, ProviderError>> {
            Box::pin(async move {
                self.captured.lock().expect("lock").push(argv.to_vec());
                Ok(RunOutput {
                    status: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    truncated: false,
                })
            })
        }
    }

    fn svc(host: &str, port: u16) -> ServiceTarget {
        ServiceTarget {
            service: "svc".into(),
            host: host.into(),
            port,
            protocol: "tcp".into(),
            dns: "private".into(),
        }
    }

    #[tokio::test]
    async fn verify_from_guest_passes_host_and_port_as_positional_args() {
        let runner = CapturingRunner::default();
        let hostile = "foo; touch /tmp/pwn";
        let rows = verify_from_guest("res_1", &[svc(hostile, 8443)], &runner)
            .await
            .expect("verify");
        assert_eq!(rows.len(), 1);
        assert!(rows[0].holds);

        let calls = runner.captured.lock().expect("lock");
        assert_eq!(calls.len(), 1);
        let argv = &calls[0];
        assert_eq!(argv.len(), 6);
        assert_eq!(argv[0], "sh");
        assert_eq!(argv[1], "-c");
        assert_eq!(argv[2], GUEST_PROBE_SCRIPT);
        assert!(
            !argv[2].contains(hostile),
            "host must never be interpolated into sh -c script"
        );
        assert_eq!(argv[3], "sw-net-probe");
        assert_eq!(argv[4], hostile);
        assert_eq!(argv[5], "8443");
    }

    #[tokio::test]
    async fn verify_from_guest_reports_reachable_true_and_unreachable_false() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
        let open_port = listener.local_addr().expect("addr").port();

        let closed_listener = TcpListener::bind("127.0.0.1:0").expect("bind closed port");
        let closed_port = closed_listener.local_addr().expect("addr").port();
        drop(closed_listener);

        let runner = LocalShellRunner::default_sh();
        let rows = verify_from_guest(
            "res_1",
            &[
                svc("127.0.0.1", open_port),
                svc("127.0.0.1", closed_port),
                svc("nonexistent.invalid", 443),
            ],
            &runner,
        )
        .await
        .expect("verify");

        assert!(
            rows[0].holds,
            "listening loopback port must hold: {:?}",
            rows[0]
        );
        assert!(rows[0].evidence.contains("guest probe reached 127.0.0.1"));

        assert!(
            !rows[1].holds,
            "closed loopback port must NOT false-positive as holds=true: {:?}",
            rows[1]
        );
        assert!(
            rows[1].evidence.contains("tcp connect failed"),
            "expected tcp failure diagnostic, got {:?}",
            rows[1].evidence
        );

        assert!(
            !rows[2].holds,
            "unresolvable host must NOT false-positive as holds=true: {:?}",
            rows[2]
        );
        assert!(
            rows[2].evidence.contains("dns lookup failed"),
            "expected dns failure diagnostic, got {:?}",
            rows[2].evidence
        );

        drop(listener);
    }

    #[tokio::test]
    async fn verify_from_guest_works_under_posix_dash_without_dev_tcp_abort() {
        let dash = ["/bin/dash", "/usr/bin/dash"]
            .into_iter()
            .find(|p| Path::new(p).exists());
        let Some(dash_path) = dash else {
            // Skip only on platforms without dash installed.
            return;
        };

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
        let open_port = listener.local_addr().expect("addr").port();
        let closed_listener = TcpListener::bind("127.0.0.1:0").expect("bind closed port");
        let closed_port = closed_listener.local_addr().expect("addr").port();
        drop(closed_listener);

        let runner = LocalShellRunner::with_shell(dash_path);
        let rows = verify_from_guest(
            "res_dash",
            &[svc("127.0.0.1", open_port), svc("127.0.0.1", closed_port)],
            &runner,
        )
        .await
        .expect("verify under dash");

        assert!(
            rows[0].holds,
            "dash reachable probe must hold: {:?}",
            rows[0]
        );
        assert!(
            !rows[1].holds,
            "dash unreachable probe must fail honestly: {:?}",
            rows[1]
        );
        assert!(
            !rows[1].evidence.contains("/dev/tcp"),
            "dash must not abort on /dev/tcp redirection: {:?}",
            rows[1].evidence
        );

        drop(listener);
    }

    #[tokio::test]
    async fn verify_from_guest_blocks_shell_injection_in_host() {
        let marker_base =
            std::env::temp_dir().join(format!("sw-net-probe-inj-{}", std::process::id()));
        let m1 = marker_base.with_extension("m1");
        let m2 = marker_base.with_extension("m2");
        let m3 = marker_base.with_extension("m3");
        let _ = std::fs::remove_file(&m1);
        let _ = std::fs::remove_file(&m2);
        let _ = std::fs::remove_file(&m3);

        let hostile_hosts = [
            format!("foo; touch {}", m1.display()),
            format!("$(touch {})", m2.display()),
            format!("-z; touch {}", m3.display()),
        ];

        let runner = LocalShellRunner::default_sh();
        let targets: Vec<ServiceTarget> = hostile_hosts.iter().map(|h| svc(h, 80)).collect();
        let rows = verify_from_guest("res_inj", &targets, &runner)
            .await
            .expect("verify hostile");

        for (i, row) in rows.iter().enumerate() {
            assert!(!row.holds, "hostile host #{i} must never hold: {row:?}");
        }
        assert!(!m1.exists(), "semicolon command injection executed!");
        assert!(!m2.exists(), "command substitution injection executed!");
        assert!(!m3.exists(), "leading-dash injection executed!");
    }
}
