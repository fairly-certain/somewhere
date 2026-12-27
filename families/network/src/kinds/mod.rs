//! Five network path kinds implementing `sw_bundle::network_role::NetworkKind`
//! (facts-and-offers.md, "The network path" and F3):
//! - `RoutedKind` (`routed`)
//! - `SshForwardKind` (`ssh-forward`)
//! - `TailscaleGuestKind` (`tailscale-guest`)
//! - `HostRoutesKind` (`host-routes`)
//! - `HostGatewayKind` (`host-gateway`)
//! - `MobileBindingKind` (`mobile-adb-reverse`)

mod guest;
mod host;
mod mobile;

use std::collections::BTreeMap;
use std::sync::Mutex;

use sw_bundle::network_role::{GuestRunner, OwnedResource, ServiceTarget, VerifyRow};
use sw_compute::{ProviderError, ProviderRefusal, reason};
use sw_conditions::{Carries, ConditionClause, REACH_V1};

pub use guest::{RoutedKind, SshForwardKind, TailscaleGuestKind, WireGuardKind};
pub use host::{HostGatewayKind, HostRoutesKind};
pub use mobile::MobileBindingKind;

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

/// Strips a single enclosing `[...]` pair from a bracketed IPv6 literal (e.g. `"[::1]"` -> `"::1"`).
fn normalize_probe_host(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host)
}

/// Portable POSIX `sh` connectivity probe.
///
/// Receives `host` as `$1` and `port` as `$2` so hostnames are never interpolated into shell syntax.
/// Prefers `python3` (`socket.create_connection`) for uniform IPv4/IPv6 support and distinct DNS
/// vs TCP diagnostics across distros, falling back to `nc` and subshell `bash` (`/dev/tcp`) when
/// `python3` is absent (and allowing `nc` to fall through to `bash` if `nc` lacks `-z` or IPv6).
/// Avoids top-level `exec 3<>/dev/tcp/...` (which aborts POSIX `dash` with exit 2 before any
/// fallback runs) and never swallows failures with `|| true`.
const GUEST_PROBE_SCRIPT: &str = r#"case "$1" in
  ""|-*)
    printf 'invalid host: %s\n' "$1" >&2
    exit 1
    ;;
esac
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
tried=0
if command -v nc >/dev/null 2>&1; then
  tried=1
  if nc -z -w 3 "$1" "$2" >/dev/null 2>&1; then
    exit 0
  fi
fi
if command -v bash >/dev/null 2>&1; then
  tried=1
  if command -v timeout >/dev/null 2>&1; then
    (timeout 3 bash -c 'exec 3<>/dev/tcp/"$1"/"$2"' _ "$1" "$2") >/dev/null 2>&1 && exit 0
  else
    (bash -c 'exec 3<>/dev/tcp/"$1"/"$2"' _ "$1" "$2") >/dev/null 2>&1 && exit 0
  fi
fi
if [ "$tried" -eq 1 ]; then
  if command -v getent >/dev/null 2>&1 && ! getent hosts "$1" >/dev/null 2>&1; then
    printf 'dns lookup failed for %s\n' "$1" >&2
  else
    printf 'tcp connect failed for %s:%s\n' "$1" "$2" >&2
  fi
  exit 1
fi
printf 'no supported tcp probe tool (python3, nc, bash) available in guest\n' >&2
exit 127"#;

/// Runs a guest-side connectivity check for each requested service via [`GuestRunner`].
pub(super) async fn verify_from_guest(
    guest: &str,
    services: &[ServiceTarget],
    runner: &dyn GuestRunner,
) -> Result<Vec<VerifyRow>, ProviderError> {
    let mut rows = Vec::with_capacity(services.len());
    for svc in services {
        let probe_host = normalize_probe_host(&svc.host);
        let out = runner
            .run_in_guest(
                guest,
                &[
                    "sh".into(),
                    "-c".into(),
                    GUEST_PROBE_SCRIPT.into(),
                    "sw-net-probe".into(),
                    probe_host.to_owned(),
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

    pub(super) fn extend(&self, resources: Vec<OwnedResource>) {
        if let Ok(mut guard) = self.entries.lock() {
            guard.extend(resources);
        }
    }

    pub(super) fn update_where(&self, mut update: impl FnMut(&mut OwnedResource) -> bool) -> usize {
        let Ok(mut guard) = self.entries.lock() else {
            return 0;
        };
        let mut updated = 0;
        for entry in guard.iter_mut() {
            if update(entry) {
                updated += 1;
            }
        }
        updated
    }

    pub(super) fn remove_where(&self, pred: impl Fn(&OwnedResource) -> bool) -> Vec<OwnedResource> {
        let Ok(mut guard) = self.entries.lock() else {
            return Vec::new();
        };
        let mut removed = Vec::new();
        guard.retain(|r| {
            if pred(r) {
                removed.push(r.clone());
                false
            } else {
                true
            }
        });
        removed
    }

    pub(super) fn remove_attempt(&self, attempt_key: &str) -> Vec<OwnedResource> {
        self.remove_where(|r| r.owner_attempt == attempt_key)
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    use sw_bundle::network_role::{GuestRunner, ServiceTarget};
    use sw_compute::{ProviderError, RunOutput};
    use sw_kernel_types::EffectFuture;

    use super::{GUEST_PROBE_SCRIPT, normalize_probe_host, verify_from_guest};

    static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct ScopedTempDir(PathBuf);

    impl ScopedTempDir {
        fn new(label: &str) -> Self {
            let n = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir()
                .join(format!("sw-net-probe-{label}-{}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("create temp bin dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for ScopedTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn find_system_bin(bin: &str) -> Option<PathBuf> {
        for dir in ["/usr/bin", "/bin", "/usr/local/bin", "/opt/homebrew/bin"] {
            let candidate = Path::new(dir).join(bin);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        let paths = std::env::var_os("PATH")?;
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join(bin);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        None
    }

    fn link_tools(dir: &Path, bins: &[&str]) -> bool {
        for bin in bins {
            let Some(src) = find_system_bin(bin) else {
                return false;
            };
            symlink(src, dir.join(bin)).expect("symlink tool");
        }
        true
    }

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

        fn with_path(path: impl Into<String>) -> Self {
            Self {
                shell: Some("/bin/sh".into()),
                path_override: Some(path.into()),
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

    #[tokio::test]
    async fn verify_from_guest_strips_ipv6_brackets_and_probes_ipv6_loopback() {
        assert_eq!(normalize_probe_host("::1"), "::1");
        assert_eq!(normalize_probe_host("[::1]"), "::1");
        assert_eq!(normalize_probe_host("[2001:db8::1]"), "2001:db8::1");
        assert_eq!(normalize_probe_host("[[::1]]"), "[::1]");
        assert_eq!(normalize_probe_host("[::1"), "[::1");
        assert_eq!(normalize_probe_host("example.com"), "example.com");

        let capturing = CapturingRunner::default();
        verify_from_guest(
            "res_v6_cap",
            &[svc("::1", 8443), svc("[::1]", 8443)],
            &capturing,
        )
        .await
        .expect("capture ipv6");
        {
            let calls = capturing.captured.lock().expect("lock");
            assert_eq!(calls.len(), 2);
            assert_eq!(calls[0][4], "::1");
            assert_eq!(calls[1][4], "::1");
        }

        let Ok(listener) = TcpListener::bind("[::1]:0") else {
            return;
        };
        let open_port = listener.local_addr().expect("v6 open addr").port();
        let closed_listener = TcpListener::bind("[::1]:0").expect("bind v6 closed");
        let closed_port = closed_listener.local_addr().expect("v6 closed addr").port();
        drop(closed_listener);

        let runner = LocalShellRunner::default_sh();
        let rows = verify_from_guest(
            "res_v6_live",
            &[
                svc("::1", open_port),
                svc("[::1]", open_port),
                svc("::1", closed_port),
                svc("[::1]", closed_port),
            ],
            &runner,
        )
        .await
        .expect("verify ipv6");

        assert!(rows[0].holds, "bare ::1 open port must hold: {:?}", rows[0]);
        assert!(
            rows[1].holds,
            "bracketed [::1] open port must hold: {:?}",
            rows[1]
        );
        assert!(
            !rows[2].holds && rows[2].evidence.contains("tcp connect failed"),
            "bare ::1 closed port must fail cleanly: {:?}",
            rows[2]
        );
        assert!(
            !rows[3].holds && rows[3].evidence.contains("tcp connect failed"),
            "bracketed [::1] closed port must fail cleanly: {:?}",
            rows[3]
        );

        drop(listener);
    }

    #[tokio::test]
    async fn verify_from_guest_exercises_python3_nc_bash_and_missing_tool_fallbacks() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
        let open_port = listener.local_addr().expect("addr").port();
        let closed_listener = TcpListener::bind("127.0.0.1:0").expect("bind closed port");
        let closed_port = closed_listener.local_addr().expect("addr").port();
        drop(closed_listener);

        let targets = [
            svc("127.0.0.1", open_port),
            svc("127.0.0.1", closed_port),
            svc("nonexistent.invalid", 443),
        ];

        // 1. python3-only PATH (primary branch).
        let py_dir = ScopedTempDir::new("python3");
        if link_tools(py_dir.path(), &["python3"]) {
            let runner = LocalShellRunner::with_path(py_dir.path().to_string_lossy());
            let rows = verify_from_guest("res_py", &targets, &runner)
                .await
                .expect("python3 probe");
            assert!(rows[0].holds, "python3 open: {:?}", rows[0]);
            assert!(
                !rows[1].holds && rows[1].evidence.contains("tcp connect failed"),
                "python3 closed: {:?}",
                rows[1]
            );
            assert!(
                !rows[2].holds && rows[2].evidence.contains("dns lookup failed"),
                "python3 dns: {:?}",
                rows[2]
            );
        }

        // 2. nc-only PATH (no python3, no bash).
        let nc_dir = ScopedTempDir::new("nc");
        if link_tools(nc_dir.path(), &["nc"]) {
            let has_getent = link_tools(nc_dir.path(), &["getent"]);
            let runner = LocalShellRunner::with_path(nc_dir.path().to_string_lossy());
            let rows = verify_from_guest("res_nc", &targets, &runner)
                .await
                .expect("nc probe");
            assert!(rows[0].holds, "nc open: {:?}", rows[0]);
            assert!(
                !rows[1].holds && rows[1].evidence.contains("tcp connect failed"),
                "nc closed: {:?}",
                rows[1]
            );
            assert!(!rows[2].holds, "nc dns must fail: {:?}", rows[2]);
            if has_getent {
                assert!(
                    rows[2].evidence.contains("dns lookup failed"),
                    "nc dns diagnostic: {:?}",
                    rows[2]
                );
            }
        }

        // 3. bash /dev/tcp-only PATH (no python3, no nc).
        let bash_dir = ScopedTempDir::new("bash");
        if link_tools(bash_dir.path(), &["bash"]) {
            let _ = link_tools(bash_dir.path(), &["timeout"]);
            let has_getent = link_tools(bash_dir.path(), &["getent"]);
            let runner = LocalShellRunner::with_path(bash_dir.path().to_string_lossy());
            let rows = verify_from_guest("res_bash", &targets, &runner)
                .await
                .expect("bash probe");
            assert!(rows[0].holds, "bash open: {:?}", rows[0]);
            assert!(
                !rows[1].holds && rows[1].evidence.contains("tcp connect failed"),
                "bash closed: {:?}",
                rows[1]
            );
            assert!(!rows[2].holds, "bash dns must fail: {:?}", rows[2]);
            if has_getent {
                assert!(
                    rows[2].evidence.contains("dns lookup failed"),
                    "bash dns diagnostic: {:?}",
                    rows[2]
                );
            }
        }

        // 4. Broken nc (e.g. lacks -z or IPv6) falls through to bash /dev/tcp when bash is present.
        let nc_fallback_dir = ScopedTempDir::new("nc-fallback");
        if link_tools(nc_fallback_dir.path(), &["bash"]) {
            let stub_nc = nc_fallback_dir.path().join("nc");
            std::fs::write(
                &stub_nc,
                "#!/bin/sh\necho 'nc: invalid option -- z' >&2\nexit 2\n",
            )
            .expect("write stub nc");
            std::fs::set_permissions(&stub_nc, std::fs::Permissions::from_mode(0o755))
                .expect("chmod stub nc");
            let runner = LocalShellRunner::with_path(nc_fallback_dir.path().to_string_lossy());
            let rows = verify_from_guest("res_nc_fb", &[svc("127.0.0.1", open_port)], &runner)
                .await
                .expect("nc->bash fallback probe");
            assert!(
                rows[0].holds,
                "broken nc must fall back to bash /dev/tcp: {:?}",
                rows[0]
            );
        }

        // 5. All probe tools missing -> exit 127 and explicit diagnostic.
        let empty_dir = ScopedTempDir::new("empty");
        let empty_runner = LocalShellRunner::with_path(empty_dir.path().to_string_lossy());
        let raw_out = empty_runner
            .run_in_guest(
                "res_none",
                &[
                    "sh".into(),
                    "-c".into(),
                    GUEST_PROBE_SCRIPT.into(),
                    "sw-net-probe".into(),
                    "127.0.0.1".into(),
                    open_port.to_string(),
                ],
            )
            .await
            .expect("raw empty probe");
        assert_eq!(raw_out.status, 127, "missing probe tools must exit 127");
        let rows = verify_from_guest("res_none", &[svc("127.0.0.1", open_port)], &empty_runner)
            .await
            .expect("empty probe");
        assert!(
            !rows[0].holds,
            "missing tools must never hold: {:?}",
            rows[0]
        );
        assert!(
            rows[0].evidence.contains("no supported tcp probe tool"),
            "missing tools diagnostic: {:?}",
            rows[0].evidence
        );

        drop(listener);
    }

    mod property_tests {
        use proptest::prelude::*;

        use super::*;

        fn unbracketed_host_strategy() -> impl Strategy<Value = String> {
            prop_oneof![
                Just("::1".to_owned()),
                Just("2001:db8::1".to_owned()),
                Just("127.0.0.1".to_owned()),
                Just("db.internal.example".to_owned()),
                Just("[::1".to_owned()),
                Just("::1]".to_owned()),
                "\\PC{0,48}".prop_filter("not enclosed in []", |s| {
                    !(s.starts_with('[') && s.ends_with(']') && s.len() >= 2)
                }),
            ]
        }

        fn hostile_host_strategy() -> impl Strategy<Value = String> {
            let fragment = prop_oneof![
                Just("$(id)".to_owned()),
                Just("`uname -a`".to_owned()),
                Just("; echo pwn".to_owned()),
                Just("| cat /etc/passwd".to_owned()),
                Just("&& true".to_owned()),
                Just("'single' \"double\" \\slash".to_owned()),
                Just("host with spaces\tand\nnewlines".to_owned()),
                Just("-z".to_owned()),
                Just("[-z]".to_owned()),
                Just("[::1]".to_owned()),
                Just("[[::1]]".to_owned()),
                Just("[]".to_owned()),
                Just("$1 $2 ${IFS}".to_owned()),
                "\\PC{0,32}",
            ];
            prop::collection::vec(fragment, 1..=4).prop_map(|parts| parts.concat())
        }

        proptest! {
            #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

            #[test]
            fn normalize_probe_host_strips_at_most_one_enclosing_bracket_pair(
                any_host in "\\PC{0,64}",
                bare in unbracketed_host_strategy(),
                depth in 1usize..=6,
            ) {
                let norm = normalize_probe_host(&any_host);
                if any_host.starts_with('[') && any_host.ends_with(']') && any_host.len() >= 2 {
                    prop_assert_eq!(norm, &any_host[1..any_host.len() - 1]);
                    prop_assert_eq!(norm.len() + 2, any_host.len());
                } else {
                    prop_assert_eq!(norm, any_host.as_str());
                }

                let wrapped = format!("{}{bare}{}", "[".repeat(depth), "]".repeat(depth));
                let expected = format!(
                    "{}{bare}{}",
                    "[".repeat(depth - 1),
                    "]".repeat(depth - 1)
                );
                prop_assert_eq!(
                    normalize_probe_host(&wrapped),
                    expected.as_str(),
                    "must strip strictly one enclosing [...] pair from depth={}",
                    depth
                );
            }

            #[test]
            fn verify_from_guest_passes_arbitrary_hosts_strictly_as_positional_argv(
                guest in "[a-z0-9_-]{1,16}",
                targets in prop::collection::vec((hostile_host_strategy(), any::<u16>()), 1..=6),
            ) {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .build()
                    .expect("current-thread runtime");
                let runner = CapturingRunner::default();
                let services: Vec<ServiceTarget> = targets
                    .iter()
                    .map(|(h, p)| svc(h, *p))
                    .collect();

                let rows = rt
                    .block_on(verify_from_guest(&guest, &services, &runner))
                    .expect("verify_from_guest");
                prop_assert_eq!(rows.len(), services.len());

                let calls = runner.captured.lock().expect("lock");
                prop_assert_eq!(calls.len(), services.len());
                for (call, target) in calls.iter().zip(services.iter()) {
                    prop_assert_eq!(call.len(), 6);
                    prop_assert_eq!(&call[0], "sh");
                    prop_assert_eq!(&call[1], "-c");
                    prop_assert_eq!(
                        &call[2],
                        GUEST_PROBE_SCRIPT,
                        "GUEST_PROBE_SCRIPT must remain constant and never interpolate host or port"
                    );
                    prop_assert_eq!(&call[3], "sw-net-probe");
                    prop_assert_eq!(&call[4], normalize_probe_host(&target.host));
                    prop_assert_eq!(&call[5], &target.port.to_string());
                }
            }
        }

        proptest! {
            #![proptest_config(ProptestConfig { cases: 24, failure_persistence: None, ..ProptestConfig::default() })]

            #[test]
            fn verify_from_guest_never_evaluates_host_metacharacters_in_live_sh(
                prefix in "[a-zA-Z0-9 _'\"$-]{0,12}",
                wrapper in 0u8..6,
                bracketed in any::<bool>(),
                port in 1u16..=65535,
            ) {
                let safe_prefix: String = prefix.chars().filter(|&c| c != '\0').collect();
                let bin_dir = ScopedTempDir::new("prop-sh-inj");
                let _ = link_tools(bin_dir.path(), &["touch"]);
                let canary = bin_dir.path().join("canary-pwned");
                let canary_str = canary.display().to_string();

                let raw_payload = match wrapper {
                    0 => format!("{safe_prefix}; touch {canary_str}"),
                    1 => format!("{safe_prefix}$(touch {canary_str})"),
                    2 => format!("{safe_prefix}`touch {canary_str}`"),
                    3 => format!("-z; touch {canary_str}"),
                    4 => format!("'{safe_prefix}' && touch {canary_str}"),
                    _ => format!("\"{safe_prefix}\" || touch {canary_str}"),
                };
                let host = if bracketed {
                    format!("[{raw_payload}]")
                } else {
                    raw_payload
                };

                let rt = tokio::runtime::Builder::new_current_thread()
                    .build()
                    .expect("current-thread runtime");
                let runner = LocalShellRunner::with_path(bin_dir.path().to_string_lossy());
                let rows = rt
                    .block_on(verify_from_guest("res_prop_sh", &[svc(&host, port)], &runner))
                    .expect("live sh probe");

                prop_assert!(!rows[0].holds, "hostile host {host:?} must never hold");
                prop_assert!(
                    !canary.exists(),
                    "shell metacharacter injection executed for host {host:?}"
                );
            }
        }
    }
}
