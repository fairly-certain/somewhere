//! Conformance lines for the network path role (facts-and-offers.md, F2).
//!
//! Proves five invariants on any [`NetworkKind`]:
//! 1. Declared offers and role metadata validate strictly against `forge-conditions`.
//! 2. Unsupported protocols (outside `carries`) are refused before any effect.
//! 3. `establish` is idempotent per `attempt_key` and `lookup` observes the live state.
//! 4. `verify` MUST run at least one command inside the guest via [`GuestRunner`] (a kind
//!    that answers verify without running inside the guest fails conformance!).
//! 5. `release` removes ONLY the resources owned by its `attempt_key`, leaving any unowned
//!    resource untouched (a kind that deletes an unowned resource fails conformance!).

use std::sync::{Arc, Mutex};

use sw_bundle::network_role::{
    GuestRunner, NetworkEstablishRequest, NetworkKind, NetworkLookupResult, NetworkReleaseRequest,
    NetworkVerifyRequest, ServiceTarget, validate_network_describe,
};
use sw_compute::{ProviderError, RunOutput};
use sw_kernel_types::EffectFuture;

/// One recorded guest command executed during network conformance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedGuestCall {
    pub guest: String,
    pub argv: Vec<String>,
}

type GuestHandler = Arc<dyn Fn(&str, &[String]) -> Result<RunOutput, ProviderError> + Send + Sync>;

/// Recording [`GuestRunner`] used by network conformance to prove `verify` ran inside the guest.
pub struct RecordingGuestRunner {
    calls: Mutex<Vec<RecordedGuestCall>>,
    handler: GuestHandler,
}

impl std::fmt::Debug for RecordingGuestRunner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordingGuestRunner")
            .field("calls_len", &self.calls().len())
            .finish_non_exhaustive()
    }
}

impl RecordingGuestRunner {
    /// Creates a recording runner whose guest commands succeed with empty stdout.
    pub fn succeeding() -> Self {
        Self::with_handler(|_, _| {
            Ok(RunOutput {
                status: 0,
                stdout: b"ok\n".to_vec(),
                stderr: Vec::new(),
                truncated: false,
            })
        })
    }

    pub fn with_handler<F>(handler: F) -> Self
    where
        F: Fn(&str, &[String]) -> Result<RunOutput, ProviderError> + Send + Sync + 'static,
    {
        Self {
            calls: Mutex::new(Vec::new()),
            handler: Arc::new(handler),
        }
    }

    pub fn calls(&self) -> Vec<RecordedGuestCall> {
        self.calls.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn clear(&self) {
        if let Ok(mut g) = self.calls.lock() {
            g.clear();
        }
    }
}

impl GuestRunner for RecordingGuestRunner {
    fn run_in_guest<'a>(
        &'a self,
        guest: &'a str,
        argv: &'a [String],
    ) -> EffectFuture<'a, Result<RunOutput, ProviderError>> {
        if let Ok(mut g) = self.calls.lock() {
            g.push(RecordedGuestCall {
                guest: guest.to_owned(),
                argv: argv.to_vec(),
            });
        }
        let res = (self.handler)(guest, argv);
        Box::pin(async move { res })
    }
}

/// Outcome of one conformance check line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkCheckLine {
    pub name: &'static str,
    pub passed: bool,
    pub detail: String,
}

/// Full network conformance report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkConformanceReport {
    pub kind: String,
    pub lines: Vec<NetworkCheckLine>,
}

impl NetworkConformanceReport {
    pub fn passed(&self) -> bool {
        self.lines.iter().all(|l| l.passed)
    }

    pub fn failed_lines(&self) -> Vec<&NetworkCheckLine> {
        self.lines.iter().filter(|l| !l.passed).collect()
    }
}

/// Runs all F2 network conformance lines against `kind`.
pub async fn run_network_conformance<K: NetworkKind>(
    kind: &K,
    guest: &str,
    services: &[ServiceTarget],
    runner: &RecordingGuestRunner,
    unowned_attempt: Option<&str>,
) -> NetworkConformanceReport {
    let desc = kind.describe();
    let mut lines = Vec::new();

    // Line 1: manifest/role description and offers validate strictly.
    match validate_network_describe(&desc) {
        Ok(()) => lines.push(NetworkCheckLine {
            name: "offers_valid",
            passed: true,
            detail: format!("{} offer(s) validated", desc.offers.len()),
        }),
        Err(e) => lines.push(NetworkCheckLine {
            name: "offers_valid",
            passed: false,
            detail: e.to_string(),
        }),
    }

    // Line 2: unsupported protocol outside `carries` is refused before any effect.
    let unsupported_proto = ["udp", "ip", "sctp"]
        .into_iter()
        .find(|p| !desc.carries.protocols.iter().any(|c| c == p));
    if let Some(proto) = unsupported_proto {
        let bad_req = NetworkEstablishRequest {
            guest: guest.to_owned(),
            scope: "default".into(),
            services: vec![ServiceTarget {
                service: "unsupported-probe".into(),
                host: "127.0.0.1".into(),
                port: 9999,
                protocol: proto.into(),
                dns: "private".into(),
            }],
            gateway: None,
        };
        let res = kind.establish("att_unsupported", &bad_req, runner).await;
        lines.push(NetworkCheckLine {
            name: "refuses_unsupported_protocol",
            passed: res.is_err(),
            detail: if res.is_err() {
                format!("correctly refused unsupported protocol {proto:?}")
            } else {
                format!("accepted unsupported protocol {proto:?} outside carries")
            },
        });
    } else {
        lines.push(NetworkCheckLine {
            name: "refuses_unsupported_protocol",
            passed: true,
            detail: "kind carries all probed protocols".into(),
        });
    }

    // Line 3: establish is idempotent by attempt key and lookup observes it.
    let est_req = NetworkEstablishRequest {
        guest: guest.to_owned(),
        scope: "default".into(),
        services: services.to_vec(),
        gateway: Some("gw-test".into()),
    };
    let attempt = "att_conform_1";
    let first = kind.establish(attempt, &est_req, runner).await;
    let second = kind.establish(attempt, &est_req, runner).await;
    let looked = kind.lookup(attempt, guest).await;
    let est_ok = match (&first, &second, &looked) {
        (Ok(r1), Ok(r2), Ok(NetworkLookupResult::Established { resources })) => {
            r1 == r2 && (r1.is_empty() || !resources.is_empty())
        }
        (Ok(r1), Ok(r2), Ok(NetworkLookupResult::Absent)) if desc.owns.is_empty() => r1 == r2,
        _ => false,
    };
    lines.push(NetworkCheckLine {
        name: "establish_idempotent_and_lookup",
        passed: est_ok,
        detail: format!("first={first:?}, second={second:?}, lookup={looked:?}"),
    });

    // Line 4: verify MUST run from the guest via GuestRunner.
    runner.clear();
    let verify_req = NetworkVerifyRequest {
        guest: guest.to_owned(),
        scope: "default".into(),
        services: services.to_vec(),
    };
    let verify_res = kind.verify(&verify_req, runner).await;
    let guest_calls = runner.calls();
    let ran_in_guest = !guest_calls.is_empty() && guest_calls.iter().all(|c| c.guest == guest);
    let rows_ok = verify_res
        .as_ref()
        .is_ok_and(|rows| rows.len() == services.len() && rows.iter().all(|r| r.holds));
    lines.push(NetworkCheckLine {
        name: "verify_runs_in_guest",
        passed: ran_in_guest && rows_ok,
        detail: if !ran_in_guest {
            "verify answered without executing a command inside the guest".into()
        } else if !rows_ok {
            format!("verify failed or returned wrong row count: {verify_res:?}")
        } else {
            format!(
                "verified {} service(s) via {} guest command(s)",
                services.len(),
                guest_calls.len()
            )
        },
    });

    // Line 5: release removes ONLY this attempt's owned resources and never touches unowned ones.
    let rel_req = NetworkReleaseRequest {
        guest: guest.to_owned(),
        scope: "default".into(),
    };
    let rel_res = kind.release(attempt, &rel_req, runner).await;
    let after = kind.inspect(guest).await;
    let release_ok = match (&rel_res, &after) {
        (Ok(_), Ok(remaining)) => {
            let own_gone = !remaining.iter().any(|r| r.owner_attempt == attempt);
            let unowned_kept = unowned_attempt
                .is_none_or(|other| remaining.iter().any(|r| r.owner_attempt == other));
            own_gone && unowned_kept
        }
        _ => false,
    };
    lines.push(NetworkCheckLine {
        name: "release_keeps_unowned",
        passed: release_ok,
        detail: format!("release={rel_res:?}, remaining={after:?}"),
    });

    NetworkConformanceReport {
        kind: desc.kind,
        lines,
    }
}
