//! The network profile of a diagnosis: the host's accounts, AWS session, work VPN tunnel and
//! routes to the company network. Moved from `diagnosis.rs` unchanged.

use std::collections::BTreeMap;

use serde_json::{Value, json};
use sw_kernel_types::CoverageStatus;

use super::{Check, Diagnosis, Finding, capability, command};

/// The work VPN tunnel as the network profile reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tunnel {
    pub state: String,
    pub connected: bool,
    pub needs_login: bool,
}

/// One private destination as the host's routes reach it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    pub name: String,
    pub resolved: bool,
    pub direct: bool,
    pub forward: bool,
}

/// What a network diagnosis reads.
#[derive(Debug, Clone)]
pub struct NetworkInputs {
    /// Each account's state as the `accounts` View holds it, by ID.
    pub accounts: BTreeMap<String, String>,
    /// The AWS session's state, when the `aws` View has read one.
    pub session: Option<String>,
    /// The tunnel, or why it was not read.
    pub tunnel: Result<Tunnel, String>,
    /// The routes' mode and destinations, or why they were not read.
    pub routes: Result<(String, Vec<Destination>), String>,
}

/// The network profile over `inputs`.
pub fn network(inputs: &NetworkInputs) -> Diagnosis {
    let mut checks = Vec::new();
    if inputs.accounts.is_empty() {
        checks.push(
            Check::new(
                "authentication.accounts",
                "host:accounts",
                CoverageStatus::Unchecked,
                Value::Null,
            )
            .because("The accounts View has not checked any configured accounts: read it with sw accounts.")
            .required(),
        );
    } else {
        for (id, state) in &inputs.accounts {
            let name = format!("authentication.{id}");
            checks.push(
                Check::new(
                    &name,
                    "host:accounts",
                    CoverageStatus::Checked,
                    json!(state),
                )
                .required(),
            );
        }
    }
    checks.push(match &inputs.session {
        Some(state) => Check::new(
            "authentication.aws",
            "host:aws",
            CoverageStatus::Checked,
            json!(state),
        ),
        None => Check::new(
            "authentication.aws",
            "host:aws",
            CoverageStatus::Unchecked,
            Value::Null,
        )
        .because("The aws View holds no read of an AWS session: read it with sw aws session."),
    });
    checks.push(match &inputs.tunnel {
        Ok(t) => Check::new(
            "tunnel.state",
            "host:vpn",
            CoverageStatus::Checked,
            json!(t.state),
        )
        .required(),
        Err(why) => Check::new(
            "tunnel.state",
            "host:vpn",
            CoverageStatus::Unsupported,
            Value::Null,
        )
        .because(why.clone()),
    });
    match &inputs.routes {
        Err(why) => checks.push(
            Check::new(
                "route.mode",
                "host:gateway",
                CoverageStatus::Unavailable,
                Value::Null,
            )
            .because(why.clone())
            .required(),
        ),
        Ok((mode, destinations)) => {
            checks.push(
                Check::new(
                    "route.mode",
                    "host:gateway",
                    CoverageStatus::Checked,
                    json!(mode),
                )
                .required(),
            );
            for d in destinations {
                checks.push(
                    Check::new(
                        &format!("dns.{}", d.name),
                        "host:resolver",
                        CoverageStatus::Checked,
                        json!(d.resolved),
                    )
                    .required(),
                );
                checks.push(
                    Check::new(
                        &format!("reachability.{}", d.name),
                        "host:gateway",
                        CoverageStatus::Checked,
                        json!({"direct": d.direct, "forward": d.forward}),
                    )
                    .required(),
                );
            }
        }
    }
    let mut findings = Vec::new();
    let mut connect = capability(
        "Connect the work VPN profile",
        sw_names::VPN_PROFILE_CONNECT_V1,
        "idempotent_write",
        "The person enters the code where they act; Somewhere never takes it.",
    );
    connect.prerequisites = vec!["a VPN profile is configured in the vpn View".into()];
    let (unresolved, unreachable): (Vec<&str>, Vec<&str>) = match &inputs.routes {
        Ok((_, destinations)) => (
            destinations
                .iter()
                .filter(|d| !d.resolved)
                .map(|d| d.name.as_str())
                .collect(),
            destinations
                .iter()
                .filter(|d| !d.direct && !d.forward)
                .map(|d| d.name.as_str())
                .collect(),
        ),
        Err(_) => (Vec::new(), Vec::new()),
    };
    let tunnel_up = inputs.tunnel.as_ref().map_or(true, |t| t.connected);
    match (&inputs.tunnel, &inputs.routes) {
        (Ok(t), _) if t.needs_login => findings.push(Finding {
            cause: "vpn_login_required".into(),
            detail: format!("The VPN tunnel is {}: it waits on the person's sign-in, so private destinations are out of reach until they enter a code.", t.state),
            based_on: vec!["tunnel.state".into()],
            recoveries: vec![connect],
        }),
        (Ok(t), _) if !t.connected && !unreachable.is_empty() => findings.push(Finding {
            cause: "vpn_disconnected".into(),
            detail: format!("The VPN tunnel is {} and {} do not answer.", t.state, unreachable.join(", ")),
            based_on: vec!["tunnel.state".into(), "route.mode".into()],
            recoveries: vec![connect],
        }),
        (_, Ok(_)) if tunnel_up && !unresolved.is_empty() => findings.push(Finding {
            cause: "dns_failure".into(),
            detail: format!("The tunnel is up or not needed, and {} do not resolve on this host: split DNS or the resolver, not the route.", unresolved.join(", ")),
            based_on: unresolved.iter().map(|n| format!("dns.{n}")).collect(),
            recoveries: vec![command("Verify Split-Tunnel Gateway and DNS", "sw vpn gateway verify", "repeatable_read", "Checks Tailscale Split DNS, resolver precedence, and live data-plane reachability.")],
        }),
        (_, Ok((mode, _))) if tunnel_up && !unreachable.is_empty() => findings.push(Finding {
            cause: "route_failure".into(),
            detail: format!("The tunnel is up or not needed and the names resolve, but {} answer on neither route (mode {mode}): the route, not the login.", unreachable.join(", ")),
            based_on: std::iter::once("route.mode".to_owned()).chain(unreachable.iter().map(|n| format!("reachability.{n}"))).collect(),
            recoveries: vec![command("Read the gateway's routes", "sw gateway status", "repeatable_read", "It shows the direct and forward probes and whether the Mac's forward runs.")],
        }),
        _ => {}
    }
    for (id, state) in &inputs.accounts {
        if state != "ok" {
            findings.push(Finding {
                cause: format!("account_{id}_{state}"),
                detail: format!(
                    "The {id} account is {state}: reads with it fail whatever the route."
                ),
                based_on: vec![format!("authentication.{id}")],
                recoveries: vec![capability(
                    &format!("Set up the {id} account"),
                    sw_names::ACCOUNTS_SET_V1,
                    "idempotent_write",
                    "The person enters the secret where they act.",
                )],
            });
        }
    }
    Diagnosis::of("network", checks, findings)
}

#[cfg(test)]
mod tests {
    use super::super::Verdict;
    use super::*;

    #[test]
    fn a_network_diagnosis_keeps_missing_routes_unknown_and_names_a_sign_in() {
        let mut inputs = NetworkInputs {
            accounts: BTreeMap::from([
                ("git".to_owned(), "ok".to_owned()),
                ("registry".to_owned(), "ok".to_owned()),
            ]),
            session: Some("valid".into()),
            tunnel: Err("no vpn View".into()),
            routes: Err("no routes".into()),
        };
        let unread = network(&inputs);
        assert_eq!(unread.verdict, Verdict::Unknown, "{unread:?}");
        inputs.tunnel = Ok(Tunnel {
            state: "needs-code".into(),
            connected: false,
            needs_login: true,
        });
        inputs.accounts.insert("registry".into(), "rejected".into());
        let found = network(&inputs);
        assert_eq!(found.verdict, Verdict::FaultFound);
        let causes: Vec<&str> = found.findings.iter().map(|f| f.cause.as_str()).collect();
        assert_eq!(causes, ["vpn_login_required", "account_registry_rejected"]);
        assert_eq!(
            found.findings[0].recoveries[0].capability.as_deref(),
            Some("vpn.profile.connect.v1")
        );
        inputs.tunnel = Ok(Tunnel {
            state: "on".into(),
            connected: true,
            needs_login: false,
        });
        inputs.accounts.insert("registry".into(), "ok".into());
        inputs.routes = Ok((
            "direct".into(),
            vec![Destination {
                name: "git".into(),
                resolved: true,
                direct: true,
                forward: false,
            }],
        ));
        assert_eq!(network(&inputs).verdict, Verdict::NoFaultInCheckedEvidence);
    }
}
