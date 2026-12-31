//! The machine web proxy (machine-web-proxy-plan.md): `forged` serves every local machine's
//! web apps at `http://<machine>.localhost:<guest port>/` on 127.0.0.1, for the ports each
//! guest declares in its routes file, without waking a stopped machine.
//!
//! `machine.proxy.status.v1` is the read that keeps it current: at each start and every 30
//! seconds it lists the local instances' machines, reads the routes files that are due inside
//! its own Operation, binds the declared ports and closes the rest. `machine.proxy.install.v1`
//! and `machine.proxy.uninstall.v1` remove the Apple LaunchAgent that served the old ports, and
//! `forged --serve-apple-proxy` retires that agent when launchd still starts it.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

pub mod binding;
mod binding_proxy;
mod binding_rebind;
mod endpoints;
pub mod grant;
pub mod host;
mod incarnation;
mod ingress_runtime;
mod known;
mod legacy;
mod listeners;
mod machines;
mod net;
pub mod observed;
mod peer_mux;
pub mod persona;
mod persona_auth;
mod proxy;
mod routes;
mod serve;
pub mod share;
pub mod share_backend;
pub mod share_proxy;
mod tap;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_bindings;
#[cfg(test)]
mod tests_grant;
#[cfg(test)]
mod tests_hostdir;
#[cfg(test)]
mod tests_hostdir_hardening;
#[cfg(test)]
mod tests_ingress;
#[cfg(test)]
mod tests_persona;
#[cfg(test)]
mod tests_phase2;
#[cfg(test)]
mod tests_rebind;
#[cfg(test)]
mod tests_serve;
#[cfg(test)]
mod tests_share;
mod upstream;
mod witness;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::{Map, Value, json};
use sw_compute::{Clock, Instance, OperationContext, ProcessRunner};
use sw_core::{Composer, StartRead};
use sw_kernel_types::describe::{CliHint, Describe};
use sw_kernel_types::{
    CapabilityDecl, CapabilityName, Code, Effect, EffectCall, EffectError, EffectFuture, Execute,
    Rate, Reason, Receipt, Recurrence, SchemaDoc, SourceBudget,
};

pub use binding::BindingManager;
pub use grant::GrantManager;
pub use ingress_runtime::{InstancesRouteReader, WebProxyIngress};
pub use legacy::retire;
pub use observed::{OBSERVED_PROVIDER, ObservedStore};
pub use persona::{PERSONAS_CONFIG_FILE, PersonaManager};
pub use proxy::{DEFAULT_MUX_PORT, WebProxy};
pub use share::ShareManager;
pub use share_backend::HostShareBackend;
pub use upstream::{
    BoxStream, CloudResolver, CloudTarget, DaemonWakeController, FederationPeerDialer, PeerDialer,
    WakeController,
};

pub const ADAPTER: &str = "apple-proxy";
pub const STATUS_CAPABILITY: &str = "machine.proxy.status.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): forged's own verb name
pub const POLL_CAPABILITY: &str = "machine.proxy.poll.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): forged's own verb name
pub const INSTALL_CAPABILITY: &str = "machine.proxy.install.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): forged's own verb name
pub const UNINSTALL_CAPABILITY: &str = "machine.proxy.uninstall.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): forged's own verb name

/// How often the daemon reads the machines and their routes.
const INTERVAL: SignedDuration = SignedDuration::from_secs(30);

const REASON_FAILED: Reason = Reason::new("SW_WEB_PROXY_FAILED");

const STATUS_INPUT: &str =
    r#"{"type":"object","additionalProperties":false,"properties":{"reread":{"type":"boolean"}}}"#;
const EMPTY_INPUT: &str = r#"{"type":"object","additionalProperties":false}"#;
const OUTPUT_SCHEMA: &str = r#"{"type":"object","properties":{"installed":{"type":"boolean"},"running":{"type":"boolean"},"removed":{"type":"boolean"},"message":{"type":"string"},"serving":{"type":"boolean"},"ports":{"type":"array","items":{"type":"integer"}},"mux_port":{"type":"integer"},"mux_conflict":{"type":"string"},"conflicts":{"type":"array"},"machines":{"type":"array"},"duplicates":{"type":"array"},"unlisted":{"type":"array"}}}"#;

/// Error returned when registering the web proxy capabilities fails.
#[derive(Debug, thiserror::Error)]
pub enum WebProxyError {
    #[error("{0}")]
    Failed(String),
}

/// Composition-root configuration passed to [`register`].
#[derive(Debug)]
pub struct RegisterConfig<'a> {
    pub home: PathBuf,
    pub state_dir: PathBuf,
    pub serving: bool,
    pub fallback_routes_path: Option<&'a str>,
    /// Ports `swd` or its host services already own, never bound for a guest route or default mux.
    pub reserved_ports: BTreeMap<u16, &'static str>,
    /// Predicate deciding whether a compute instance runs workloads on the local host.
    pub is_local_instance: fn(&Instance) -> bool,
}

/// Resolves the conflict-free loopback mux port from `SOMEWHERE_WEB_PROXY_MUX_PORT`.
/// Unset defaults to [`proxy::DEFAULT_MUX_PORT`] (`7480`); `"0"` disables the mux listener.
fn mux_port_from_env() -> Option<u16> {
    match std::env::var("SOMEWHERE_WEB_PROXY_MUX_PORT") {
        Err(_) => Some(proxy::DEFAULT_MUX_PORT),
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Some(proxy::DEFAULT_MUX_PORT);
            }
            if trimmed == "0" {
                return None;
            }
            match trimmed.parse::<u16>().ok().filter(|p| *p >= 1024) {
                Some(port) => Some(port),
                None => {
                    tracing::warn!(
                        value = %trimmed,
                        default = proxy::DEFAULT_MUX_PORT,
                        "web-proxy.mux-port-invalid"
                    );
                    Some(proxy::DEFAULT_MUX_PORT)
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Op {
    Status,
    Poll,
    Install,
    Uninstall,
}

struct Handler {
    proxy: Arc<WebProxy>,
    instances: machines::Instances,
    agent: legacy::Agent,
    op: Op,
}

fn failed(message: String) -> EffectError {
    EffectError {
        code: Code::Failed,
        reason: REASON_FAILED,
        message,
        chain: Vec::new(),
        retryable: false,
    }
}

/// One line on what the proxy serves.
fn message(status: &proxy::Status) -> String {
    let ports = |ports: &mut dyn Iterator<Item = u16>| {
        ports.map(|p| p.to_string()).collect::<Vec<_>>().join(", ")
    };
    let mut line = if !status.serving {
        "this daemon does not serve the web proxy".to_owned()
    } else if status.ports.is_empty() {
        match (status.mux_port, &status.mux_conflict) {
            (Some(mux), _) => format!("serving <machine>.sw.localhost on 127.0.0.1 mux port {mux}"),
            (None, Some(_)) => "serving no port".to_owned(),
            (None, None) => "no local machine declares a web route".to_owned(),
        }
    } else {
        let mut base = format!(
            "serving <machine>.sw.localhost on 127.0.0.1 ports {}",
            ports(&mut status.ports.iter().copied())
        );
        if let Some(mux) = status.mux_port {
            base.push_str(&format!(" (mux {mux})"));
        }
        base
    };
    if !status.conflicts.is_empty() {
        line.push_str(&format!(
            "; cannot bind {} (in use by another process)",
            ports(&mut status.conflicts.iter().map(|c| c.port))
        ));
    }
    if let Some(error) = &status.mux_conflict {
        line.push_str(&format!("; cannot bind the mux port ({error})"));
    }
    line
}

impl Execute for Handler {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move {
            let removed = match self.op {
                Op::Status | Op::Poll => false,
                // Only a Mac had the agent.
                Op::Install | Op::Uninstall => {
                    cfg!(target_os = "macos") && self.agent.remove().await?
                }
            };
            let reread = call
                .arguments
                .get("reread")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let op = OperationContext::of(&call, None);
            let status = self
                .proxy
                .refresh(&self.instances.reader(&op), reread)
                .await;
            let mut summary = message(&status);
            if removed {
                summary = format!("removed the Apple proxy's LaunchAgent; {summary}");
            }
            let value = serde_json::to_value(&status).map_err(|e| failed(e.to_string()))?;
            let mut output = match value {
                Value::Object(map) => map,
                _ => Map::new(),
            };
            output.insert("installed".into(), json!(status.serving));
            output.insert("running".into(), json!(status.serving));
            output.insert("removed".into(), json!(removed));
            output.insert("message".into(), json!(summary));
            Ok(Receipt {
                provider: ADAPTER.into(),
                native: json!({"ports": status.ports, "conflicts": status.conflicts.len()}),
                output,
                summary,
                resource_generation: None,
            })
        })
    }
}

/// Registers the four capabilities over the instances the composer holds and answers the
/// proxy (along with a route reader for `families/ingress`), which binds ports only when
/// `config.serving`. A serving proxy's status read is followed from each start and recurs every
/// 30 seconds.
pub fn register(
    composer: &mut Composer,
    runner: Arc<dyn ProcessRunner>,
    clock: Arc<dyn Clock>,
    config: RegisterConfig<'_>,
) -> Result<(Arc<WebProxy>, Arc<InstancesRouteReader>), WebProxyError> {
    let bad = |e: &dyn std::fmt::Display| {
        WebProxyError::Failed(format!("the web proxy capabilities: {e}"))
    };
    composer.adapter(ADAPTER);
    let instances = machines::Instances::of(
        composer.instances(),
        config.fallback_routes_path,
        config.is_local_instance,
    );
    let mux_port = config.serving.then(mux_port_from_env).flatten();
    let proxy = Arc::new(
        WebProxy::new(
            Arc::new(instances.clone()),
            clock,
            config.serving,
            config.reserved_ports,
        )
        .with_mux_port(mux_port)
        .with_pins_path(config.state_dir.join("ingress-pins.json")),
    );
    let route_reader = Arc::new(InstancesRouteReader::new(instances.clone()));
    let agent = legacy::Agent::new(runner, config.home);
    let specs: [(&str, Op, &str, Option<&str>, &str); 4] = [
        (
            STATUS_CAPABILITY,
            Op::Status,
            "Read the host's machines and the routes they declare, bind the declared loopback ports, and report what the web proxy serves.",
            Some("status"),
            STATUS_INPUT,
        ),
        (
            POLL_CAPABILITY,
            Op::Poll,
            "Recurring background poll that refreshes the loopback web proxy's bound ports and guest routes every 30 seconds.",
            None,
            STATUS_INPUT,
        ),
        (
            INSTALL_CAPABILITY,
            Op::Install,
            "Remove the old per-user Apple web proxy LaunchAgent; swd itself serves the web proxy.",
            Some("install"),
            EMPTY_INPUT,
        ),
        (
            UNINSTALL_CAPABILITY,
            Op::Uninstall,
            "Remove the old per-user Apple web proxy LaunchAgent.",
            Some("uninstall"),
            EMPTY_INPUT,
        ),
    ];
    for (cap, op, summary, subcmd, input) in specs {
        let handler = Arc::new(Handler {
            proxy: proxy.clone(),
            instances: instances.clone(),
            agent: agent.clone(),
            op,
        });
        let effect = match op {
            Op::Status | Op::Poll => Effect::RepeatableRead(handler),
            Op::Install | Op::Uninstall => Effect::IdempotentWrite(handler),
        };
        let mut decl = CapabilityDecl::new(
            CapabilityName::new(cap).map_err(|e| bad(&e))?,
            SchemaDoc::parse(input).map_err(|e| bad(&e))?,
            SchemaDoc::parse(OUTPUT_SCHEMA).map_err(|e| bad(&e))?,
            effect,
            ADAPTER,
        );
        decl.timeout = SignedDuration::from_secs(45);
        decl.publishes = vec!["operation".into()];
        let mut arguments = BTreeMap::new();
        if matches!(op, Op::Status | Op::Poll) {
            arguments.insert(
                "reread".into(),
                "Read every running machine's routes file again now, not only the ones due.".into(),
            );
        }
        decl.describe = Describe {
            summary: summary.into(),
            use_when: Some(match op {
                Op::Poll => "Never directly: daemon-internal recurring schedule; clients should invoke one-shot machine.proxy.status.v1 or ingress.observe.v1 instead.".into(),
                _ => "Never directly: invoked by sw machine proxy to report or repair the loopback web proxy for this host's machines.".into(),
            }),
            avoid_when: matches!(op, Op::Poll).then(|| {
                "Submitting interactively from CLI or MCP: recurring capabilities never settle; use machine.proxy.status.v1 or ingress.observe.v1.".into()
            }),
            prerequisites: Vec::new(),
            example: Some(json!({})),
            arguments,
            cli: subcmd.map(|sub| CliHint {
                path: Some(vec!["machine".into(), "proxy".into(), sub.into()]),
                positional: Vec::new(),
                columns: Vec::new(),
            }),
        };
        if matches!(op, Op::Poll) {
            decl = decl.recurring(Recurrence {
                interval: INTERVAL,
                jitter: SignedDuration::from_secs(5),
                while_failing: None,
                source: Arc::new(|_| Ok(ADAPTER.to_owned())),
                // Twice the schedule's rate, so a read by hand never waits.
                budget: SourceBudget {
                    capacity: 4,
                    refill: Rate {
                        tokens_per_hour: 2.0 * 3600.0 / INTERVAL.as_secs_f64(),
                    },
                },
            });
            if proxy.serving() {
                composer.follow(StartRead {
                    name: "web-proxy".into(),
                    capability: decl.name.clone(),
                    arguments: json!({}),
                });
            }
        }
        composer.capability(decl);
    }
    Ok((proxy, route_reader))
}

/// The readiness step `web-proxy`: it holds unless a declared port or the mux port is held
/// by another process.
pub fn readiness(proxy: &WebProxy) -> (bool, String) {
    let status = proxy.status();
    let warning = unreachable_warning(&status);
    if let Some(error) = &status.mux_conflict {
        return (
            false,
            format!(
                "The web proxy cannot bind its mux port ({error}), so no <port>--<machine>.sw.localhost URL answers. Stop the process that holds it or set SOMEWHERE_WEB_PROXY_MUX_PORT; swd binds it at its next read, within 30 seconds.{warning}"
            ),
        );
    }
    if status.conflicts.is_empty() {
        return (
            true,
            format!("The web proxy is {}.{warning}", message(&status)),
        );
    }
    let conflicts: Vec<String> = status
        .conflicts
        .iter()
        .map(|c| format!("port {} ({})", c.port, c.error))
        .collect();
    (
        false,
        format!(
            "Another process holds {}, which a machine declares in its routes file. Stop that process or free the port; forged binds it at its next read, within 30 seconds.{warning}",
            conflicts.join(", ")
        ),
    )
}

/// A warning naming each machine whose last request could not reach it, empty when none.
/// The step still holds: the guest may simply have stopped answering.
fn unreachable_warning(status: &proxy::Status) -> String {
    let unreachable: Vec<String> = status
        .machines
        .iter()
        .filter_map(|m| {
            let error = m.upstream_error.as_ref().filter(|e| e.unreachable)?;
            Some(format!(
                "{} on port {} ({})",
                m.name, error.port, error.error
            ))
        })
        .collect();
    if unreachable.is_empty() {
        return String::new();
    }
    let cause = if cfg!(target_os = "macos") {
        " On macOS the likely cause is the Local Network permission: allow forged under System Settings > Privacy & Security > Local Network, then restart it."
    } else {
        " Check that the machine is up and its network answers from this host."
    };
    format!(
        " Warning: the proxy could not reach {}.{cause}",
        unreachable.join(", ")
    )
}

#[cfg(test)]
mod mod_tests {
    use super::*;

    #[test]
    fn status_capability_is_one_shot_and_poll_capability_is_recurring() {
        #[derive(Debug)]
        struct NoRunner;
        impl ProcessRunner for NoRunner {
            fn run(
                &self,
                _request: sw_compute::ProcessRequest,
            ) -> EffectFuture<'_, Result<sw_compute::ProcessOutput, sw_compute::ProcessError>>
            {
                Box::pin(async {
                    Err(sw_compute::ProcessError::Spawn {
                        program: "unused".into(),
                        message: "unused".into(),
                    })
                })
            }
        }
        let mut composer = Composer::default();
        let runner = Arc::new(NoRunner);
        let clock = Arc::new(sw_compute::ManualClock::new(
            "2026-12-01T12:00:00Z".parse().unwrap(),
        ));
        register(
            &mut composer,
            runner,
            clock,
            RegisterConfig {
                home: PathBuf::from("/tmp"),
                state_dir: PathBuf::from("/tmp"),
                serving: true,
                fallback_routes_path: None,
                reserved_ports: BTreeMap::new(),
                is_local_instance: |_| true,
            },
        )
        .unwrap();
        let composed = composer.compose(1).unwrap();
        let status = composed
            .registry
            .get(&CapabilityName::new(STATUS_CAPABILITY).unwrap())
            .expect("status registered");
        assert!(
            status.schedule.is_none(),
            "machine.proxy.status.v1 must be one-shot so CLI sw machine proxy status settles"
        );
        let poll = composed
            .registry
            .get(&CapabilityName::new(POLL_CAPABILITY).unwrap())
            .expect("poll registered");
        assert!(
            poll.schedule.is_some(),
            "machine.proxy.poll.v1 must own the background recurrence"
        );
    }
}
