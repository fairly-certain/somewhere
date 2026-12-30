//! The ingress family: abstract `ServiceEndpoint` observation (`endpoints` View) and
//! Generation-bound bare `localhost:<port>` pins (`ingress.observe.v1`, `ingress.pin.v1`,
//! `ingress.unpin.v1`).
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

mod attach_verbs;
mod binding_rebind;
pub mod binding_types;
pub mod binding_verbs;
pub mod failure;
pub mod fork_share;
pub mod grant_verbs;
mod listeners_verb;
pub mod path_filter;
pub mod persona_verbs;
pub mod share_verbs;
pub mod types;
mod verbs;
mod views;

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::{Value, json};
use sw_compose::{FamilyRegistrar as Composer, StartRead};
use sw_kernel_types::{
    ArgumentsFacts, CapabilityName, Compensation, Composite, DeriveLease, FoldSpec,
    InvalidCapability, LeaseDecl, LeaseOn, Mode, Rate, Recurrence, RegistryError, ResourceAt,
    ResourceKind, SourceBudget, ViewDecl, ViewUpdate, WaitPolicy,
};
use sw_verb::{Invalid, Options, Verb, complete, declare};

pub use binding_types::{
    BindOutcome, BindRequest, BindingMode, BindingStatus, BindingsSnapshot, BindingsSweepOutcome,
    EpistemicStatus, IncarnationTransition, LocalListener, LocalListenersSnapshot, RebindOutcome,
    RebindRequest, ServiceBinding, ServiceWitness, TapSummary, UnbindOutcome, UnbindRequest,
    WitnessRequest,
};
pub use binding_verbs::{
    BINDINGS_VIEW, DEFAULT_BINDING_TTL_SECONDS, MAX_BINDING_TTL_SECONDS, MIN_BINDING_TTL_SECONDS,
};
pub use failure::{
    IngressError,
    reason::{self, CLASSES, HINTS},
};
pub use grant_verbs::{DEFAULT_GRANT_TTL_SECONDS, MAX_GRANT_TTL_SECONDS, MIN_GRANT_TTL_SECONDS};
pub use path_filter::{
    BLOCKED_PUBLIC_HMR_PREFIXES, BLOCKED_SENSITIVE_PREFIXES, contains_path_traversal,
    is_blocked_dev_path_for_scope, normalize_path_for_filter, path_matches_prefix,
};
pub use persona_verbs::{
    DEFAULT_PERSONA_TTL_SECONDS, MAX_PERSONA_TTL_SECONDS, MIN_PERSONA_TTL_SECONDS, PERSONAS_VIEW,
};
pub use share_verbs::{
    DEFAULT_SHARE_PROVIDER, DEFAULT_SHARE_TTL_SECONDS, MAX_SHARE_TTL_SECONDS, MIN_SHARE_TTL_SECONDS,
};
pub use types::{
    ActiveGrant, ActivePersonaBinding, ActiveShare, AttachOutcome, AttachRequest, DetachOutcome,
    DetachRequest, Exposure, GrantOutcome, GrantRequest, GrantRevokeOutcome, GrantSweepOutcome,
    HostRewrite, IngressRuntime, IngressSnapshot, PersonaClearOutcome, PersonaSetOutcome,
    PersonaSetRequest, PersonaSpec, PersonasSnapshot, PinOutcome, PortConflict, PortPin,
    RevokeOutcome, ServiceEndpoint, ShareOutcome, ShareRequest, ShareScope, SweepOutcome,
    UnpinOutcome,
};

/// The adapter name every ingress capability registers under.
pub const ADAPTER: &str = "ingress";

/// The capabilities, each named by its verb, and the `endpoints` / `shares` / `grants` /
/// `personas` Views.
pub const OBSERVE: &str = verbs::Observe::NAME;
pub const POLL: &str = verbs::Poll::NAME;
pub const PIN: &str = verbs::Pin::NAME;
pub const UNPIN: &str = verbs::Unpin::NAME;
pub const ATTACH: &str = attach_verbs::Attach::NAME;
pub const DETACH: &str = attach_verbs::Detach::NAME;
pub const SHARE: &str = share_verbs::Share::NAME;
pub const FORK_SHARE: &str = fork_share::ForkShare::NAME;
pub const FORK_SHARE_UNDO: &str = fork_share::ForkShareUndo::NAME;
pub const REVOKE: &str = share_verbs::Revoke::NAME;
pub const SHARES_SWEEP: &str = share_verbs::SharesSweep::NAME;
pub const GRANT: &str = grant_verbs::Grant::NAME;
pub const GRANT_REVOKE: &str = grant_verbs::GrantRevoke::NAME;
pub const GRANTS_SWEEP: &str = grant_verbs::GrantsSweep::NAME;
pub const PERSONAS_OBSERVE: &str = persona_verbs::ObservePersonas::NAME;
pub const PERSONA_SET: &str = persona_verbs::PersonaSet::NAME;
pub const PERSONA_CLEAR: &str = persona_verbs::PersonaClear::NAME;
pub const BIND: &str = binding_verbs::Bind::NAME;
pub const REBIND: &str = binding_rebind::Rebind::NAME;
pub const UNBIND: &str = binding_verbs::Unbind::NAME;
pub const BINDINGS_OBSERVE: &str = binding_verbs::ObserveBindings::NAME;
pub const LISTENERS_OBSERVE: &str = listeners_verb::ObserveListeners::NAME;
pub const BINDINGS_SWEEP: &str = binding_verbs::BindingsSweep::NAME;
pub const WITNESS: &str = binding_verbs::Witness::NAME;
pub const VIEW: &str = "endpoints";
pub const SHARES_VIEW: &str = "shares";
pub const GRANTS_VIEW: &str = "grants";

/// Composition-root configuration for the ingress family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// Whether the daemon follows `ingress.observe.v1` on startup (true when serving local proxy).
    pub follow: bool,
}

/// Why the family could not register.
#[derive(Debug, thiserror::Error)]
pub enum RegisterError {
    #[error(transparent)]
    Capability(#[from] InvalidCapability),
    #[error(transparent)]
    Schema(#[from] RegistryError),
}

impl From<Invalid> for RegisterError {
    fn from(invalid: Invalid) -> Self {
        match invalid {
            Invalid::Name(e) => Self::Capability(e),
            Invalid::Registry(e) => Self::Schema(e),
        }
    }
}

fn name(text: &str) -> Result<CapabilityName, RegisterError> {
    Ok(CapabilityName::new(text)?)
}

const WRITE_TIMEOUT: SignedDuration = SignedDuration::from_secs(30);
const OBSERVE_INTERVAL: SignedDuration = SignedDuration::from_secs(30);

/// Derives the exclusive port Lease resource `ingress:port:<port>` for `ingress.pin.v1` and
/// `ingress.unpin.v1`.
fn pin_resource(
    arguments: &Value,
    _machines: &dyn sw_kernel_types::MachineNames,
) -> Option<String> {
    let port = arguments.get("port").and_then(Value::as_u64)?;
    Some(format!("ingress:port:{port}"))
}

fn derived_port() -> DeriveLease {
    DeriveLease(Arc::new(pin_resource))
}

fn pin_write(o: &mut Options) {
    o.timeout = WRITE_TIMEOUT;
    o.resource = Some(ResourceAt::Derived(derived_port()));
    o.leases = vec![
        LeaseDecl::on(
            ResourceKind::Workflow,
            Mode::ExclusiveWrite,
            LeaseOn::Derived(derived_port()),
            WRITE_TIMEOUT,
        )
        .naming("ingress:port:<port>")
        .waiting(),
    ];
    o.publishes = vec![VIEW.into(), "operation".into()];
}

fn attach_resource(
    arguments: &Value,
    _machines: &dyn sw_kernel_types::MachineNames,
) -> Option<String> {
    let machine = arguments.get("machine").and_then(Value::as_str)?;
    let service = arguments.get("service").and_then(Value::as_str)?;
    Some(format!("ingress:observed:{machine}:{service}"))
}

fn attach_write(o: &mut Options) {
    let derived = DeriveLease(Arc::new(attach_resource));
    o.timeout = WRITE_TIMEOUT;
    o.resource = Some(ResourceAt::Derived(derived.clone()));
    o.leases = vec![
        LeaseDecl::on(
            ResourceKind::Workflow,
            Mode::ExclusiveWrite,
            LeaseOn::Derived(derived),
            WRITE_TIMEOUT,
        )
        .naming("ingress:observed:<machine>:<service>")
        .waiting(),
    ];
    o.publishes = vec![VIEW.into(), "operation".into()];
}

fn share_resource(
    arguments: &Value,
    _machines: &dyn sw_kernel_types::MachineNames,
) -> Option<String> {
    if let Some(share_id) = arguments.get("share_id").and_then(Value::as_str) {
        return Some(format!("ingress:share:{share_id}"));
    }
    let machine = arguments.get("machine").and_then(Value::as_str)?;
    let target = arguments
        .get("service")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| {
            arguments
                .get("port")
                .and_then(Value::as_u64)
                .map(|p| p.to_string())
        })
        .unwrap_or_else(|| "default".to_owned());
    Some(format!("ingress:share:{machine}:{target}"))
}

fn derived_share() -> DeriveLease {
    DeriveLease(Arc::new(share_resource))
}

fn share_policy_facts() -> ArgumentsFacts {
    ArgumentsFacts(Arc::new(|arguments: &Value| {
        let scope = arguments
            .get("scope")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase)
            .unwrap_or_else(|| "tailnet".to_owned());
        let block_dev_paths = arguments
            .get("block_dev_paths")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        BTreeMap::from([
            ("ingress_scope".to_owned(), Value::String(scope)),
            (
                "ingress_block_dev_paths".to_owned(),
                Value::Bool(block_dev_paths),
            ),
        ])
    }))
}

fn share_write(o: &mut Options) {
    o.timeout = SignedDuration::from_secs(60);
    o.resource = Some(ResourceAt::Derived(derived_share()));
    o.leases = vec![
        LeaseDecl::on(
            ResourceKind::Workflow,
            Mode::ExclusiveWrite,
            LeaseOn::Derived(derived_share()),
            SignedDuration::from_secs(60),
        )
        .naming("ingress:share:<target>")
        .waiting(),
    ];
    o.publishes = vec![SHARES_VIEW.into(), VIEW.into(), "operation".into()];
}

pub use views::views;

/// Registers the ingress capabilities (one-shot `ingress.observe.v1`, `ingress.pin.v1`,
/// `ingress.unpin.v1`) and the `endpoints` View over `runtime`.
pub fn register(
    composer: &mut Composer,
    settings: Settings,
    runtime: Arc<dyn IngressRuntime>,
) -> Result<(), RegisterError> {
    register_inner(composer, settings, runtime, false)
}

/// Registers the full ingress family — `endpoints`, `shares`, `grants`, and `personas` Views plus
/// all observe/poll/pin/share/fork-share/grant/persona capabilities and recurring sweepers.
pub fn register_with_personas(
    composer: &mut Composer,
    settings: Settings,
    runtime: Arc<dyn IngressRuntime>,
) -> Result<(), RegisterError> {
    register_inner(composer, settings, runtime, true)
}

fn register_inner(
    composer: &mut Composer,
    settings: Settings,
    runtime: Arc<dyn IngressRuntime>,
    full: bool,
) -> Result<(), RegisterError> {
    composer.adapter(ADAPTER);
    composer.capability(complete(
        declare(
            verbs::Pin {
                runtime: runtime.clone(),
            },
            ADAPTER,
        )
        .options(pin_write),
    )?);
    composer.capability(complete(
        declare(
            verbs::Unpin {
                runtime: runtime.clone(),
            },
            ADAPTER,
        )
        .options(pin_write),
    )?);
    composer.capability(complete(
        declare(
            attach_verbs::Attach {
                runtime: runtime.clone(),
            },
            ADAPTER,
        )
        .options(attach_write),
    )?);
    composer.capability(complete(
        declare(
            attach_verbs::Detach {
                runtime: runtime.clone(),
            },
            ADAPTER,
        )
        .options(attach_write),
    )?);
    let triggers = vec![
        name(PIN)?,
        name(UNPIN)?,
        name(ATTACH)?,
        name(DETACH)?,
        name(sw_names::MACHINE_ENROLL_V1)?,
        name(sw_names::MACHINE_DETACH_V1)?,
    ];
    // One-shot repeatable read safe for CLI (`sw ingress status`), MCP, and startup reads.
    composer.capability(complete(
        declare(
            verbs::Observe {
                runtime: runtime.clone(),
            },
            ADAPTER,
        )
        .options(|o| {
            o.timeout = SignedDuration::from_secs(45);
            o.publishes = vec![VIEW.into(), "operation".into()];
        }),
    )?);
    let mut updates = vec![
        ViewUpdate::whole(name(ATTACH)?, "/endpoints"),
        ViewUpdate::whole(name(DETACH)?, "/endpoints"),
    ];
    if full {
        // Recurring background observer started once by the daemon via `composer.follow`.
        composer.capability(complete(
            declare(
                verbs::Poll {
                    runtime: runtime.clone(),
                },
                ADAPTER,
            )
            .options(|o| {
                o.recurring(Recurrence {
                    interval: OBSERVE_INTERVAL,
                    jitter: SignedDuration::from_secs(5),
                    while_failing: None,
                    source: Arc::new(|_| Ok(ADAPTER.to_owned())),
                    budget: SourceBudget {
                        capacity: 4,
                        refill: Rate {
                            tokens_per_hour: 2.0 * 3600.0 / OBSERVE_INTERVAL.as_secs_f64(),
                        },
                    },
                });
                o.timeout = SignedDuration::from_secs(45);
                o.triggered_by = triggers;
                o.publishes = vec![VIEW.into(), "operation".into()];
            }),
        )?);
        updates.push(ViewUpdate::whole(name(POLL)?, "/rows"));
    }
    composer.fold(ViewDecl {
        fold: FoldSpec {
            view: VIEW.into(),
            key: "/key".into(),
            replace: true,
            stale_seconds: Some(90),
            unavailable_seconds: Some(300),
        },
        capability: name(OBSERVE)?,
        rows: "/rows".into(),
        updates,
        resources: None,
        completeness: None,
        source: None,
        dynamic: None,
        index: None,
        partition: Default::default(),
    });
    if full {
        composer.capability(complete(
            declare(
                share_verbs::Share {
                    runtime: runtime.clone(),
                },
                ADAPTER,
            )
            .options(|o| {
                share_write(o);
                o.policy_facts = Some(share_policy_facts());
            }),
        )?);
        composer.capability(complete(
            declare(
                share_verbs::Revoke {
                    runtime: runtime.clone(),
                },
                ADAPTER,
            )
            .options(share_write),
        )?);
        let share_triggers = vec![name(SHARE)?, name(REVOKE)?];
        composer.capability(complete(
            declare(
                share_verbs::SharesSweep {
                    runtime: runtime.clone(),
                },
                ADAPTER,
            )
            .options(|o| {
                o.recurring(Recurrence {
                    interval: OBSERVE_INTERVAL,
                    jitter: SignedDuration::from_secs(5),
                    while_failing: None,
                    source: Arc::new(|_| Ok("ingress-shares".to_owned())),
                    budget: SourceBudget {
                        capacity: 4,
                        refill: Rate {
                            tokens_per_hour: 2.0 * 3600.0 / OBSERVE_INTERVAL.as_secs_f64(),
                        },
                    },
                });
                o.timeout = SignedDuration::from_secs(45);
                o.triggered_by = share_triggers;
                o.publishes = vec![SHARES_VIEW.into(), "operation".into()];
            }),
        )?);
        composer.fold(ViewDecl {
            fold: FoldSpec {
                view: SHARES_VIEW.into(),
                key: "/key".into(),
                replace: true,
                stale_seconds: Some(90),
                unavailable_seconds: Some(300),
            },
            capability: name(SHARES_SWEEP)?,
            rows: "/rows".into(),
            updates: vec![
                ViewUpdate::whole(name(SHARE)?, "/rows"),
                ViewUpdate::whole(name(REVOKE)?, "/rows"),
            ],
            resources: None,
            completeness: None,
            source: None,
            dynamic: None,
            index: None,
            partition: Default::default(),
        });
        composer.capability(complete(
            declare(fork_share::ForkShareUndo, ADAPTER).options(|o| {
                o.timeout = SignedDuration::from_mins(2);
                o.composite = Some(Composite {
                    plan: Arc::new(fork_share::undo_plan),
                    policy: WaitPolicy::AllSettled,
                    cleanup: None,
                });
            }),
        )?);
        let undo_comp = Some(Compensation {
            capability: name(FORK_SHARE_UNDO)?,
            reverse: Arc::new(fork_share::reverse_fork_share),
        });
        composer.capability(complete(declare(fork_share::ForkShare, ADAPTER).options(
            |o| {
                o.timeout = SignedDuration::from_mins(5);
                o.resource = Some("/machine".into());
                o.policy_facts = Some(share_policy_facts());
                o.publishes = vec![SHARES_VIEW.into(), VIEW.into(), "operation".into()];
                o.composite = Some(Composite {
                    plan: Arc::new(fork_share::plan),
                    policy: WaitPolicy::FailFast,
                    cleanup: None,
                });
                o.compensation = undo_comp;
            },
        ))?);
        register_grants(composer, settings, runtime.clone())?;
        persona_verbs::register_personas(composer, runtime.clone())?;
        binding_verbs::register_bindings(composer, settings, runtime.clone())?;
        listeners_verb::register_listeners(composer, runtime)?;
    }
    if settings.follow {
        composer.at_start(StartRead {
            name: "ingress-initial".into(),
            capability: name(OBSERVE)?,
            arguments: json!({}),
        });
        if full {
            composer.follow(StartRead {
                name: "ingress".into(),
                capability: name(POLL)?,
                arguments: json!({}),
            });
            composer.follow(StartRead {
                name: "ingress-shares-sweep".into(),
                capability: name(SHARES_SWEEP)?,
                arguments: json!({}),
            });
        }
    }
    Ok(())
}

fn grant_resource(
    arguments: &Value,
    _machines: &dyn sw_kernel_types::MachineNames,
) -> Option<String> {
    if let Some(grant_id) = arguments.get("grant_id").and_then(Value::as_str) {
        return Some(format!("ingress:grant:{grant_id}"));
    }
    let machine = arguments.get("machine").and_then(Value::as_str)?;
    let agent = arguments
        .get("agent_principal")
        .and_then(Value::as_str)
        .unwrap_or("agent");
    Some(format!("ingress:grant:{machine}:{agent}"))
}

fn grant_write(o: &mut Options) {
    o.timeout = WRITE_TIMEOUT;
    o.resource = Some(ResourceAt::Derived(DeriveLease(Arc::new(grant_resource))));
    o.leases = vec![
        LeaseDecl::on(
            ResourceKind::Workflow,
            Mode::ExclusiveWrite,
            LeaseOn::Derived(DeriveLease(Arc::new(grant_resource))),
            WRITE_TIMEOUT,
        )
        .naming("ingress:grant:<target>")
        .waiting(),
    ];
    o.publishes = vec![GRANTS_VIEW.into(), "operation".into()];
}

fn register_grants(
    composer: &mut Composer,
    settings: Settings,
    runtime: Arc<dyn IngressRuntime>,
) -> Result<(), RegisterError> {
    composer.capability(complete(
        declare(
            grant_verbs::Grant {
                runtime: runtime.clone(),
            },
            ADAPTER,
        )
        .options(grant_write),
    )?);
    composer.capability(complete(
        declare(
            grant_verbs::GrantRevoke {
                runtime: runtime.clone(),
            },
            ADAPTER,
        )
        .options(grant_write),
    )?);
    let grant_triggers = vec![name(GRANT)?, name(GRANT_REVOKE)?];
    composer.capability(complete(
        declare(grant_verbs::GrantsSweep { runtime }, ADAPTER).options(|o| {
            o.recurring(Recurrence {
                interval: OBSERVE_INTERVAL,
                jitter: SignedDuration::from_secs(5),
                while_failing: None,
                source: Arc::new(|_| Ok("ingress-grants".to_owned())),
                budget: SourceBudget {
                    capacity: 4,
                    refill: Rate {
                        tokens_per_hour: 2.0 * 3600.0 / OBSERVE_INTERVAL.as_secs_f64(),
                    },
                },
            });
            o.timeout = SignedDuration::from_secs(45);
            o.triggered_by = grant_triggers;
            o.publishes = vec![GRANTS_VIEW.into(), "operation".into()];
        }),
    )?);
    composer.fold(ViewDecl {
        fold: FoldSpec {
            view: GRANTS_VIEW.into(),
            key: "/key".into(),
            replace: true,
            stale_seconds: Some(90),
            unavailable_seconds: Some(300),
        },
        capability: name(GRANTS_SWEEP)?,
        rows: "/rows".into(),
        updates: vec![
            ViewUpdate::whole(name(GRANT)?, "/rows"),
            ViewUpdate::whole(name(GRANT_REVOKE)?, "/rows"),
        ],
        resources: None,
        completeness: None,
        source: None,
        dynamic: None,
        index: None,
        partition: Default::default(),
    });
    if settings.follow {
        composer.follow(StartRead {
            name: "ingress-grants-sweep".into(),
            capability: name(GRANTS_SWEEP)?,
            arguments: json!({}),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use jiff::Timestamp;
    use sw_kernel_types::EffectFuture;

    use super::*;

    struct FakeMachine {
        generation: String,
        running: bool,
        ports: Vec<(String, u16)>,
    }

    #[derive(Default)]
    struct FakeState {
        machines: BTreeMap<String, FakeMachine>,
        pins: BTreeMap<u16, PortPin>,
    }

    struct FakeRuntime {
        state: Mutex<FakeState>,
        now: Timestamp,
    }

    impl FakeRuntime {
        fn new() -> Self {
            let mut machines = BTreeMap::new();
            machines.insert(
                "int-1".into(),
                FakeMachine {
                    generation: "gen-1".into(),
                    running: true,
                    ports: vec![("web".into(), 3000), ("api".into(), 8080)],
                },
            );
            machines.insert(
                "int-2".into(),
                FakeMachine {
                    generation: "gen-2".into(),
                    running: true,
                    ports: vec![("web".into(), 3000)],
                },
            );
            Self {
                state: Mutex::new(FakeState {
                    machines,
                    pins: BTreeMap::new(),
                }),
                now: "2026-12-01T12:00:00Z".parse().unwrap(),
            }
        }

        fn recreate(&self, name: &str, new_gen: &str) {
            let mut state = self.state.lock().unwrap();
            if let Some(m) = state.machines.get_mut(name) {
                m.generation = new_gen.into();
            }
        }
    }

    impl IngressRuntime for FakeRuntime {
        fn observe(
            &self,
            _reread: bool,
        ) -> EffectFuture<'_, Result<IngressSnapshot, IngressError>> {
            let state = self.state.lock().unwrap();
            let mut pins = Vec::new();
            for pin in state.pins.values() {
                let stale = state.machines.get(&pin.machine).is_none_or(|m| {
                    !m.running || pin.machine_generation.as_deref() != Some(m.generation.as_str())
                });
                let mut row = pin.clone();
                row.stale = stale;
                pins.push(row);
            }
            let mut endpoints = Vec::new();
            for (name, m) in &state.machines {
                for (service, port) in &m.ports {
                    let pinned = pins
                        .iter()
                        .any(|p| p.port == *port && p.machine == *name && !p.stale);
                    endpoints.push(ServiceEndpoint {
                        key: format!("dmn_local/local/{name}/{service}"),
                        authority: "dmn_local".into(),
                        provider_instance: "local".into(),
                        machine: name.clone(),
                        machine_generation: Some(m.generation.clone()),
                        realm: None,
                        service: service.clone(),
                        port: *port,
                        mux_port: None,
                        protocol: "http".into(),
                        host_rewrite: HostRewrite::Preserve,
                        state: if m.running { "running" } else { "stopped" }.into(),
                        pinned_localhost: pinned,
                        incarnation: None,
                        exposure: Exposure::LocalOnly,
                        observed: false,
                    });
                }
            }
            let snapshot = IngressSnapshot {
                serving: true,
                mux_port: Some(7480),
                mux_conflict: None,
                ports: vec![3000, 8080],
                endpoints,
                pins,
                conflicts: Vec::new(),
                unlisted: Vec::new(),
            };
            Box::pin(async move { Ok(snapshot) })
        }

        fn pin(
            &self,
            machine: &str,
            port: u16,
            force: bool,
        ) -> EffectFuture<'_, Result<PinOutcome, IngressError>> {
            let machine_name = machine.to_owned();
            let mut state = self.state.lock().unwrap();
            let Some(m) = state.machines.get(machine) else {
                return Box::pin(async move { Err(IngressError::MachineNotFound(machine_name)) });
            };
            if !m.running {
                return Box::pin(async move {
                    Err(IngressError::MachineNotRunning {
                        machine: machine_name,
                        state: "stopped".into(),
                    })
                });
            }
            if !m.ports.iter().any(|(_, p)| *p == port) {
                return Box::pin(async move {
                    Err(IngressError::RouteUndeclared {
                        machine: machine_name,
                        port,
                    })
                });
            }
            let generation = m.generation.clone();
            let replaced = if let Some(existing) = state.pins.get(&port) {
                if existing.machine != machine && !force {
                    let holder = existing.machine.clone();
                    return Box::pin(async move { Err(IngressError::PortPinned { port, holder }) });
                }
                (existing.machine != machine).then(|| existing.machine.clone())
            } else {
                None
            };
            let pin = PortPin {
                port,
                machine: machine_name,
                machine_generation: Some(generation),
                pinned_at: self.now,
                stale: false,
            };
            state.pins.insert(port, pin.clone());
            Box::pin(async move {
                Ok(PinOutcome {
                    pin,
                    replaced_machine: replaced,
                })
            })
        }

        fn unpin(&self, port: u16) -> EffectFuture<'_, Result<UnpinOutcome, IngressError>> {
            let mut state = self.state.lock().unwrap();
            let previous = state.pins.remove(&port).map(|p| p.machine);
            let outcome = UnpinOutcome {
                port,
                removed: previous.is_some(),
                previous_machine: previous,
            };
            Box::pin(async move { Ok(outcome) })
        }
    }

    #[tokio::test]
    async fn pin_fences_conflicts_invalidates_on_generation_change_and_unpins_idempotently() {
        let runtime = Arc::new(FakeRuntime::new());
        // Pin port 3000 to int-1 (gen-1).
        let pinned = runtime.pin("int-1", 3000, false).await.unwrap();
        assert_eq!(pinned.pin.machine, "int-1");
        assert_eq!(pinned.pin.machine_generation.as_deref(), Some("gen-1"));
        assert!(pinned.replaced_machine.is_none());

        // Second machine without force is refused with PortPinned.
        let err = runtime.pin("int-2", 3000, false).await.unwrap_err();
        assert!(matches!(
            err,
            IngressError::PortPinned {
                port: 3000,
                ref holder
            } if holder == "int-1"
        ));

        // Recreating int-1 with a new generation marks the existing pin stale in observe().
        runtime.recreate("int-1", "gen-99");
        let obs = runtime.observe(false).await.unwrap();
        assert!(obs.pins[0].stale, "pin must become stale on new generation");
        assert!(
            obs.endpoints.iter().all(|ep| !ep.pinned_localhost),
            "stale pin must not advertise pinned_localhost"
        );
        // Abstract endpoints never embed hardcoded .localhost strings.
        let encoded = serde_json::to_string(&obs.endpoints).unwrap();
        assert!(!encoded.contains(".localhost"), "{encoded}");

        // Force moves the pin to int-2 cleanly.
        let moved = runtime.pin("int-2", 3000, true).await.unwrap();
        assert_eq!(moved.pin.machine, "int-2");
        assert_eq!(moved.replaced_machine.as_deref(), Some("int-1"));

        // Unpin is idempotent.
        let first = runtime.unpin(3000).await.unwrap();
        assert!(first.removed);
        assert_eq!(first.previous_machine.as_deref(), Some("int-2"));
        let second = runtime.unpin(3000).await.unwrap();
        assert!(!second.removed);
        assert!(second.previous_machine.is_none());
    }

    #[test]
    fn registers_capabilities_and_endpoints_view_cleanly() {
        let mut composer = Composer::default();
        let runtime = Arc::new(FakeRuntime::new());
        register_with_personas(&mut composer, Settings { follow: true }, runtime).unwrap();
        assert_eq!(OBSERVE, "ingress.observe.v1");
        assert_eq!(POLL, "ingress.poll.v1");
        assert_eq!(PIN, "ingress.pin.v1");
        assert_eq!(UNPIN, "ingress.unpin.v1");
        assert_eq!(ATTACH, "ingress.attach.v1");
        assert_eq!(DETACH, "ingress.detach.v1");
        assert_eq!(SHARE, "ingress.share.v1");
        assert_eq!(FORK_SHARE, "ingress.fork-share.v1");
        assert_eq!(FORK_SHARE_UNDO, "ingress.fork-share.undo.v1");
        assert_eq!(REVOKE, "ingress.revoke.v1");
        assert_eq!(SHARES_SWEEP, "ingress.shares.sweep.v1");
        assert_eq!(GRANT, "ingress.grant.v1");
        assert_eq!(GRANT_REVOKE, "ingress.grant.revoke.v1");
        assert_eq!(GRANTS_SWEEP, "ingress.grants.sweep.v1");
        assert_eq!(VIEW, "endpoints");
        assert_eq!(SHARES_VIEW, "shares");
        assert_eq!(GRANTS_VIEW, "grants");
        let registered = composer.into_registered();
        let find = |cap: &str| {
            registered
                .capabilities
                .iter()
                .find(|d| d.name.as_str() == cap)
                .unwrap_or_else(|| panic!("{cap} registered"))
        };
        assert!(find(OBSERVE).schedule.is_none());
        assert!(find(ATTACH).schedule.is_none());
        assert!(find(DETACH).schedule.is_none());
        assert!(find(SHARE).schedule.is_none());
        assert!(find(FORK_SHARE).schedule.is_none());
        assert!(find(FORK_SHARE).composite.is_some());
        assert!(find(FORK_SHARE).compensation.is_some());
        assert!(find(FORK_SHARE_UNDO).composite.is_some());
        assert!(find(REVOKE).schedule.is_none());
        assert!(find(GRANT).schedule.is_none());
        assert!(find(GRANT_REVOKE).schedule.is_none());
        assert!(find(POLL).schedule.is_some());
        assert!(find(SHARES_SWEEP).schedule.is_some());
        assert!(find(SHARES_SWEEP).describe.cli.is_none());
        assert!(find(GRANTS_SWEEP).schedule.is_some());
        assert!(find(GRANTS_SWEEP).describe.cli.is_none());

        for cap in [SHARE, FORK_SHARE] {
            let extract = find(cap)
                .policy_facts
                .as_ref()
                .unwrap_or_else(|| panic!("{cap} must declare policy_facts"));
            let defaults = (extract.0)(&json!({"machine": "int-9709"}));
            assert_eq!(defaults.get("ingress_scope"), Some(&json!("tailnet")));
            assert_eq!(defaults.get("ingress_block_dev_paths"), Some(&json!(true)));

            let public_unfiltered = (extract.0)(
                &json!({"machine": "int-9709", "scope": "public", "block_dev_paths": false}),
            );
            assert_eq!(
                public_unfiltered.get("ingress_scope"),
                Some(&json!("public"))
            );
            assert_eq!(
                public_unfiltered.get("ingress_block_dev_paths"),
                Some(&json!(false))
            );
        }
    }

    #[derive(Debug)]
    struct MissingRouteRuntime;

    impl IngressRuntime for MissingRouteRuntime {
        fn observe(
            &self,
            _reread: bool,
        ) -> sw_kernel_types::EffectFuture<'_, Result<IngressSnapshot, IngressError>> {
            Box::pin(async { Err(IngressError::Unavailable("stub".into())) })
        }

        fn pin(
            &self,
            machine: &str,
            port: u16,
            _force: bool,
        ) -> sw_kernel_types::EffectFuture<'_, Result<PinOutcome, IngressError>> {
            let machine = machine.to_owned();
            Box::pin(async move { Err(IngressError::RouteUndeclared { machine, port }) })
        }

        fn unpin(
            &self,
            _port: u16,
        ) -> sw_kernel_types::EffectFuture<'_, Result<UnpinOutcome, IngressError>> {
            Box::pin(async { Err(IngressError::Unavailable("stub".into())) })
        }

        fn share(
            &self,
            req: ShareRequest,
        ) -> sw_kernel_types::EffectFuture<'_, Result<ShareOutcome, IngressError>> {
            Box::pin(async move {
                Err(IngressError::RouteUndeclared {
                    machine: req.machine,
                    port: req.port.unwrap_or(0),
                })
            })
        }

        fn grant(
            &self,
            req: GrantRequest,
        ) -> sw_kernel_types::EffectFuture<'_, Result<GrantOutcome, IngressError>> {
            Box::pin(async move {
                Err(IngressError::RouteUndeclared {
                    machine: req.machine,
                    port: req.port.unwrap_or(0),
                })
            })
        }
    }

    struct TestCall {
        attempt: sw_kernel_types::Attempt,
        daemon: sw_kernel_types::DaemonIdentity,
        capability: CapabilityName,
        key: sw_kernel_types::IntentKey,
        context: sw_kernel_types::ContextId,
        args: Value,
    }

    impl TestCall {
        fn new(cap: &str) -> Self {
            Self {
                attempt: sw_kernel_types::Attempt {
                    operation: sw_kernel_types::OperationId::from_parts(
                        jiff::Timestamp::UNIX_EPOCH,
                        1,
                    ),
                    restart: sw_kernel_types::RestartCount::ZERO,
                    fence: serde_json::from_value(json!(1)).unwrap(),
                },
                daemon: sw_kernel_types::DaemonIdentity {
                    id: sw_kernel_types::DaemonId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1),
                    earlier: Vec::new(),
                },
                capability: CapabilityName::new(cap).unwrap(),
                key: sw_kernel_types::IntentKey::new("test-key").unwrap(),
                context: sw_kernel_types::ContextId::default(),
                args: json!({}),
            }
        }

        fn call(&self) -> sw_kernel_types::EffectCall<'_> {
            sw_kernel_types::EffectCall {
                attempt: &self.attempt,
                daemon: &self.daemon,
                capability: &self.capability,
                arguments: &self.args,
                provider: ADAPTER,
                fences: &[],
                children: &[],
                key: &self.key,
                accepted: jiff::Timestamp::UNIX_EPOCH,
                leases: &[],
                steps: &[],
                missing: &[],
                delegation: None,
                context: &self.context,
            }
        }
    }

    #[tokio::test]
    async fn share_and_grant_route_refusal_names_service_instead_of_port_0() {
        let runtime: Arc<dyn IngressRuntime> = Arc::new(MissingRouteRuntime);
        let share = share_verbs::Share {
            runtime: runtime.clone(),
        };
        let grant = grant_verbs::Grant { runtime };
        let share_call = TestCall::new(SHARE);
        let grant_call = TestCall::new(GRANT);

        // Selecting a missing service by name must name the service, not "port 0".
        let share_args: share_verbs::ShareArguments =
            serde_json::from_value(json!({"machine": "docker/web", "service": "api"})).unwrap();
        let err = share.run(share_args, share_call.call()).await.unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("service api") && !msg.contains("port 0"),
            "unexpected share refusal message: {msg}"
        );
        let eff: sw_kernel_types::EffectError = err.into();
        assert_eq!(eff.reason, reason::SW_INGRESS_ROUTE_UNDECLARED);

        let grant_args: grant_verbs::GrantArguments = serde_json::from_value(json!({
            "machine": "docker/web",
            "service": "api",
            "agent_principal": "agent:claude/r1"
        }))
        .unwrap();
        let err = grant.run(grant_args, grant_call.call()).await.unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("service api") && !msg.contains("port 0"),
            "unexpected grant refusal message: {msg}"
        );
        let eff: sw_kernel_types::EffectError = err.into();
        assert_eq!(eff.reason, reason::SW_INGRESS_ROUTE_UNDECLARED);

        // Selecting neither service nor port must say "no web routes", not "port 0".
        let grant_default: grant_verbs::GrantArguments = serde_json::from_value(json!({
            "machine": "docker/web",
            "agent_principal": "agent:claude/r1"
        }))
        .unwrap();
        let err = grant
            .run(grant_default, grant_call.call())
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("no web routes") && !msg.contains("port 0"),
            "unexpected default grant refusal message: {msg}"
        );

        // Selecting an explicit port still names that port.
        let share_port: share_verbs::ShareArguments =
            serde_json::from_value(json!({"machine": "docker/web", "port": 3000})).unwrap();
        let err = share.run(share_port, share_call.call()).await.unwrap_err();
        assert!(err.to_string().contains("port 3000"), "{err}");
    }

    #[tokio::test]
    async fn grant_rejects_encoded_and_literal_path_traversal_prefixes() {
        let runtime: Arc<dyn IngressRuntime> = Arc::new(MissingRouteRuntime);
        let grant = grant_verbs::Grant { runtime };
        let grant_call = TestCall::new(GRANT);

        for bad in ["/%2e%2e/.env", "/app/../secret", "/a/b/../../.env"] {
            let args: grant_verbs::GrantArguments = serde_json::from_value(json!({
                "machine": "docker/web",
                "agent_principal": "agent:claude/r1",
                "path_prefixes": [bad]
            }))
            .unwrap();
            let err = grant.run(args, grant_call.call()).await.unwrap_err();
            assert!(
                err.to_string().contains("path_prefix"),
                "expected path_prefix rejection for {bad:?}, got {err}"
            );
        }
    }

    #[tokio::test]
    async fn attach_rejects_double_dash_service_and_sweep_surfaces_external_revoke_errors() {
        assert!(!attach_verbs::is_valid_service_name("web--api"));
        assert!(attach_verbs::is_valid_service_name("web-api"));

        let registered = {
            let mut composer = Composer::default();
            register_with_personas(
                &mut composer,
                Settings { follow: true },
                Arc::new(FakeRuntime::new()),
            )
            .unwrap();
            composer.into_registered()
        };
        let poll = registered
            .capabilities
            .iter()
            .find(|d| d.name.as_str() == POLL)
            .unwrap();
        let triggers: Vec<&str> = poll.triggered_by.iter().map(|c| c.as_str()).collect();
        assert!(triggers.contains(&sw_names::MACHINE_ENROLL_V1));
        assert!(triggers.contains(&sw_names::MACHINE_DETACH_V1));

        let attach_decl = registered
            .capabilities
            .iter()
            .find(|d| d.name.as_str() == ATTACH)
            .unwrap();
        assert_eq!(
            attach_decl.describe.cli.as_ref().unwrap().positional,
            vec!["machine", "service", "port"]
        );
        let detach_decl = registered
            .capabilities
            .iter()
            .find(|d| d.name.as_str() == DETACH)
            .unwrap();
        assert_eq!(
            detach_decl.describe.cli.as_ref().unwrap().positional,
            vec!["machine", "service"]
        );

        struct ErrorSweepRuntime;
        impl IngressRuntime for ErrorSweepRuntime {
            fn observe(
                &self,
                _reread: bool,
            ) -> EffectFuture<'_, Result<IngressSnapshot, IngressError>> {
                Box::pin(async { Err(IngressError::Unavailable("stub".into())) })
            }
            fn pin(
                &self,
                _machine: &str,
                _port: u16,
                _force: bool,
            ) -> EffectFuture<'_, Result<PinOutcome, IngressError>> {
                Box::pin(async { Err(IngressError::Unavailable("stub".into())) })
            }
            fn unpin(&self, _port: u16) -> EffectFuture<'_, Result<UnpinOutcome, IngressError>> {
                Box::pin(async { Err(IngressError::Unavailable("stub".into())) })
            }
            fn sweep_shares(&self) -> EffectFuture<'_, Result<SweepOutcome, IngressError>> {
                Box::pin(async {
                    Ok(SweepOutcome {
                        revoked_ids: vec!["shr_1".into()],
                        external_revoke_errors: BTreeMap::from([(
                            "shr_1".into(),
                            "tailscale serve off failed".into(),
                        )]),
                        rows: Vec::new(),
                    })
                })
            }
        }

        let sweep = share_verbs::SharesSweep {
            runtime: Arc::new(ErrorSweepRuntime),
        };
        let call = TestCall::new(SHARES_SWEEP);
        let ran = sweep
            .run(share_verbs::SweepArguments {}, call.call())
            .await
            .unwrap();
        assert_eq!(
            ran.output
                .external_revoke_errors
                .get("shr_1")
                .map(String::as_str),
            Some("tailscale serve off failed")
        );
        assert_eq!(
            ran.native["external_revoke_errors"]["shr_1"],
            json!("tailscale serve off failed")
        );
        assert!(
            ran.summary.contains("1 external revoke error"),
            "{}",
            ran.summary
        );
    }
}
