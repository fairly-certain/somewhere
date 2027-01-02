//! `machine.enroll.v1` and `machine.detach.v1`: enroll an existing local host directory
//! as a `hostdir` machine and detach it without deleting any files inside the folder.

use std::sync::Arc;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sw_compose::FamilyRegistrar as Composer;
use sw_compute::InstanceId;
use sw_kernel_types::describe::CliHint;
use sw_kernel_types::{
    Code, DeriveLease, EffectCall, EffectError, LeaseDecl, LeaseOn, Mode, Reason, ResourceAt,
    ResourceKind,
};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, IdempotentWrite, Plain, Ran, Verb};

use crate::RegisterError;
use crate::handlers::{Instances, refused};
use crate::reason;
use crate::verb::{Failure, Out, ran};

/// Capability name for enrolling a host directory.
pub const ENROLL: &str = <Enroll as sw_verb::Verb>::NAME;

/// Capability name for detaching an enrolled host directory.
pub const DETACH: &str = <Detach as sw_verb::Verb>::NAME;

const TIMEOUT: SignedDuration = SignedDuration::from_mins(1);

/// Summary of an enrolled (or just-detached) host directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
pub struct EnrolledSummary {
    pub machine: String,
    pub root: String,
    pub generation: u64,
    pub isolation: String,
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routes_file: Option<String>,
}

/// Refusal or failure returned by a [`HostdirRegistrar`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollError {
    pub reason: &'static str,
    pub message: String,
}

impl EnrollError {
    pub fn new(reason: &'static str, message: impl Into<String>) -> Self {
        Self {
            reason,
            message: message.into(),
        }
    }
}

impl From<EnrollError> for EffectError {
    fn from(error: EnrollError) -> Self {
        EffectError {
            code: Code::Failed,
            reason: Reason::new(error.reason),
            message: error.message,
            chain: Vec::new(),
            retryable: false,
        }
    }
}

/// Composition-root hook backing `machine.enroll.v1` and `machine.detach.v1`.
pub trait HostdirRegistrar: Send + Sync + std::fmt::Debug {
    /// Enrolls the host directory at `path` under `name`, optionally recording `realm` and
    /// explicit `routes`.
    fn enroll(
        &self,
        name: &str,
        path: &str,
        realm: Option<&str>,
        routes: &[String],
    ) -> Result<EnrolledSummary, EnrollError>;

    /// Detaches the enrolled directory named `name` without deleting any files inside it.
    fn detach(&self, name: &str) -> Result<EnrolledSummary, EnrollError>;
}

/// Input arguments for `machine.enroll.v1`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
pub struct EnrollArguments {
    /// Enrolled machine name (`[a-z0-9][a-z0-9-]{0,62}`).
    pub name: String,
    /// Path to an existing local host directory to enroll.
    pub path: String,
    /// Optional realm label for this enrolled folder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub realm: Option<String>,
    /// Optional route declarations stored beside the enrolment record.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<String>,
}

/// Input arguments for `machine.detach.v1`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
pub struct DetachArguments {
    /// Name of the enrolled host directory to detach.
    pub name: String,
}

/// Settled output of `machine.detach.v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
pub struct DetachResult {
    pub machine: String,
    pub root: String,
    pub generation: u64,
    pub detached: bool,
    pub files_preserved: bool,
}

pub(crate) struct Enroll {
    provider: String,
    instances: Option<Arc<Instances>>,
    hostdir_instance: Option<InstanceId>,
    registrar: Arc<dyn HostdirRegistrar>,
}

pub(crate) struct Detach {
    provider: String,
    instances: Option<Arc<Instances>>,
    hostdir_instance: Option<InstanceId>,
    registrar: Arc<dyn HostdirRegistrar>,
}

async fn attach_hostdir_rows(
    output: &mut Map<String, Value>,
    instances: Option<&Arc<Instances>>,
    hostdir_instance: Option<&InstanceId>,
    call: &EffectCall<'_>,
) {
    let (Some(instances), Some(hostdir_id)) = (instances, hostdir_instance) else {
        return;
    };
    let op = sw_compute::OperationContext::of(call, None);
    if let Ok((rows, _)) = instances.listing_unprobed(&op, hostdir_id).await {
        output.insert("machines".into(), json!(rows));
    }
}

impl Verb for Enroll {
    const NAME: &'static str = "machine.enroll.v1";
    type Input = EnrollArguments;
    type Output = Out<EnrolledSummary>;
    type Class = IdempotentWrite;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Enroll an existing local host directory as a hostdir machine without copying or isolating files.",
            "Invoked by sw machine enroll to register a local folder with optional realm and routes.",
        )
        .prerequisite(
            "existing local directory path",
            Some("Confirm the target folder exists on the local host before enrolling."),
        )
        .example(json!({"name": "my-app", "path": "/path/to/my-app"}))
        .arguments(&[
            ("name", "Enrolled machine name ([a-z0-9][a-z0-9-]{0,62})."),
            ("path", "Path to an existing local host directory."),
            ("realm", "Optional realm label for the enrolled directory."),
            ("routes", "Optional route declarations for the enrolled directory."),
        ])
        .cli(CliHint {
            path: Some(vec!["machine".into(), "enroll".into()]),
            positional: vec!["path".into()],
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        input: EnrollArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<Out<EnrolledSummary>>, Failure> {
        let mut ran_out = self.run_inner(input)?;
        attach_hostdir_rows(
            &mut ran_out.output.0,
            self.instances.as_ref(),
            self.hostdir_instance.as_ref(),
            &call,
        )
        .await;
        Ok(ran_out)
    }
}

impl Enroll {
    fn run_inner(&self, input: EnrollArguments) -> Result<Ran<Out<EnrolledSummary>>, Failure> {
        if input.name.trim().is_empty() {
            return Err(refused(
                reason::SW_MACHINE_NAME_INVALID,
                "name must not be empty".to_owned(),
            )
            .into());
        }
        if input.path.trim().is_empty() {
            return Err(refused(
                reason::SW_MACHINE_PATH_INVALID,
                "path must not be empty".to_owned(),
            )
            .into());
        }
        let summary = self
            .registrar
            .enroll(
                &input.name,
                &input.path,
                input.realm.as_deref(),
                &input.routes,
            )
            .map_err(EffectError::from)?;
        let generation = summary.generation;
        let native = serde_json::to_value(&summary).unwrap_or_else(|_| {
            json!({
                "machine": summary.machine,
                "root": summary.root,
                "generation": summary.generation,
            })
        });
        let output = match native.clone() {
            Value::Object(map) => map,
            _ => Map::new(),
        };
        let message = format!("Enrolled {} at {}.", summary.machine, summary.root);
        ran(
            Out::new(output),
            native,
            message,
            Some(generation),
            self.provider.as_str(),
        )
    }
}

impl Verb for Detach {
    const NAME: &'static str = "machine.detach.v1";
    type Input = DetachArguments;
    type Output = Out<DetachResult>;
    type Class = IdempotentWrite;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Detach an enrolled host directory and stop its tracked processes without deleting files.",
            "Invoked by sw machine detach to remove an enrolled hostdir record while preserving all folder contents.",
        )
        .prerequisite(
            "enrolled hostdir machine",
            Some("Check sw://views/machines for the enrolled hostdir name to detach."),
        )
        .example(json!({"name": "my-app"}))
        .arguments(&[("name", "Name of the enrolled host directory to detach.")])
        .cli(CliHint {
            path: Some(vec!["machine".into(), "detach".into()]),
            positional: vec!["name".into()],
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        input: DetachArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<Out<DetachResult>>, Failure> {
        let mut ran_out = self.run_inner(input)?;
        attach_hostdir_rows(
            &mut ran_out.output.0,
            self.instances.as_ref(),
            self.hostdir_instance.as_ref(),
            &call,
        )
        .await;
        Ok(ran_out)
    }
}

/// Normalizes a `machine.detach.v1` target name by stripping a leading `<hostdir_instance>/`
/// prefix (such as `hostdir/my-app` -> `my-app`). Rejects empty names, empty suffixes
/// (`hostdir/`), nested slashes (`hostdir/a/b`), and any other `<other>/...` prefix.
fn normalize_detach_name<'a>(raw: &'a str, hostdir_instance: &str) -> Result<&'a str, EffectError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(refused(
            reason::SW_MACHINE_NAME_INVALID,
            "name must not be empty".to_owned(),
        ));
    }
    if let Some((prefix, rest)) = trimmed.split_once('/') {
        if prefix != hostdir_instance {
            return Err(refused(
                reason::SW_MACHINE_NAME_INVALID,
                format!(
                    "expected a {hostdir_instance}/<name> or bare <name> for hostdir detach, got {trimmed}"
                ),
            ));
        }
        if rest.is_empty() || rest.contains('/') {
            return Err(refused(
                reason::SW_MACHINE_NAME_INVALID,
                format!("invalid hostdir machine name: {trimmed}"),
            ));
        }
        Ok(rest)
    } else {
        Ok(trimmed)
    }
}

impl Detach {
    fn run_inner(&self, input: DetachArguments) -> Result<Ran<Out<DetachResult>>, Failure> {
        let name = normalize_detach_name(&input.name, &self.provider)?;
        let removed = self.registrar.detach(name).map_err(EffectError::from)?;
        let generation = removed.generation;
        let result = DetachResult {
            machine: removed.machine,
            root: removed.root,
            generation,
            detached: true,
            files_preserved: true,
        };
        let native = json!({
            "machine": result.machine,
            "root": result.root,
            "generation": result.generation,
            "detached": true,
            "files_preserved": true,
        });
        let output = match native.clone() {
            Value::Object(map) => map,
            _ => Map::new(),
        };
        let message = format!(
            "Detached {} (files preserved at {}).",
            result.machine, result.root
        );
        ran(
            Out::new(output),
            native,
            message,
            Some(generation),
            self.provider.as_str(),
        )
    }
}

fn derive_enroll_key(hostdir_instance: Arc<str>) -> DeriveLease {
    DeriveLease(Arc::new(move |arguments: &Value, _machines| {
        let raw = arguments.get("name").and_then(Value::as_str)?;
        let name = normalize_detach_name(raw, &hostdir_instance).ok()?;
        Some(format!("enroll:{name}"))
    }))
}

/// Host-scoped exclusive lease matching the host-wide `HostdirRegistry`: two different
/// contexts enrolling or detaching the same name serialize on the exact same lease.
fn enroll_lease(hostdir_instance: Arc<str>, ttl: SignedDuration) -> LeaseDecl {
    LeaseDecl::on(
        ResourceKind::Resource,
        Mode::ExclusiveWrite,
        LeaseOn::Derived(derive_enroll_key(hostdir_instance)),
        ttl,
    )
    .naming("the enrolled host directory's exclusive writer")
}

fn enroll_resource(hostdir_instance: Arc<str>) -> ResourceAt {
    ResourceAt::Derived(derive_enroll_key(hostdir_instance))
}

pub(crate) fn register(
    composer: &mut Composer,
    instances: Option<&Arc<Instances>>,
    registrar: Arc<dyn HostdirRegistrar>,
) -> Result<(), RegisterError> {
    let hostdir_instance = instances.and_then(|insts| {
        insts
            .by_id
            .iter()
            .find(|(_, s)| s.kind.as_str() == "hostdir")
            .map(|(id, _)| id.clone())
    });
    let provider = match &hostdir_instance {
        Some(id) => id.as_str().to_owned(),
        None => {
            composer.adapter("hostdir");
            "hostdir".to_owned()
        }
    };
    let lease_instance: Arc<str> = Arc::from(provider.as_str());
    let instances_opt = hostdir_instance.as_ref().and(instances.cloned());
    let enroll = Enroll {
        provider: provider.clone(),
        instances: instances_opt.clone(),
        hostdir_instance: hostdir_instance.clone(),
        registrar: registrar.clone(),
    };
    let enroll_instance = lease_instance.clone();
    composer.capability(sw_verb::complete(
        sw_verb::declare(enroll, provider.as_str()).options(|o| {
            o.leases = vec![enroll_lease(enroll_instance.clone(), TIMEOUT)];
            o.resource = Some(enroll_resource(enroll_instance));
            o.publishes = vec![crate::VIEW.into(), "operation".into()];
            o.timeout = TIMEOUT;
        }),
    )?);
    let detach = Detach {
        provider: provider.clone(),
        instances: instances_opt,
        hostdir_instance,
        registrar,
    };
    composer.capability(sw_verb::complete(
        sw_verb::declare(detach, provider.as_str()).options(|o| {
            o.leases = vec![enroll_lease(lease_instance.clone(), TIMEOUT)];
            o.resource = Some(enroll_resource(lease_instance));
            o.publishes = vec![crate::VIEW.into(), "operation".into()];
            o.timeout = TIMEOUT;
        }),
    )?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    #[derive(Debug, Default)]
    struct FakeRegistrar {
        entries: Mutex<BTreeMap<String, EnrolledSummary>>,
        next_gen: Mutex<u64>,
    }

    impl HostdirRegistrar for FakeRegistrar {
        fn enroll(
            &self,
            name: &str,
            path: &str,
            realm: Option<&str>,
            routes: &[String],
        ) -> Result<EnrolledSummary, EnrollError> {
            if name.contains('/') {
                return Err(EnrollError::new(
                    "SW_MACHINE_NAME_INVALID",
                    format!("invalid name {name}"),
                ));
            }
            let mut generation = self.next_gen.lock().unwrap();
            *generation += 1;
            let entry = EnrolledSummary {
                machine: name.to_owned(),
                root: path.to_owned(),
                generation: *generation,
                isolation: "network_only".to_owned(),
                mode: "enrolled".to_owned(),
                realm: realm.map(str::to_owned),
                routes_file: (!routes.is_empty()).then(|| format!("/state/routes/{name}")),
            };
            self.entries
                .lock()
                .unwrap()
                .insert(name.to_owned(), entry.clone());
            Ok(entry)
        }

        fn detach(&self, name: &str) -> Result<EnrolledSummary, EnrollError> {
            self.entries.lock().unwrap().remove(name).ok_or_else(|| {
                EnrollError::new(
                    "SW_MACHINE_NOT_FOUND",
                    format!("no enrolled hostdir named {name}"),
                )
            })
        }
    }

    #[test]
    fn enroll_summary_omits_none_optionals() {
        let bare = EnrolledSummary {
            machine: "app".into(),
            root: "/tmp/app".into(),
            generation: 1,
            isolation: "network_only".into(),
            mode: "enrolled".into(),
            realm: None,
            routes_file: None,
        };
        let encoded = serde_json::to_value(&bare).expect("serialize");
        assert!(encoded.get("realm").is_none());
        assert!(encoded.get("routes_file").is_none());
        let decoded: EnrolledSummary = serde_json::from_value(encoded).expect("deserialize");
        assert_eq!(decoded, bare);
    }

    #[test]
    fn derive_enroll_key_uses_name_field() {
        let derive = derive_enroll_key(Arc::from("hostdir"));
        let key = (derive.0)(&json!({"name": "demo"}), &sw_kernel_types::AsWritten);
        assert_eq!(key.as_deref(), Some("enroll:demo"));
        let qualified = (derive.0)(
            &json!({"name": "hostdir/demo"}),
            &sw_kernel_types::AsWritten,
        );
        assert_eq!(qualified, key);
        assert!((derive.0)(&json!({"name": ""}), &sw_kernel_types::AsWritten).is_none());
        assert!((derive.0)(&json!({"name": "   "}), &sw_kernel_types::AsWritten).is_none());
        assert!((derive.0)(&json!({"name": "hostdir/"}), &sw_kernel_types::AsWritten).is_none());
        assert!((derive.0)(&json!({"name": "other/demo"}), &sw_kernel_types::AsWritten).is_none());
        assert!((derive.0)(&json!({"name": "hostdir/a/b"}), &sw_kernel_types::AsWritten).is_none());
        assert!((derive.0)(&json!({}), &sw_kernel_types::AsWritten).is_none());
    }

    #[test]
    fn detach_normalizes_hostdir_prefix_and_refuses_invalid_prefixes() {
        let registrar = Arc::new(FakeRegistrar::default());
        let enroll = Enroll {
            provider: "hostdir".into(),
            instances: None,
            hostdir_instance: None,
            registrar: registrar.clone(),
        };
        let detach = Detach {
            provider: "hostdir".into(),
            instances: None,
            hostdir_instance: None,
            registrar,
        };
        let derive = derive_enroll_key(Arc::from("hostdir"));
        assert_eq!(
            (derive.0)(
                &json!({"name": "hostdir/my-app"}),
                &sw_kernel_types::AsWritten
            ),
            (derive.0)(&json!({"name": "my-app"}), &sw_kernel_types::AsWritten),
        );
        assert_eq!(
            (derive.0)(
                &json!({"name": "hostdir/my-app"}),
                &sw_kernel_types::AsWritten
            )
            .as_deref(),
            Some("enroll:my-app"),
        );

        // Qualified detach removes the bare enrolled entry.
        enroll
            .run_inner(EnrollArguments {
                name: "my-app".into(),
                path: "/srv/my-app".into(),
                realm: None,
                routes: Vec::new(),
            })
            .expect("enroll my-app");
        let removed = detach
            .run_inner(DetachArguments {
                name: "hostdir/my-app".into(),
            })
            .expect("detach with hostdir/ prefix succeeds");
        assert_eq!(removed.output.0["machine"], "my-app");
        assert_eq!(removed.output.0["detached"], true);

        // Bare detach still works identically.
        enroll
            .run_inner(EnrollArguments {
                name: "my-app".into(),
                path: "/srv/my-app".into(),
                realm: None,
                routes: Vec::new(),
            })
            .expect("re-enroll my-app");
        let removed_bare = detach
            .run_inner(DetachArguments {
                name: "my-app".into(),
            })
            .expect("bare detach succeeds");
        assert_eq!(removed_bare.output.0["machine"], "my-app");

        // Foreign prefixes, empty suffix, and nested slashes are refused cleanly.
        for bad in ["other/my-app", "hostdir/", "hostdir/a/b", "  "] {
            let err: EffectError = detach
                .run_inner(DetachArguments { name: bad.into() })
                .expect_err("invalid detach name must be refused")
                .into();
            assert_eq!(
                err.reason,
                reason::SW_MACHINE_NAME_INVALID,
                "bad input: {bad:?}"
            );
        }
    }

    #[test]
    fn registers_enroll_and_detach_even_without_instances() {
        let mut composer = sw_core::Composer::new();
        let settings = crate::Settings {
            host: "gate".into(),
            idle_timeout: None,
            managed_guests: Default::default(),
            idle_probe: Default::default(),
            programs: Default::default(),
            profiles: Default::default(),
            channels: None,
            terminals: None,
            forwarder: None,
            resizer: None,
            hostdir: Some(Arc::new(FakeRegistrar::default())),
        };
        crate::register(&mut composer, &settings).expect("register");
        let composition = composer.compose(1).expect("compose");
        let enroll_decl = composition
            .registry
            .get(&sw_kernel_types::CapabilityName::new(ENROLL).expect("cap"))
            .expect("machine.enroll.v1 registered");
        let detach_decl = composition
            .registry
            .get(&sw_kernel_types::CapabilityName::new(DETACH).expect("cap"))
            .expect("machine.detach.v1 registered");
        let example = enroll_decl.describe.example.as_ref().expect("example");
        enroll_decl.input.check(example).expect("enroll example");
        let detach_example = detach_decl.describe.example.as_ref().expect("example");
        detach_decl
            .input
            .check(detach_example)
            .expect("detach example");
        assert_eq!(enroll_decl.leases.len(), 1);
        assert_eq!(detach_decl.leases.len(), 1);
        assert_eq!(
            enroll_decl.leases[0].scope,
            sw_kernel_types::LeaseScope::Host,
            "enroll lease must be host-scoped"
        );
        assert_eq!(
            detach_decl.leases[0].scope,
            sw_kernel_types::LeaseScope::Host,
            "detach lease must be host-scoped"
        );
        let default_ctx = sw_kernel_types::ContextId::default();
        let acme_ctx = sw_kernel_types::ContextId::new("acme").expect("acme ctx");
        assert_eq!(
            enroll_decl.leases[0].resource_in_context(
                &json!({"name": "app"}),
                &sw_kernel_types::AsWritten,
                &default_ctx
            ),
            enroll_decl.leases[0].resource_in_context(
                &json!({"name": "app"}),
                &sw_kernel_types::AsWritten,
                &acme_ctx
            ),
        );
        assert_eq!(
            enroll_decl.describe.cli.as_ref().map(|c| &c.positional),
            Some(&vec!["path".to_owned()])
        );
        assert_eq!(
            detach_decl.describe.cli.as_ref().map(|c| &c.positional),
            Some(&vec!["name".to_owned()])
        );
    }

    #[test]
    fn enroll_and_detach_round_trip_and_preserve_files_flag() {
        let registrar = Arc::new(FakeRegistrar::default());
        let enroll = Enroll {
            provider: "hostdir".into(),
            instances: None,
            hostdir_instance: None,
            registrar: registrar.clone(),
        };
        let detach = Detach {
            provider: "hostdir".into(),
            instances: None,
            hostdir_instance: None,
            registrar,
        };
        let ran_enroll = enroll
            .run_inner(EnrollArguments {
                name: "demo".into(),
                path: "/srv/demo".into(),
                realm: Some("local".into()),
                routes: vec!["web 3000".into()],
            })
            .expect("enroll succeeds");
        assert_eq!(ran_enroll.output.0["machine"], "demo");
        assert_eq!(ran_enroll.output.0["generation"], 1);
        assert_eq!(ran_enroll.output.0["isolation"], "network_only");
        assert_eq!(ran_enroll.output.0["mode"], "enrolled");
        assert_eq!(ran_enroll.output.0["realm"], "local");
        assert!(ran_enroll.output.0.get("routes_file").is_some());

        let ran_detach = detach
            .run_inner(DetachArguments {
                name: "demo".into(),
            })
            .expect("detach succeeds");
        assert_eq!(ran_detach.output.0["detached"], true);
        assert_eq!(ran_detach.output.0["files_preserved"], true);
        assert_eq!(ran_detach.output.0["generation"], 1);

        let err = detach
            .run_inner(DetachArguments {
                name: "demo".into(),
            })
            .expect_err("second detach refuses");
        let effect_err: EffectError = err.into();
        assert_eq!(effect_err.reason, reason::SW_MACHINE_NOT_FOUND);

        let empty_name: EffectError = enroll
            .run_inner(EnrollArguments {
                name: "   ".into(),
                path: "/srv/demo".into(),
                realm: None,
                routes: Vec::new(),
            })
            .expect_err("empty name refused")
            .into();
        assert_eq!(empty_name.reason, reason::SW_MACHINE_NAME_INVALID);

        let empty_path: EffectError = enroll
            .run_inner(EnrollArguments {
                name: "demo".into(),
                path: "   ".into(),
                realm: None,
                routes: Vec::new(),
            })
            .expect_err("empty path refused")
            .into();
        assert_eq!(empty_path.reason, reason::SW_MACHINE_PATH_INVALID);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn enroll_and_detach_update_machines_view_immediately_without_clobbering_other_providers()
    {
        use sw_compute::{
            Allocation, Constraints, CoverageScope, Factory, Instance, InstanceId, Inventory,
            InventoryPage, InventoryQuery, Isolation, MachineState, ManualClock, PageCoverage,
            Persistence, Platform, ProviderError, ProviderKind, Resource, ResourceGeneration,
            ResourceId,
        };
        use sw_core::{DriverConfig, Open, driver};
        use sw_kernel::policy::{Layer, Policy, Saved};
        use sw_kernel::{
            Budget, CapabilityName, ContextId, CoverageStatus, EffectFuture, Intent, IntentKey,
            KernelConfig, OperationState, Principal, ProviderClass, RngIds, SchemaDoc,
            TerminalKind, ViewRequest,
        };

        #[derive(Debug)]
        struct StaticInv {
            entries: Vec<(String, String)>,
        }
        impl Inventory for StaticInv {
            fn observe<'a>(
                &'a self,
                _query: InventoryQuery,
            ) -> EffectFuture<'a, Result<InventoryPage, ProviderError>> {
                Box::pin(async move {
                    let resources = self
                        .entries
                        .iter()
                        .map(|(id, name)| Resource {
                            id: ResourceId(id.clone()),
                            name: name.clone(),
                            external_id: None,
                            state: MachineState::Running,
                            generation: ResourceGeneration(1),
                            platform: Platform {
                                os: "linux".into(),
                                arch: "amd64".into(),
                            },
                            memory_mib: None,
                            actions: Default::default(),
                            idle_since: None,
                            provenance: None,
                            channel: None,
                            address: None,
                            metadata: BTreeMap::new(),
                        })
                        .collect();
                    Ok(InventoryPage {
                        resources,
                        coverage: vec![PageCoverage {
                            scope: CoverageScope::Inventory,
                            status: CoverageStatus::Checked,
                            complete: true,
                            detail: None,
                        }],
                        etag: None,
                        not_modified: false,
                    })
                })
            }
        }

        #[derive(Debug)]
        struct LiveRegistrar {
            inner: FakeRegistrar,
        }
        impl HostdirRegistrar for LiveRegistrar {
            fn enroll(
                &self,
                name: &str,
                path: &str,
                realm: Option<&str>,
                routes: &[String],
            ) -> Result<EnrolledSummary, EnrollError> {
                self.inner.enroll(name, path, realm, routes)
            }
            fn detach(&self, name: &str) -> Result<EnrolledSummary, EnrollError> {
                self.inner.detach(name)
            }
        }
        impl Inventory for LiveRegistrar {
            fn observe<'a>(
                &'a self,
                _query: InventoryQuery,
            ) -> EffectFuture<'a, Result<InventoryPage, ProviderError>> {
                Box::pin(async move {
                    let entries = self.inner.entries.lock().unwrap();
                    let resources = entries
                        .values()
                        .map(|e| Resource {
                            id: ResourceId(format!("hostdir-{}", e.machine)),
                            name: e.machine.clone(),
                            external_id: None,
                            state: MachineState::Running,
                            generation: ResourceGeneration(e.generation),
                            platform: Platform {
                                os: "linux".into(),
                                arch: "amd64".into(),
                            },
                            memory_mib: None,
                            actions: Default::default(),
                            idle_since: None,
                            provenance: None,
                            channel: None,
                            address: None,
                            metadata: BTreeMap::new(),
                        })
                        .collect();
                    Ok(InventoryPage {
                        resources,
                        coverage: vec![PageCoverage {
                            scope: CoverageScope::Inventory,
                            status: CoverageStatus::Checked,
                            complete: true,
                            detail: None,
                        }],
                        etag: None,
                        not_modified: false,
                    })
                })
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let registrar = Arc::new(LiveRegistrar {
            inner: FakeRegistrar::default(),
        });

        let make_inst = |id: &str, kind: &str, alloc: Allocation, inv: Arc<dyn Inventory>| {
            let mut inst = Instance::new(
                InstanceId::new(id).expect("id"),
                &Factory {
                    kind: ProviderKind::new(kind).expect("kind"),
                    schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
                    verbs: Default::default(),
                    class: ProviderClass::EvidenceOnly,
                    constraints: Constraints {
                        architectures: vec!["amd64".into()],
                        isolation: Isolation::Process,
                        persistence: Persistence::Persistent,
                        max_memory_mib: None,
                        allocation: alloc,
                        hosts: Vec::new(),
                        channel: false,
                    },
                    build: Arc::new(|_, _, _| unreachable!()),
                },
            );
            inst.inventory = Some(inv);
            inst
        };

        let mut composer = sw_core::Composer::new();
        composer.instance(make_inst(
            "local",
            "firecracker",
            Allocation::Allocate,
            Arc::new(StaticInv {
                entries: vec![("fc-1".into(), "vm-one".into())],
            }),
        ));
        composer.instance(make_inst(
            "custom-hostdir",
            "hostdir",
            Allocation::Enroll,
            registrar.clone(),
        ));
        let settings = crate::Settings {
            host: "gate".into(),
            idle_timeout: None,
            managed_guests: Default::default(),
            idle_probe: Default::default(),
            programs: Default::default(),
            profiles: Default::default(),
            channels: None,
            terminals: None,
            forwarder: None,
            resizer: None,
            hostdir: Some(registrar),
        };
        crate::register(&mut composer, &settings).expect("register");
        let comp = composer.compose(1).expect("compose");

        // Verify provider identity points at the concrete hostdir instance ID, not "local".
        let enroll_decl = comp
            .registry
            .get(&CapabilityName::new(ENROLL).unwrap())
            .expect("enroll decl");
        assert_eq!(enroll_decl.provider, "custom-hostdir");
        let detach_decl = comp
            .registry
            .get(&CapabilityName::new(DETACH).unwrap())
            .expect("detach decl");
        assert_eq!(detach_decl.provider, "custom-hostdir");

        let yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
        let policy = Policy {
            layers: vec![Layer::parse("test", yaml).expect("policy")],
            ceilings: BTreeMap::new(),
            saved: Saved::new("test", Vec::new()).expect("saved"),
            evaluator: sw_digest::digest(r#"{"evaluator":"test"}"#).expect("digest"),
        };
        let started = driver::open(
            &comp,
            Open {
                path: &dir.path().join("enroll-view.db"),
                policy,
                kernel: KernelConfig::default(),
                ids: Box::new(RngIds::seeded(7)),
                clock: Arc::new(ManualClock::new(
                    "2026-12-26T23:00:00Z".parse().expect("ts"),
                )),
                runtime: tokio::runtime::Handle::current(),
                driver: DriverConfig::default(),
            },
        )
        .expect("open");
        let daemon = started.daemon.clone();
        let me = Principal::Daemon(daemon.info().id);

        let submit = |key: &str, cap: &str, args: Value| {
            let daemon = daemon.clone();
            let me = me.clone();
            let key = key.to_owned();
            let cap = cap.to_owned();
            async move {
                let mut changes = daemon.feed().changes();
                let sub = daemon
                    .submit(Intent {
                        principal: me,
                        delegation: None,
                        parent: None,
                        key: IntentKey::new(&key).expect("key"),
                        capability: CapabilityName::new(&cap).expect("cap"),
                        arguments: args,
                        expires: None,
                        preconditions: Vec::new(),
                        context: ContextId::default(),
                    })
                    .await
                    .expect("submit");
                loop {
                    if let Some(read) = daemon.operation(sub.operation()).await.expect("op")
                        && matches!(read.record.state, OperationState::Settled(_))
                    {
                        return read.record.result.expect("result");
                    }
                    changes.changed().await.expect("changed");
                }
            }
        };

        let view_names = || async {
            let page = daemon
                .view(ViewRequest {
                    view: crate::VIEW.into(),
                    operation: None,
                    budget: Budget {
                        rows: Some(50),
                        bytes: None,
                    },
                    offset: 0,
                    principal: None,
                    delegation: None,
                    arguments: BTreeMap::new(),
                    context: ContextId::default(),
                })
                .await
                .expect("machines view");
            let mut names: Vec<String> = page
                .rows
                .iter()
                .filter_map(|r| {
                    r.pointer("/current/machine")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                })
                .collect();
            names.sort();
            names
        };

        // Seed the `machines` View with the `local` instance's VM row.
        let obs = submit("obs-local", crate::INVENTORY, json!({"instance": "local"})).await;
        assert_eq!(obs.state, TerminalKind::Succeeded);
        assert_eq!(view_names().await, vec!["local/vm-one"]);

        // Enroll updates `machines` immediately without touching `local`.
        let enr = submit(
            "enr-app",
            ENROLL,
            json!({"name": "my-app", "path": dir.path().display().to_string()}),
        )
        .await;
        assert_eq!(enr.state, TerminalKind::Succeeded, "err={:?}", enr.error);
        assert_eq!(
            view_names().await,
            vec!["custom-hostdir/my-app", "local/vm-one"]
        );

        // Detach removes `custom-hostdir/my-app` immediately while leaving `local/vm-one` intact.
        let det = submit("det-app", DETACH, json!({"name": "my-app"})).await;
        assert_eq!(det.state, TerminalKind::Succeeded, "err={:?}", det.error);
        assert_eq!(view_names().await, vec!["local/vm-one"]);

        daemon.stop();
        let _ = started.thread.join();
    }
}
