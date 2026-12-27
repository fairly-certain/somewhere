//! Shared `sw-provider-hostdir` registry adapter backing `machine.enroll.v1` and
//! `machine.detach.v1` in `swd`.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::json;
use sw_compute::{
    Deps, Factory, Instance, InstanceConfig, InstanceId, InstanceRegistry, ProviderError,
    ProviderKind,
};
use sw_family_machines::{EnrollError, EnrolledSummary, HostdirRegistrar};
use sw_provider_hostdir::{EnrolledEntry, HostdirRegistry};

/// `swd`'s concrete [`HostdirRegistrar`] backed by the shared [`HostdirRegistry`].
#[derive(Debug, Clone)]
pub(crate) struct SwdHostdirRegistrar {
    registry: HostdirRegistry,
    web_proxy: Arc<std::sync::OnceLock<Arc<crate::web_proxy::WebProxy>>>,
}

impl SwdHostdirRegistrar {
    pub(crate) fn new(registry: HostdirRegistry) -> Self {
        Self {
            registry,
            web_proxy: Arc::new(std::sync::OnceLock::new()),
        }
    }

    pub(crate) fn attach_web_proxy(&self, proxy: Arc<crate::web_proxy::WebProxy>) {
        let _ = self.web_proxy.set(proxy);
    }

    fn invalidate_proxy(&self) {
        if let Some(proxy) = self.web_proxy.get() {
            proxy.invalidate_listing();
        }
    }

    fn summary(&self, entry: EnrolledEntry) -> EnrolledSummary {
        let routes_file = entry
            .routes_file
            .or_else(|| self.registry.routes_file(&entry.name))
            .map(|p| p.display().to_string());
        EnrolledSummary {
            machine: entry.name,
            root: entry.canonical_root.display().to_string(),
            generation: entry.generation,
            isolation: "network_only".to_owned(),
            mode: "enrolled".to_owned(),
            realm: entry.realm,
            routes_file,
        }
    }
}

fn map_reason(error: &ProviderError) -> &'static str {
    let reason = error.reason();
    if reason == sw_compute::reason::SW_PROVIDER_TARGET_ABSENT {
        return "SW_MACHINE_NOT_FOUND";
    }
    if reason == sw_compute::reason::SW_PROVIDER_CONFIGURATION {
        if matches!(
            error,
            ProviderError::Refused(r) if r.message.contains("invalid hostdir name")
        ) {
            return "SW_MACHINE_NAME_INVALID";
        }
        return "SW_PROVIDER_CONFIGURATION";
    }
    if reason == sw_compute::reason::SW_PROVIDER_ACTION_UNSUPPORTED {
        return "SW_PROVIDER_ACTION_UNSUPPORTED";
    }
    if reason == sw_compute::reason::SW_PROVIDER_READ_FAILED {
        return "SW_PROVIDER_READ_FAILED";
    }
    if reason == sw_compute::reason::SW_PROVIDER_TIMEOUT {
        return "SW_PROVIDER_TIMEOUT";
    }
    if reason == sw_kernel::reason::SW_OUTCOME_UNKNOWN {
        return "SW_OUTCOME_UNKNOWN";
    }
    "SW_PROVIDER_FAILED"
}

fn map_error(error: ProviderError) -> EnrollError {
    EnrollError::new(map_reason(&error), error.to_string())
}

impl HostdirRegistrar for SwdHostdirRegistrar {
    fn enroll(
        &self,
        name: &str,
        path: &str,
        realm: Option<&str>,
        routes: &[String],
    ) -> Result<EnrolledSummary, EnrollError> {
        let entry = self
            .registry
            .enroll(name, Path::new(path), realm.map(str::to_owned), routes)
            .map_err(map_error)?;
        self.invalidate_proxy();
        Ok(self.summary(entry))
    }

    fn detach(&self, name: &str) -> Result<EnrolledSummary, EnrollError> {
        let entry = self.registry.detach(name).map_err(map_error)?;
        self.invalidate_proxy();
        Ok(self.summary(entry))
    }
}

fn expand_home(raw: &str, home: &Path) -> PathBuf {
    if raw == "~" {
        return home.to_path_buf();
    }
    if let Some(rest) = raw.strip_prefix("~/") {
        return home.join(rest);
    }
    PathBuf::from(raw)
}

/// Validates configured `hostdir` instances and resolves the shared registry state directory.
/// - At most one `hostdir` kind instance may be configured.
/// - If none is configured, no other instance may claim the reserved ID `"hostdir"`.
/// - When one is configured with a non-empty `configuration.state_dir` string, that path is
///   honoured (expanding leading `~/` against `home`).
pub(crate) fn resolve_state_dir(
    instances: &[sw_config::InstanceSpec],
    state_dir: &Path,
    home: &Path,
) -> Result<PathBuf, String> {
    let configured: Vec<&sw_config::InstanceSpec> = instances
        .iter()
        .filter(|spec| spec.kind == sw_provider_hostdir::KIND)
        .collect();
    if configured.len() > 1 {
        let ids: Vec<&str> = configured.iter().map(|s| s.id.as_str()).collect();
        return Err(format!(
            "at most one hostdir provider instance may be configured; found {}: {}",
            configured.len(),
            ids.join(", ")
        ));
    }
    if let Some(spec) = configured.first() {
        if let Some(raw) = spec
            .configuration
            .get("state_dir")
            .and_then(serde_json::Value::as_str)
        {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Ok(expand_home(trimmed, home));
            }
        }
        return Ok(state_dir.join("hostdir"));
    }
    if let Some(conflict) = instances.iter().find(|s| s.id == "hostdir") {
        return Err(format!(
            "instance id 'hostdir' is reserved for the built-in hostdir provider, but config declares id='hostdir' with kind='{}'",
            conflict.kind
        ));
    }
    Ok(state_dir.join("hostdir"))
}

/// Builds a `hostdir` [`Factory`] and [`SwdHostdirRegistrar`] sharing one durable
/// [`HostdirRegistry`] backed by `state_dir`.
pub(crate) fn hostdir_factory_and_registrar(
    state_dir: PathBuf,
) -> Result<(Factory, Arc<SwdHostdirRegistrar>), String> {
    let registry = sw_provider_hostdir::shared_registry(state_dir).map_err(|e| e.to_string())?;
    let factory =
        sw_provider_hostdir::factory_with_registry(registry.clone()).map_err(|e| e.to_string())?;
    let registrar = Arc::new(SwdHostdirRegistrar::new(registry));
    Ok((factory, registrar))
}

/// Registers the three shipped provider factories (binding `hostdir` to the shared durable
/// registry resolved from `config.instances` or `paths.state/hostdir`) and returns the
/// matching [`SwdHostdirRegistrar`].
pub(crate) fn register_shipped(
    registry: &mut InstanceRegistry,
    extras: &dyn super::Extras,
    added: &[Factory],
    config: &super::Config,
    paths: &super::Paths,
) -> Result<Arc<SwdHostdirRegistrar>, String> {
    register_shipped_for(
        registry,
        extras,
        added,
        &config.instances,
        &paths.state,
        &paths.home,
    )
}

pub(crate) fn register_shipped_for(
    registry: &mut InstanceRegistry,
    extras: &dyn super::Extras,
    added: &[Factory],
    config_instances: &[sw_config::InstanceSpec],
    state_dir: &Path,
    home: &Path,
) -> Result<Arc<SwdHostdirRegistrar>, String> {
    let replaced = |kind: &str| added.iter().any(|a| a.kind.as_str() == kind);
    let hostdir_state = resolve_state_dir(config_instances, state_dir, home)?;
    let (hostdir_factory, registrar) = hostdir_factory_and_registrar(hostdir_state)?;
    let shipped = [
        crate::machine_host::firecracker_factory().map_err(|e| e.to_string())?,
        sw_provider_apple::factory().map_err(|e| e.to_string())?,
        hostdir_factory,
    ];
    for f in shipped.into_iter().filter(|f| !replaced(f.kind.as_str())) {
        registry
            .register(extras.factory(f, None))
            .map_err(|e| e.to_string())?;
    }
    Ok(registrar)
}

/// Ensures one default `hostdir` instance is configured against the shared registry whenever
/// the user's configuration did not explicitly declare one, so `sw machine enroll` immediately
/// shows up in `machines` inventory without editing `config.yaml`.
pub(crate) fn ensure_default_instance(
    registry: &mut InstanceRegistry,
    deps: &Deps,
    instances: &mut Vec<Instance>,
) -> Result<(), String> {
    if instances
        .iter()
        .any(|i| i.kind.as_str() == sw_provider_hostdir::KIND)
    {
        return Ok(());
    }
    if let Some(conflict) = instances.iter().find(|i| i.id.as_str() == "hostdir") {
        return Err(format!(
            "instance id 'hostdir' is reserved for the built-in hostdir provider, but found kind='{}'",
            conflict.kind
        ));
    }
    if !registry
        .factories()
        .any(|f| f.kind.as_str() == sw_provider_hostdir::KIND)
    {
        return Ok(());
    }
    let built = InstanceConfig {
        id: InstanceId::new("hostdir").map_err(|e| e.to_string())?,
        kind: ProviderKind::new(sw_provider_hostdir::KIND).map_err(|e| e.to_string())?,
        configuration: json!({}),
    };
    let instance = registry
        .configure(&built, deps)
        .map_err(|e| e.to_string())?
        .clone();
    instances.push(instance);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sw_compute::{InventoryQuery, SystemClock};

    #[tokio::test]
    async fn enroll_and_detach_share_registry_with_factory_and_preserve_files() {
        let state = tempfile::tempdir().expect("state dir");
        let repo = tempfile::tempdir().expect("repo dir");
        let marker = repo.path().join("README.md");
        std::fs::write(&marker, b"keep me").expect("write marker");

        let (factory, registrar) =
            hostdir_factory_and_registrar(state.path().join("hostdir")).expect("factory");
        let mut reg = InstanceRegistry::new();
        reg.register(factory).expect("register factory");
        let deps = Deps {
            clock: Arc::new(SystemClock),
            process: None,
            http: None,
            secrets: None,
        };
        let mut instances = Vec::new();
        ensure_default_instance(&mut reg, &deps, &mut instances).expect("default instance");
        assert_eq!(instances.len(), 1);
        let inventory = instances[0].inventory.clone().expect("inventory");

        let enrolled = registrar
            .enroll(
                "my-app",
                &repo.path().display().to_string(),
                Some("local"),
                &["web 8080".to_owned()],
            )
            .expect("enroll");
        assert_eq!(enrolled.machine, "my-app");
        assert_eq!(enrolled.generation, 1);
        assert_eq!(enrolled.isolation, "network_only");
        assert_eq!(enrolled.mode, "enrolled");
        assert_eq!(enrolled.realm.as_deref(), Some("local"));
        assert!(enrolled.routes_file.is_some());

        let page = inventory
            .observe(InventoryQuery::default())
            .await
            .expect("observe");
        assert_eq!(page.resources.len(), 1);
        assert_eq!(page.resources[0].name, "my-app");

        let removed = registrar.detach("my-app").expect("detach");
        assert_eq!(removed.machine, "my-app");
        assert!(marker.exists(), "detach must never delete enrolled files");

        let page_after = inventory
            .observe(InventoryQuery::default())
            .await
            .expect("observe after detach");
        assert!(page_after.resources.is_empty());

        let absent = registrar.detach("my-app").expect_err("absent detach");
        assert_eq!(absent.reason, "SW_MACHINE_NOT_FOUND");
    }

    #[test]
    fn maps_invalid_name_to_sw_machine_name_invalid() {
        let state = tempfile::tempdir().expect("state dir");
        let repo = tempfile::tempdir().expect("repo dir");
        let (_, registrar) =
            hostdir_factory_and_registrar(state.path().join("hostdir")).expect("factory");
        let err = registrar
            .enroll("BAD_NAME!", &repo.path().display().to_string(), None, &[])
            .expect_err("invalid name refused");
        assert_eq!(err.reason, "SW_MACHINE_NAME_INVALID");
    }

    #[test]
    fn resolve_state_dir_honours_explicit_state_dir_and_rejects_conflicts() {
        use sw_config::InstanceSpec;

        let state = tempfile::tempdir().expect("state dir");
        let home = tempfile::tempdir().expect("home dir");
        let custom = state.path().join("custom-hostdir");

        // Default when no hostdir instance is declared.
        assert_eq!(
            resolve_state_dir(&[], state.path(), home.path()).expect("default"),
            state.path().join("hostdir")
        );

        // Explicit hostdir instance with custom absolute state_dir.
        let spec_custom = InstanceSpec {
            id: "my-dirs".into(),
            kind: sw_provider_hostdir::KIND.into(),
            configuration: json!({"state_dir": custom.display().to_string()}),
            placement: Default::default(),
        };
        assert_eq!(
            resolve_state_dir(
                std::slice::from_ref(&spec_custom),
                state.path(),
                home.path()
            )
            .expect("custom state_dir"),
            custom
        );

        // Explicit hostdir instance with ~/ state_dir expands against home.
        let spec_tilde = InstanceSpec {
            id: "my-dirs".into(),
            kind: sw_provider_hostdir::KIND.into(),
            configuration: json!({"state_dir": "~/hd-state"}),
            placement: Default::default(),
        };
        assert_eq!(
            resolve_state_dir(&[spec_tilde], state.path(), home.path()).expect("tilde state_dir"),
            home.path().join("hd-state")
        );

        // Two configured hostdir instances are rejected.
        let spec_second = InstanceSpec {
            id: "other-dirs".into(),
            kind: sw_provider_hostdir::KIND.into(),
            configuration: json!({}),
            placement: Default::default(),
        };
        let err = resolve_state_dir(&[spec_custom, spec_second], state.path(), home.path())
            .expect_err("multiple hostdir instances rejected");
        assert!(err.contains("at most one hostdir"), "unexpected: {err}");

        // Non-hostdir instance claiming reserved ID "hostdir" is rejected.
        let spec_conflict = InstanceSpec {
            id: "hostdir".into(),
            kind: "firecracker".into(),
            configuration: json!({}),
            placement: Default::default(),
        };
        let err = resolve_state_dir(&[spec_conflict], state.path(), home.path())
            .expect_err("reserved id conflict rejected");
        assert!(err.contains("reserved"), "unexpected: {err}");
    }

    #[tokio::test]
    async fn register_shipped_uses_configured_custom_state_dir() {
        use sw_config::InstanceSpec;

        let state = tempfile::tempdir().expect("state dir");
        let home = tempfile::tempdir().expect("home dir");
        let repo = tempfile::tempdir().expect("repo dir");
        let custom_state = state.path().join("explicit-hd");

        let specs = vec![InstanceSpec {
            id: "dirs".into(),
            kind: sw_provider_hostdir::KIND.into(),
            configuration: json!({"state_dir": custom_state.display().to_string()}),
            placement: Default::default(),
        }];
        let mut reg = InstanceRegistry::new();
        let registrar = register_shipped_for(
            &mut reg,
            &super::super::Shipped,
            &[],
            &specs,
            state.path(),
            home.path(),
        )
        .expect("register_shipped_for");
        let deps = Deps {
            clock: Arc::new(SystemClock),
            process: None,
            http: None,
            secrets: None,
        };
        let built = InstanceConfig {
            id: InstanceId::new("dirs").expect("id"),
            kind: ProviderKind::new(sw_provider_hostdir::KIND).expect("kind"),
            configuration: specs[0].configuration.clone(),
        };
        let inst = reg.configure(&built, &deps).expect("configure").clone();
        registrar
            .enroll("proj", &repo.path().display().to_string(), None, &[])
            .expect("enroll");
        assert!(
            custom_state.join("enrolments.json").exists(),
            "enrolments.json must live under configured state_dir"
        );
        assert!(
            !state.path().join("hostdir").exists(),
            "default state_dir/hostdir must not be used when explicit state_dir is configured"
        );
        let page = inst
            .inventory
            .expect("inv")
            .observe(InventoryQuery::default())
            .await
            .expect("observe");
        assert_eq!(page.resources.len(), 1);
        assert_eq!(page.resources[0].name, "proj");
    }
}
