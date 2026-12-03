//! Composition-root wiring for `sw-family-secrets`: durable `config.toml` binding edits and
//! host command execution with env-only secret injection.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use jiff::SignedDuration;
use sw_compute::{
    Clock, ProcessError, ProcessRequest, ProcessRunner, ResolvedSecret, SecretBindingMeta,
    SecretBytes, SecretKind, SecretReader,
};
use sw_config::{Config, ContextConfig, SecretBindingConfig};
use sw_family_secrets::{
    Family, SecretCommandOutput, SecretCommandRunner, SecretsConfigStore, SecretsRegistry,
};
use sw_kernel::{ContextId, EffectFuture};

const MAX_CAPTURED_BYTES: usize = 256 << 10;

/// Context-aware [`SecretReader`] wrapper that scopes secret resolution by `(ContextId, account)`
/// and resolves named bindings through [`SecretsRegistry`] before falling back to legacy env/store.
#[derive(Debug)]
pub struct ContextScopedSecrets {
    inner: crate::gcp_token::HostSecrets,
    contexts: BTreeMap<String, ContextConfig>,
    bindings: Option<Arc<dyn SecretReader>>,
}

impl ContextScopedSecrets {
    pub fn new(
        inner: crate::gcp_token::HostSecrets,
        contexts: BTreeMap<String, ContextConfig>,
    ) -> Self {
        Self {
            inner,
            contexts,
            bindings: None,
        }
    }

    #[must_use]
    pub fn with_bindings(mut self, bindings: Arc<dyn SecretReader>) -> Self {
        self.bindings = Some(bindings);
        self
    }

    async fn read_for_context(
        &self,
        ctx: Option<ContextId>,
        name: &str,
    ) -> Result<Vec<u8>, ProcessError> {
        let ctx_str = ctx
            .as_ref()
            .filter(|c| !c.is_default())
            .map(ContextId::as_str)
            .unwrap_or("default");
        if let Some(bindings) = &self.bindings {
            if let Some(clean) = name.strip_prefix("binding:") {
                return bindings.secret_in_context(ctx_str, clean).await;
            }
            if bindings.binding_meta(ctx_str, name).is_some() {
                return bindings.secret_in_context(ctx_str, name).await;
            }
        }
        let Some(ctx) = ctx.filter(|c| !c.is_default()) else {
            return self.inner.secret(name).await;
        };
        let cfg = self.contexts.get(ctx.as_str());
        let ns = cfg
            .map(|c| c.effective_accounts_namespace(ctx.as_str()))
            .unwrap_or_else(|| ctx.as_str());
        if let Some((account, field)) = name.split_once('/') {
            let candidate = format!("{ns}/{account}/{field}");
            if let Ok(val) = self.inner.secret(&candidate).await {
                return Ok(val);
            }
        } else if name.bytes().next().is_some_and(|b| b.is_ascii_uppercase()) {
            let encoded = sw_config::encode_namespace_env(ns);
            let mut candidates = vec![format!("SOMEWHERE_CTX__{encoded}__{name}")];
            if !ns.is_empty() && ns.bytes().all(|b| b.is_ascii_alphanumeric()) {
                let upper = ns.to_ascii_uppercase();
                candidates.push(format!("SOMEWHERE_CTX_{upper}_{name}"));
            }
            for candidate in candidates {
                if let Ok(val) = self.inner.secret(&candidate).await {
                    return Ok(val);
                }
            }
        }
        if cfg.is_some_and(|c| c.inherit_host_secrets) {
            return self.inner.secret(name).await;
        }
        Err(ProcessError::Spawn {
            program: name.to_owned(),
            message: format!(
                "no secret {name:?} configured for context {:?} (namespace {ns:?})",
                ctx.as_str()
            ),
        })
    }
}

impl SecretReader for ContextScopedSecrets {
    fn secret<'a>(&'a self, name: &'a str) -> EffectFuture<'a, Result<Vec<u8>, ProcessError>> {
        Box::pin(async move {
            self.read_for_context(crate::contexts::active_broker_context(), name)
                .await
        })
    }

    fn secret_in_context<'a>(
        &'a self,
        context: &'a str,
        name: &'a str,
    ) -> EffectFuture<'a, Result<Vec<u8>, ProcessError>> {
        Box::pin(async move {
            let ctx = context
                .parse::<ContextId>()
                .ok()
                .filter(|c| !c.is_default())
                .or_else(crate::contexts::active_broker_context);
            self.read_for_context(ctx, name).await
        })
    }

    fn resolve_binding<'a>(
        &'a self,
        context: &'a str,
        binding: &'a str,
        expected: Option<SecretKind>,
    ) -> EffectFuture<'a, Result<ResolvedSecret, ProcessError>> {
        Box::pin(async move {
            let ctx = context
                .parse::<ContextId>()
                .ok()
                .filter(|c| !c.is_default())
                .or_else(crate::contexts::active_broker_context);
            let ctx_str = ctx
                .as_ref()
                .filter(|c| !c.is_default())
                .map(ContextId::as_str)
                .unwrap_or("default");
            if let Some(bindings) = &self.bindings {
                let clean = binding.strip_prefix("binding:").unwrap_or(binding);
                if binding.starts_with("binding:")
                    || bindings.binding_meta(ctx_str, clean).is_some()
                {
                    return bindings.resolve_binding(ctx_str, clean, expected).await;
                }
            }
            let bytes = self.read_for_context(ctx, binding).await?;
            let mut resolved = ResolvedSecret::plain(bytes);
            if let Some(kind) = expected {
                resolved.kind = kind;
            }
            Ok(resolved)
        })
    }

    fn binding_meta(&self, context: &str, binding: &str) -> Option<SecretBindingMeta> {
        self.bindings
            .as_ref()
            .and_then(|b| b.binding_meta(context, binding))
    }
}

/// Registers `sw-family-secrets` (capabilities, Views, and reason classes) into `composer` and
/// returns the context-scoped [`SecretReader`] backed by the live [`SecretsRegistry`].
pub fn register_and_scope(
    composer: &mut sw_core::Composer,
    config: &Config,
    paths: &crate::serve::Paths,
    runner: Arc<dyn ProcessRunner>,
    clock: Arc<dyn Clock>,
) -> Result<Arc<dyn SecretReader>, crate::SwdError> {
    let (registry, fam) = family(config, &paths.config, &paths.home, runner.clone(), clock);
    sw_family_secrets::register(composer, fam)
        .map_err(|e| crate::SwdError::Failed(format!("composition: {e}")))?;
    composer.classes(sw_family_secrets::reason::CLASSES);
    let scoped: Arc<dyn SecretReader> = Arc::new(
        ContextScopedSecrets::new(
            crate::access::secrets(config, &paths.home, runner)?,
            config.contexts.clone(),
        )
        .with_bindings(registry),
    );
    Ok(scoped)
}

/// Builds the live [`SecretsRegistry`] and [`Family`] wired to `config_path`, `home`, `runner`,
/// and `clock`.
pub fn family(
    config: &Config,
    config_path: &Path,
    home: &Path,
    runner: Arc<dyn ProcessRunner>,
    clock: Arc<dyn Clock>,
) -> (Arc<SecretsRegistry>, Family) {
    let registry = Arc::new(SecretsRegistry::new(
        config.secrets.clone(),
        &config.contexts,
        home.to_path_buf(),
        runner,
        clock,
    ));
    let fam = Family {
        registry: registry.clone(),
        config_store: Arc::new(HostSecretConfigStore::new(config_path.to_path_buf())),
        command_runner: Arc::new(HostSecretCommandRunner),
    };
    (registry, fam)
}

/// Persists non-secret `[secrets.bindings.<name>]` entries into the host `config.toml`
/// (or YAML config) atomically via [`sw_store::durable::replace`].
#[derive(Debug)]
struct HostSecretConfigStore {
    config_path: PathBuf,
    write_lock: Mutex<()>,
}

impl HostSecretConfigStore {
    fn new(config_path: PathBuf) -> Self {
        Self {
            config_path,
            write_lock: Mutex::new(()),
        }
    }

    fn is_toml(&self) -> bool {
        self.config_path
            .extension()
            .and_then(|e| e.to_str())
            .is_none_or(|ext| ext.eq_ignore_ascii_case("toml"))
    }

    fn mutate_toml<F>(&self, mutate: F) -> Result<bool, String>
    where
        F: FnOnce(&mut toml::Table) -> Result<bool, String>,
    {
        let _guard = self.write_lock.lock().unwrap_or_else(|p| p.into_inner());
        let existing = match std::fs::read_to_string(&self.config_path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(format!("read {}: {e}", self.config_path.display())),
        };
        let mut doc: toml::Table = if existing.trim().is_empty() {
            toml::Table::new()
        } else {
            toml::from_str(&existing)
                .map_err(|e| format!("parse {}: {e}", self.config_path.display()))?
        };
        let changed = mutate(&mut doc)?;
        if !changed {
            return Ok(false);
        }
        let rendered = toml::to_string_pretty(&doc)
            .map_err(|e| format!("serialize {}: {e}", self.config_path.display()))?;
        write_private(&self.config_path, rendered.as_bytes())?;
        Ok(true)
    }

    fn mutate_yaml<F>(&self, mutate: F) -> Result<bool, String>
    where
        F: FnOnce(&mut serde_json::Map<String, serde_json::Value>) -> Result<bool, String>,
    {
        let _guard = self.write_lock.lock().unwrap_or_else(|p| p.into_inner());
        let existing = match std::fs::read_to_string(&self.config_path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(format!("read {}: {e}", self.config_path.display())),
        };
        let mut root: serde_json::Map<String, serde_json::Value> = if existing.trim().is_empty() {
            serde_json::Map::new()
        } else {
            let v: serde_json::Value = serde_saphyr::from_str(&existing)
                .map_err(|e| format!("parse {}: {e}", self.config_path.display()))?;
            v.as_object()
                .cloned()
                .ok_or_else(|| format!("{} is not a mapping", self.config_path.display()))?
        };
        let changed = mutate(&mut root)?;
        if !changed {
            return Ok(false);
        }
        let rendered = serde_saphyr::to_string(&serde_json::Value::Object(root))
            .map_err(|e| format!("serialize {}: {e}", self.config_path.display()))?;
        write_private(&self.config_path, rendered.as_bytes())?;
        Ok(true)
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    sw_store::durable::replace(path, bytes)
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    Ok(())
}

fn toml_table_entry<'a>(
    table: &'a mut toml::Table,
    key: &str,
) -> Result<&'a mut toml::Table, String> {
    let entry = table
        .entry(key.to_owned())
        .or_insert_with(|| toml::Value::Table(toml::Table::new()));
    entry
        .as_table_mut()
        .ok_or_else(|| format!("{key} in host config is not a table"))
}

fn json_obj_entry<'a>(
    map: &'a mut serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<&'a mut serde_json::Map<String, serde_json::Value>, String> {
    let entry = map
        .entry(key.to_owned())
        .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
    entry
        .as_object_mut()
        .ok_or_else(|| format!("{key} in host config is not a mapping"))
}

impl SecretsConfigStore for HostSecretConfigStore {
    fn upsert_binding(
        &self,
        context: Option<&str>,
        name: &str,
        binding: &SecretBindingConfig,
    ) -> Result<(), String> {
        let ctx = context.filter(|c| !c.is_empty() && *c != "default");
        if self.is_toml() {
            let value = toml::Value::try_from(binding)
                .map_err(|e| format!("encode secret binding {name:?}: {e}"))?;
            let _ = self.mutate_toml(|doc| {
                let secrets = match ctx {
                    Some(c) => {
                        let contexts = toml_table_entry(doc, "contexts")?;
                        let ctx_tbl = toml_table_entry(contexts, c)?;
                        toml_table_entry(ctx_tbl, "secrets")?
                    }
                    None => toml_table_entry(doc, "secrets")?,
                };
                let bindings = toml_table_entry(secrets, "bindings")?;
                bindings.insert(name.to_owned(), value);
                Ok(true)
            })?;
        } else {
            let value = serde_json::to_value(binding)
                .map_err(|e| format!("encode secret binding {name:?}: {e}"))?;
            let _ = self.mutate_yaml(|doc| {
                let secrets = match ctx {
                    Some(c) => {
                        let contexts = json_obj_entry(doc, "contexts")?;
                        let ctx_obj = json_obj_entry(contexts, c)?;
                        json_obj_entry(ctx_obj, "secrets")?
                    }
                    None => json_obj_entry(doc, "secrets")?,
                };
                let bindings = json_obj_entry(secrets, "bindings")?;
                bindings.insert(name.to_owned(), value);
                Ok(true)
            })?;
        }
        Ok(())
    }

    fn remove_binding(&self, context: Option<&str>, name: &str) -> Result<bool, String> {
        let ctx = context.filter(|c| !c.is_empty() && *c != "default");
        if self.is_toml() {
            self.mutate_toml(|doc| {
                let secrets = match ctx {
                    Some(c) => doc
                        .get_mut("contexts")
                        .and_then(toml::Value::as_table_mut)
                        .and_then(|t| t.get_mut(c))
                        .and_then(toml::Value::as_table_mut)
                        .and_then(|t| t.get_mut("secrets"))
                        .and_then(toml::Value::as_table_mut),
                    None => doc.get_mut("secrets").and_then(toml::Value::as_table_mut),
                };
                let removed = secrets
                    .and_then(|s| s.get_mut("bindings"))
                    .and_then(toml::Value::as_table_mut)
                    .and_then(|b| b.remove(name))
                    .is_some();
                Ok(removed)
            })
        } else {
            self.mutate_yaml(|doc| {
                let secrets = match ctx {
                    Some(c) => doc
                        .get_mut("contexts")
                        .and_then(serde_json::Value::as_object_mut)
                        .and_then(|t| t.get_mut(c))
                        .and_then(serde_json::Value::as_object_mut)
                        .and_then(|t| t.get_mut("secrets"))
                        .and_then(serde_json::Value::as_object_mut),
                    None => doc
                        .get_mut("secrets")
                        .and_then(serde_json::Value::as_object_mut),
                };
                let removed = secrets
                    .and_then(|s| s.get_mut("bindings"))
                    .and_then(serde_json::Value::as_object_mut)
                    .and_then(|b| b.remove(name))
                    .is_some();
                Ok(removed)
            })
        }
    }
}

/// Runs a host command for `secrets.run.v1` with resolved secrets injected into the child
/// environment only (never argv), under a strict deadline.
#[derive(Debug)]
struct HostSecretCommandRunner;

impl SecretCommandRunner for HostSecretCommandRunner {
    fn run<'a>(
        &'a self,
        argv: &'a [String],
        cwd: Option<&'a str>,
        env: Vec<(String, SecretBytes)>,
        timeout_seconds: u64,
    ) -> EffectFuture<'a, Result<SecretCommandOutput, String>> {
        Box::pin(async move {
            let Some((program, rest)) = argv.split_first() else {
                return Err("argv must not be empty".into());
            };
            let mut env_refs: Vec<(String, &str)> = Vec::with_capacity(env.len());
            for (k, v) in &env {
                let val = v
                    .as_str()
                    .map_err(|_| format!("secret for {k} is not valid UTF-8"))?;
                env_refs.push((k.clone(), val));
            }
            let timeout = SignedDuration::from_secs(i64::try_from(timeout_seconds).unwrap_or(600));
            let request = ProcessRequest {
                program: PathBuf::from(program),
                args: rest.to_vec(),
                stdin: None,
                timeout,
                output_cap: MAX_CAPTURED_BYTES,
            };
            let output = crate::process::run_with_env(request, cwd, &env_refs)
                .await
                .map_err(|e| e.to_string())?;
            Ok(SecretCommandOutput {
                exit_code: output.status,
                stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            })
        })
    }
}
