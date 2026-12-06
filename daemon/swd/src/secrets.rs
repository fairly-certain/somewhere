//! Composition-root wiring for `sw-family-secrets`: context-scoped [`SecretReader`],
//! dedicated `0600` `~/.config/somewhere/secrets.toml` sidecar persistence (never touching
//! hand-edited comments in `config.toml`), legacy `[accounts]` provider auto-synthesis, and
//! process-group command execution with env-only secret injection.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use sw_compute::{
    Clock, ProcessError, ProcessRequest, ProcessRunner, ResolvedSecret, SecretBindingMeta,
    SecretBytes, SecretKind, SecretReader,
};
use sw_config::{
    Config, ContextConfig, SecretBindingConfig, SecretProviderConfig, SecretProviderKind,
    SecretsConfig,
};
use sw_family_secrets::{
    Family, SecretCommandOutput, SecretCommandRunner, SecretsConfigStore, SecretsRegistry,
};
use sw_kernel::{ContextId, EffectFuture};

const MAX_CAPTURED_BYTES: usize = 256 << 10;
/// Daemon-managed non-secret providers and bindings sidecar beside `config.toml`.
pub const SIDECAR_FILE: &str = "secrets.toml";

/// Sidecar document stored at `~/.config/somewhere/secrets.toml` (`0600`).
/// Never contains secret values — only provider configs and binding pointers.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct SecretsSidecar {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    providers: BTreeMap<String, SecretProviderConfig>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    bindings: BTreeMap<String, SecretBindingConfig>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    contexts: BTreeMap<String, SecretsConfig>,
}

fn sidecar_path(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .unwrap_or(Path::new("."))
        .join(SIDECAR_FILE)
}

fn load_sidecar(path: &Path) -> SecretsSidecar {
    let Ok(text) = std::fs::read_to_string(path) else {
        return SecretsSidecar::default();
    };
    if text.trim().is_empty() {
        return SecretsSidecar::default();
    }
    toml::from_str(&text).unwrap_or_default()
}

/// Context-aware [`SecretReader`] wrapper that scopes secret resolution by `(ContextId, account)`
/// and resolves named bindings through [`SecretsRegistry`] before falling back to legacy env/store.
#[derive(Debug)]
pub struct ContextScopedSecrets {
    inner: crate::gcp_token::HostSecrets,
    contexts: BTreeMap<String, ContextConfig>,
    bindings: Option<Arc<dyn SecretReader>>,
    home: Option<PathBuf>,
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
            home: None,
        }
    }

    #[must_use]
    pub fn with_bindings(mut self, bindings: Arc<dyn SecretReader>) -> Self {
        self.bindings = Some(bindings);
        self
    }

    #[must_use]
    pub fn with_home(mut self, home: PathBuf) -> Self {
        self.home = Some(home);
        self
    }

    fn expand_context_dir(&self, raw: &str) -> Result<PathBuf, ProcessError> {
        let trimmed = raw.trim();
        if let Some(rest) = trimmed.strip_prefix("~/") {
            if rest.is_empty() || rest.starts_with('/') {
                return Err(ProcessError::Spawn {
                    program: "gcloud".to_owned(),
                    message: format!(
                        "invalid gcp_config_dir {trimmed:?}: ~/ path must be relative"
                    ),
                });
            }
            let base = self
                .home
                .clone()
                .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
                .ok_or_else(|| ProcessError::Spawn {
                    program: "gcloud".to_owned(),
                    message: format!("cannot expand {trimmed:?}: HOME directory is unset"),
                })?;
            return Ok(base.join(rest));
        }
        Ok(PathBuf::from(trimmed))
    }

    async fn read_gcloud_for_context(
        &self,
        ctx_str: &str,
        cfg: Option<&ContextConfig>,
        name: &str,
    ) -> Option<Result<Vec<u8>, ProcessError>> {
        let integrations = cfg.and_then(|c| c.integrations.as_ref())?;
        let pinned_account = integrations
            .gcp_account
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let raw_dir = integrations
            .gcp_config_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if pinned_account.is_none() && raw_dir.is_none() {
            return None;
        }
        // Fail closed if an isolated config dir is declared on a context without a pinned account
        // and the caller did not specify `gcloud:<account>`.
        if pinned_account.is_none() && name == "gcloud" {
            return Some(Err(ProcessError::Spawn {
                program: "gcloud".to_owned(),
                message: format!(
                    "context {ctx_str:?} sets integrations.gcp_config_dir without integrations.gcp_account (run `sw provider setup gcp --context {ctx_str}`)"
                ),
            }));
        }
        let expanded_dir = match raw_dir {
            Some(dir) => match self.expand_context_dir(dir) {
                Ok(p) => Some(p),
                Err(e) => return Some(Err(e)),
            },
            None => None,
        };
        let options = crate::gcp_token::GcpTokenOptions {
            pinned_account,
            config_dir: expanded_dir.as_deref(),
            context_name: Some(ctx_str),
            reject_ambient_env_token: true,
        };
        Some(crate::gcp_token::fetch_with_options(name, &self.inner.environment, options).await)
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
        if let Some(bindings) = &self.bindings
            && let Some(clean) = name.strip_prefix("binding:")
        {
            return bindings.secret_in_context(ctx_str, clean).await;
        }
        if crate::gcp_token::is_gcloud_account(name) {
            let cfg = self.contexts.get(ctx_str);
            if let Some(res) = self.read_gcloud_for_context(ctx_str, cfg, name).await {
                return res;
            }
        }
        if let Some(bindings) = &self.bindings
            && bindings.binding_meta(ctx_str, name).is_some()
        {
            return bindings.secret_in_context(ctx_str, name).await;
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
        if crate::gcp_token::is_gcloud_account(name) {
            return Err(ProcessError::Spawn {
                program: name.to_owned(),
                message: format!(
                    "no GCP account configured for context {:?} (run `sw provider setup gcp --context {}`)",
                    ctx.as_str(),
                    ctx.as_str()
                ),
            });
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

fn is_legacy_secret_ref(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return false;
    }
    trimmed.contains('/')
        || trimmed == "gcloud"
        || trimmed.starts_with("gcloud:")
        || trimmed
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

fn normalize_secret_context(context: &str) -> (Option<ContextId>, String) {
    let ctx = context
        .parse::<ContextId>()
        .ok()
        .filter(|c| !c.is_default())
        .or_else(crate::contexts::active_broker_context);
    let ctx_str = ctx
        .as_ref()
        .filter(|c| !c.is_default())
        .map(ContextId::as_str)
        .unwrap_or("default")
        .to_owned();
    (ctx, ctx_str)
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
            let (ctx, _) = normalize_secret_context(context);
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
            let (ctx, ctx_str) = normalize_secret_context(context);
            let clean = binding.strip_prefix("binding:").unwrap_or(binding);
            if let Some(bindings) = &self.bindings
                && binding.starts_with("binding:")
            {
                return bindings.resolve_binding(&ctx_str, clean, expected).await;
            }
            // Context-pinned GCP integrations take precedence over unprefixed `gcloud` bindings
            // so a host or context secret named `gcloud` cannot silently shadow the pinned identity.
            if crate::gcp_token::is_gcloud_account(binding) {
                let cfg = self.contexts.get(ctx_str.as_str());
                if let Some(res) = self.read_gcloud_for_context(&ctx_str, cfg, binding).await {
                    let bytes = res?;
                    let mut resolved = ResolvedSecret::plain(bytes);
                    if let Some(kind) = expected {
                        resolved.kind = kind;
                    }
                    return Ok(resolved);
                }
            }
            if let Some(bindings) = &self.bindings {
                if bindings.binding_meta(&ctx_str, clean).is_some() {
                    return bindings.resolve_binding(&ctx_str, clean, expected).await;
                }
                if !is_legacy_secret_ref(binding) {
                    return Err(ProcessError::Io {
                        program: "secrets".into(),
                        message: format!(
                            "secret binding '{clean}' is not configured in context '{ctx_str}'; bind it in Secrets or via `sw secrets bind {clean} --provider <id> --item <item>`"
                        ),
                    });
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
        let (_, ctx_str) = normalize_secret_context(context);
        let clean = binding.strip_prefix("binding:").unwrap_or(binding);
        self.bindings
            .as_ref()
            .and_then(|b| b.binding_meta(&ctx_str, clean))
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
        .with_bindings(registry)
        .with_home(paths.home.clone()),
    );
    Ok(scoped)
}

/// Builds the live [`SecretsRegistry`] and [`Family`] merging `config.toml`, legacy `[accounts]`,
/// and the daemon-managed `secrets.toml` sidecar.
pub fn family(
    config: &Config,
    config_path: &Path,
    home: &Path,
    runner: Arc<dyn ProcessRunner>,
    clock: Arc<dyn Clock>,
) -> (Arc<SecretsRegistry>, Family) {
    let sidecar_file = sidecar_path(config_path);
    let sidecar = load_sidecar(&sidecar_file);

    let mut merged_host = config.secrets.clone();
    for (id, p) in sidecar.providers {
        merged_host.providers.insert(id, p);
    }
    for (name, b) in sidecar.bindings {
        merged_host.bindings.insert(name, b);
    }
    // Auto-synthesize a default provider from legacy `[accounts]` when no explicit providers exist.
    if merged_host.providers.is_empty() && config.accounts.store == "1password" {
        let vault = config.accounts.op_vault.trim();
        merged_host.providers.insert(
            "default-1password".into(),
            SecretProviderConfig {
                kind: SecretProviderKind::OnePassword,
                vault: (!vault.is_empty()).then(|| vault.to_owned()),
                ..SecretProviderConfig::default()
            },
        );
    }

    let mut merged_contexts = config.contexts.clone();
    for (ctx_name, ctx_sec) in sidecar.contexts {
        let entry = merged_contexts.entry(ctx_name).or_default();
        for (id, p) in ctx_sec.providers {
            entry.secrets.providers.insert(id, p);
        }
        for (name, b) in ctx_sec.bindings {
            entry.secrets.bindings.insert(name, b);
        }
    }

    let registry = Arc::new(SecretsRegistry::new(
        merged_host,
        &merged_contexts,
        home.to_path_buf(),
        runner,
        clock,
    ));
    let fam = Family {
        registry: registry.clone(),
        config_store: Arc::new(SidecarSecretStore::new(sidecar_file)),
        command_runner: Arc::new(HostSecretCommandRunner),
    };
    (registry, fam)
}

/// Persists daemon-managed provider and binding edits into `~/.config/somewhere/secrets.toml`
/// (`0600`) via [`sw_store::durable::replace`], keeping `config.toml` and its comments untouched.
#[derive(Debug)]
struct SidecarSecretStore {
    path: PathBuf,
    write_lock: Mutex<()>,
}

impl SidecarSecretStore {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            write_lock: Mutex::new(()),
        }
    }

    fn mutate<F>(&self, f: F) -> Result<bool, String>
    where
        F: FnOnce(&mut SecretsSidecar) -> bool,
    {
        let _guard = self.write_lock.lock().unwrap_or_else(|p| p.into_inner());
        let mut doc = load_sidecar(&self.path);
        if !f(&mut doc) {
            return Ok(false);
        }
        let header =
            "# Managed by swd (secrets.provider.* / secrets.bind.v1); non-secret metadata only.\n";
        let body = toml::to_string_pretty(&doc)
            .map_err(|e| format!("serialize {}: {e}", self.path.display()))?;
        let rendered = format!("{header}{body}");
        write_private(&self.path, rendered.as_bytes())?;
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

impl SecretsConfigStore for SidecarSecretStore {
    fn upsert_provider(
        &self,
        context: Option<&str>,
        id: &str,
        provider: &SecretProviderConfig,
    ) -> Result<(), String> {
        let ctx = context.filter(|c| !c.is_empty() && *c != "default");
        let _ = self.mutate(|doc| {
            match ctx {
                Some(c) => {
                    doc.contexts
                        .entry(c.to_owned())
                        .or_default()
                        .providers
                        .insert(id.to_owned(), provider.clone());
                }
                None => {
                    doc.providers.insert(id.to_owned(), provider.clone());
                }
            }
            true
        })?;
        Ok(())
    }

    fn remove_provider(&self, context: Option<&str>, id: &str) -> Result<bool, String> {
        let ctx = context.filter(|c| !c.is_empty() && *c != "default");
        self.mutate(|doc| match ctx {
            Some(c) => doc
                .contexts
                .get_mut(c)
                .and_then(|s| s.providers.remove(id))
                .is_some(),
            None => doc.providers.remove(id).is_some(),
        })
    }

    fn upsert_binding(
        &self,
        context: Option<&str>,
        name: &str,
        binding: &SecretBindingConfig,
    ) -> Result<(), String> {
        let ctx = context.filter(|c| !c.is_empty() && *c != "default");
        let _ = self.mutate(|doc| {
            match ctx {
                Some(c) => {
                    doc.contexts
                        .entry(c.to_owned())
                        .or_default()
                        .bindings
                        .insert(name.to_owned(), binding.clone());
                }
                None => {
                    doc.bindings.insert(name.to_owned(), binding.clone());
                }
            }
            true
        })?;
        Ok(())
    }

    fn remove_binding(&self, context: Option<&str>, name: &str) -> Result<bool, String> {
        let ctx = context.filter(|c| !c.is_empty() && *c != "default");
        self.mutate(|doc| match ctx {
            Some(c) => doc
                .contexts
                .get_mut(c)
                .and_then(|s| s.bindings.remove(name))
                .is_some(),
            None => doc.bindings.remove(name).is_some(),
        })
    }
}

/// Runs a host command for `secrets.run.v1` with resolved secrets injected into the child
/// environment only (never argv), inside its own process group with a strict deadline.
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
