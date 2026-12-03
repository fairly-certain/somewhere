//! Binding management, zero-leak verification, and redacted command execution verbs:
//! `secrets.bind.v1`, `secrets.unbind.v1`, `secrets.test.v1`, and `secrets.run.v1`.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::json;
use sw_compute::SecretScrubber;
use sw_config::{
    SecretBindingConfig, SecretBindingKind, SecretBindingPolicy, valid_secret_binding_name,
};
use sw_kernel_types::EffectCall;
use sw_kernel_types::describe::CliHint;
use sw_verb::schema::open;
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, IdempotentWrite, NonReplayable, Plain, Ran, RepeatableRead, Verb};

use crate::Family;
use crate::failure::SecretsFailure;
use crate::resolver::BindingRow;

const DEFAULT_RUN_TIMEOUT_SECONDS: u64 = 60;
const MAX_RUN_TIMEOUT_SECONDS: u64 = 600;
const MAX_OUTPUT_CHARS: usize = 32 * 1024;

fn effective_context<'a>(explicit: Option<&'a str>, call: &'a EffectCall<'a>) -> Option<&'a str> {
    if let Some(ctx) = explicit.map(str::trim).filter(|c| !c.is_empty()) {
        return (ctx != "default").then_some(ctx);
    }
    let c = call.context.as_str();
    (!c.is_empty() && c != "default").then_some(c)
}

fn parse_kind(raw: Option<&str>) -> Result<SecretBindingKind, SecretsFailure> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None | Some("secret") => Ok(SecretBindingKind::Secret),
        Some("otp") => Ok(SecretBindingKind::Otp),
        Some("username_password") => Ok(SecretBindingKind::UsernamePassword),
        Some("ssh_key") => Ok(SecretBindingKind::SshKey),
        Some("cert_bundle") => Ok(SecretBindingKind::CertBundle),
        Some(other) => Err(SecretsFailure::InvalidArguments(format!(
            "unknown secret kind {other:?} (use secret, otp, username_password, ssh_key, or cert_bundle)"
        ))),
    }
}

fn parse_policy(raw: Option<&str>) -> Result<SecretBindingPolicy, SecretsFailure> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None | Some("ask") => Ok(SecretBindingPolicy::Ask),
        Some("allow") => Ok(SecretBindingPolicy::Allow),
        Some("deny") => Ok(SecretBindingPolicy::Deny),
        Some(other) => Err(SecretsFailure::InvalidArguments(format!(
            "unknown secret policy {other:?} (use ask, allow, or deny)"
        ))),
    }
}

fn truncate_output(text: String) -> (String, bool) {
    if text.len() <= MAX_OUTPUT_CHARS {
        return (text, false);
    }
    let mut end = MAX_OUTPUT_CHARS;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    (text[..end].to_owned(), true)
}

// ---------------------------------------------------------------------------
// secrets.bind.v1
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct BindArgs {
    pub name: String,
    pub provider: String,
    pub item: String,
    #[serde(default)]
    pub field: Option<String>,
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
    #[serde(default)]
    pub vault: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub policy: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub context: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub struct BindOut {
    pub binding: BindingRow,
    pub bindings: Vec<BindingRow>,
}

pub(crate) struct BindSecret {
    pub(crate) family: Arc<Family>,
}

impl Verb for BindSecret {
    const NAME: &'static str = "secrets.bind.v1";
    type Input = BindArgs;
    type Output = BindOut;
    type Class = IdempotentWrite;
    type Failure = SecretsFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Create or update a named secret binding pointing to a password-manager item (metadata only).",
            "Bind a logical name such as `work-vpn-otp` to a provider item so VPN and agents can reference it safely.",
        )
        .prerequisite("the referenced secret provider exists in secrets_providers", None)
        .arguments(&[
            ("name", "Logical binding name (lowercase letters, digits, '-', '_', '.')."),
            ("provider", "Configured secret provider ID."),
            ("item", "Password-manager item title or ID."),
            ("field", "Optional item field label."),
            ("fields", "Optional logical-key to item-field map."),
            ("vault", "Optional vault override."),
            ("kind", "Binding kind: secret, otp, username_password, ssh_key, or cert_bundle."),
            ("policy", "Approval policy: ask (default), allow, or deny."),
            ("tags", "Optional non-secret tags."),
            ("context", "Optional Context override."),
        ])
        .example(json!({
            "name": "work-vpn-otp",
            "provider": "work-op",
            "item": "Corp OpenVPN",
            "kind": "otp",
            "policy": "ask"
        }))
        .cli(CliHint {
            path: Some(vec!["secrets".into(), "bind".into()]),
            positional: vec!["name".into()],
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        args: BindArgs,
        call: EffectCall<'_>,
    ) -> Result<Ran<BindOut>, SecretsFailure> {
        let name = args.name.trim().to_owned();
        if !valid_secret_binding_name(&name) {
            return Err(SecretsFailure::InvalidArguments(format!(
                "invalid binding name {name:?} (use 1-64 lowercase letters, digits, '-', '_' or '.')"
            )));
        }
        let provider = args.provider.trim().to_owned();
        let item = args.item.trim().to_owned();
        if item.is_empty() {
            return Err(SecretsFailure::InvalidArguments(
                "item must not be empty".into(),
            ));
        }
        let ctx = effective_context(args.context.as_deref(), &call);
        if !self.family.registry.has_provider(ctx, &provider) {
            return Err(SecretsFailure::InvalidArguments(format!(
                "unknown secret provider {provider:?}; configure [secrets.providers.{provider}] in config.toml first"
            )));
        }
        let binding_cfg = SecretBindingConfig {
            provider: provider.clone(),
            item: item.clone(),
            field: args
                .field
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            fields: args.fields,
            vault: args
                .vault
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            kind: parse_kind(args.kind.as_deref())?,
            policy: parse_policy(args.policy.as_deref())?,
            tags: args.tags,
        };
        self.family
            .config_store
            .upsert_binding(ctx, &name, &binding_cfg)
            .map_err(SecretsFailure::Config)?;
        self.family
            .registry
            .apply_upsert(ctx, name.clone(), binding_cfg.clone());
        let bindings = self.family.registry.list_bindings(ctx);
        let row = BindingRow {
            id: match ctx {
                Some(c) => format!("{c}/{name}"),
                None => name.clone(),
            },
            name: name.clone(),
            provider,
            item,
            field: binding_cfg.field,
            kind: binding_cfg.kind.as_str().to_owned(),
            policy: binding_cfg.policy.as_str().to_owned(),
            context: ctx.map(str::to_owned),
            tags: binding_cfg.tags,
        };
        let summary = format!(
            "Bound secret {:?} ({}, policy {}).",
            row.name, row.kind, row.policy
        );
        let native = json!({ "name": row.name, "kind": row.kind, "policy": row.policy });
        Ok(Ran::new(
            BindOut {
                binding: row,
                bindings,
            },
            native,
            summary,
        ))
    }
}

// ---------------------------------------------------------------------------
// secrets.unbind.v1
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct UnbindArgs {
    pub name: String,
    #[serde(default)]
    pub context: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub struct UnbindOut {
    pub name: String,
    pub removed: bool,
    pub bindings: Vec<BindingRow>,
}

pub(crate) struct UnbindSecret {
    pub(crate) family: Arc<Family>,
}

impl Verb for UnbindSecret {
    const NAME: &'static str = "secrets.unbind.v1";
    type Input = UnbindArgs;
    type Output = UnbindOut;
    type Class = IdempotentWrite;
    type Failure = SecretsFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Remove a named secret binding from host configuration without modifying the password manager.",
            "Remove an obsolete secret binding name from Somewhere.",
        )
        .prerequisite("none; idempotent when the binding is already absent", None)
        .arguments(&[
            ("name", "Logical binding name to remove."),
            ("context", "Optional Context override."),
        ])
        .example(json!({ "name": "work-vpn-otp" }))
        .cli(CliHint {
            path: Some(vec!["secrets".into(), "unbind".into()]),
            positional: vec!["name".into()],
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        args: UnbindArgs,
        call: EffectCall<'_>,
    ) -> Result<Ran<UnbindOut>, SecretsFailure> {
        let name = args.name.trim().to_owned();
        if !valid_secret_binding_name(&name) {
            return Err(SecretsFailure::InvalidArguments(format!(
                "invalid binding name {name:?}"
            )));
        }
        let ctx = effective_context(args.context.as_deref(), &call);
        let removed_disk = self
            .family
            .config_store
            .remove_binding(ctx, &name)
            .map_err(SecretsFailure::Config)?;
        let removed_mem = self.family.registry.apply_remove(ctx, &name);
        let removed = removed_disk || removed_mem;
        let bindings = self.family.registry.list_bindings(ctx);
        let summary = if removed {
            format!("Removed secret binding {name:?}.")
        } else {
            format!("Secret binding {name:?} was already absent.")
        };
        let native = json!({ "name": name, "removed": removed });
        Ok(Ran::new(
            UnbindOut {
                name,
                removed,
                bindings,
            },
            native,
            summary,
        ))
    }
}

// ---------------------------------------------------------------------------
// secrets.test.v1
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct TestArgs {
    pub name: String,
    #[serde(default)]
    pub context: Option<String>,
}

/// Non-secret verification result for `secrets.test.v1` — never carries resolved bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub struct TestSecretOut {
    pub name: String,
    pub ok: bool,
    pub kind: String,
    pub non_empty: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has_username: Option<bool>,
}

pub(crate) struct TestSecret {
    pub(crate) family: Arc<Family>,
}

impl Verb for TestSecret {
    const NAME: &'static str = "secrets.test.v1";
    type Input = TestArgs;
    type Output = TestSecretOut;
    type Class = RepeatableRead;
    type Failure = SecretsFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Verify that a named secret binding resolves inside swd without returning its value.",
            "Confirm a binding (such as an OTP or token) is unlocked and reachable without exposing bytes.",
        )
        .prerequisite("the binding exists in secrets_bindings and its provider is ready", None)
        .arguments(&[
            ("name", "Logical binding name to verify."),
            ("context", "Optional Context override."),
        ])
        .example(json!({ "name": "work-vpn-otp" }))
        .cli(CliHint {
            path: Some(vec!["secrets".into(), "test".into()]),
            positional: vec!["name".into()],
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        args: TestArgs,
        call: EffectCall<'_>,
    ) -> Result<Ran<TestSecretOut>, SecretsFailure> {
        let name = args.name.trim().to_owned();
        if !valid_secret_binding_name(&name) {
            return Err(SecretsFailure::InvalidArguments(format!(
                "invalid binding name {name:?}"
            )));
        }
        let ctx = effective_context(args.context.as_deref(), &call).unwrap_or("default");
        let resolved = self.family.registry.resolve_named(ctx, &name, None).await?;
        let non_empty = !resolved.bytes.is_empty();
        let out = TestSecretOut {
            name: name.clone(),
            ok: non_empty,
            kind: resolved.kind.as_str().to_owned(),
            non_empty,
            ttl_seconds: resolved.ttl_seconds,
            has_username: resolved.username.as_ref().map(|u| !u.is_empty()),
        };
        let summary = match out.ttl_seconds {
            Some(ttl) => format!(
                "Secret binding {name:?} resolved ({}, ttl {ttl}s).",
                out.kind
            ),
            None => format!("Secret binding {name:?} resolved ({}).", out.kind),
        };
        let native = json!({
            "name": out.name,
            "ok": out.ok,
            "kind": out.kind,
            "ttl_seconds": out.ttl_seconds,
        });
        Ok(Ran::new(out, native, summary))
    }
}

// ---------------------------------------------------------------------------
// secrets.run.v1
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct RunArgs {
    /// Command and positional arguments (no shell interpolation).
    pub argv: Vec<String>,
    /// Map of target environment variable name -> named secret binding (`{ "DB_PASS": "staging-db" }`).
    pub secrets: BTreeMap<String, String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub timeout_seconds: Option<u64>,
    #[serde(default)]
    pub context: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub struct RunSecretOut {
    pub ok: bool,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncated: Option<bool>,
    pub bindings_used: Vec<String>,
}

pub(crate) struct RunWithSecrets {
    pub(crate) family: Arc<Family>,
}

fn valid_env_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

impl Verb for RunWithSecrets {
    const NAME: &'static str = "secrets.run.v1";
    type Input = RunArgs;
    type Output = RunSecretOut;
    type Class = NonReplayable;
    type Failure = SecretsFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Run a host command with named secret bindings injected into env and scrubbed from output.",
            "Execute a command needing a secret or OTP without exposing raw secret values to the agent.",
        )
        .prerequisite("referenced bindings exist in secrets_bindings and their providers are ready", None)
        .arguments(&[
            ("argv", "Command and positional arguments (no shell interpolation)."),
            ("secrets", "Map of environment variable name to secret binding name."),
            ("cwd", "Optional working directory."),
            ("timeout_seconds", "Optional command timeout in seconds (1–600)."),
            ("context", "Optional Context override."),
        ])
        .example(json!({
            "argv": ["psql", "-c", "select 1"],
            "secrets": { "PGPASSWORD": "staging-db" }
        }))
        .cli(CliHint {
            path: Some(vec!["secrets".into(), "run".into()]),
            positional: Vec::new(),
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        args: RunArgs,
        call: EffectCall<'_>,
    ) -> Result<Ran<RunSecretOut>, SecretsFailure> {
        if args.argv.is_empty() || args.argv[0].trim().is_empty() {
            return Err(SecretsFailure::InvalidArguments(
                "argv must contain a non-empty command".into(),
            ));
        }
        if args.secrets.is_empty() {
            return Err(SecretsFailure::InvalidArguments(
                "secrets must name at least one ENV_VAR -> binding mapping".into(),
            ));
        }
        let ctx = effective_context(args.context.as_deref(), &call).unwrap_or("default");
        let mut env_pairs = Vec::with_capacity(args.secrets.len());
        let mut scrubber = SecretScrubber::new();
        let mut bindings_used = Vec::with_capacity(args.secrets.len());
        for (env_name, binding_name) in &args.secrets {
            if !valid_env_name(env_name) {
                return Err(SecretsFailure::InvalidArguments(format!(
                    "invalid environment variable name {env_name:?}"
                )));
            }
            let clean_binding = binding_name.trim();
            if !valid_secret_binding_name(clean_binding) {
                return Err(SecretsFailure::InvalidArguments(format!(
                    "invalid binding name {binding_name:?}"
                )));
            }
            let resolved = self
                .family
                .registry
                .resolve_named(ctx, clean_binding, None)
                .await?;
            scrubber.add_secret(&resolved.bytes);
            env_pairs.push((env_name.clone(), resolved.bytes));
            if !bindings_used.iter().any(|b| b == clean_binding) {
                bindings_used.push(clean_binding.to_owned());
            }
        }
        let timeout = args
            .timeout_seconds
            .unwrap_or(DEFAULT_RUN_TIMEOUT_SECONDS)
            .clamp(1, MAX_RUN_TIMEOUT_SECONDS);
        let output = self
            .family
            .command_runner
            .run(&args.argv, args.cwd.as_deref(), env_pairs, timeout)
            .await
            .map_err(SecretsFailure::Run)?;
        let (stdout, out_trunc) = truncate_output(scrubber.scrub(&output.stdout));
        let (stderr, err_trunc) = truncate_output(scrubber.scrub(&output.stderr));
        let ok = output.exit_code == 0;
        let truncated = (out_trunc || err_trunc).then_some(true);
        let summary = format!(
            "Command {:?} exited {} (with {} secret binding(s), output scrubbed).",
            args.argv[0],
            output.exit_code,
            bindings_used.len()
        );
        let native = json!({
            "ok": ok,
            "exit_code": output.exit_code,
            "bindings_used": bindings_used,
        });
        Ok(Ran::new(
            RunSecretOut {
                ok,
                exit_code: output.exit_code,
                stdout,
                stderr,
                truncated,
                bindings_used,
            },
            native,
            summary,
        ))
    }
}
