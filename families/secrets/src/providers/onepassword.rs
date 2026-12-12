//! 1Password CLI (`op`) secret provider adapter supporting arbitrary item/field lookups,
//! TOTP (`--otp`), desktop biometric integration, and `OP_SERVICE_ACCOUNT_TOKEN`.

use std::sync::Arc;

use serde::Deserialize;
use sw_compute::{Clock, ProcessError, ProcessOutput, ProcessRunner, ResolvedSecret, SecretBytes};
use sw_config::{SecretBindingConfig, SecretBindingKind, SecretProviderConfig};
use sw_kernel_types::EffectFuture;

use super::{classify_process_err, first_stderr_line, req, req_list, totp_ttl};
use crate::failure::SecretError;
use crate::provider::{
    ProviderCaps, ProviderHealth, ProviderState, SecretItemMeta, SecretProvider, compute_kind,
};

#[derive(Debug)]
pub(crate) struct OnePasswordProvider {
    id: String,
    config: SecretProviderConfig,
    runner: Arc<dyn ProcessRunner>,
    clock: Arc<dyn Clock>,
}

// The CLI selects its identity from the daemon environment. A desktop sign-in
// must never make an incomplete service-account setup appear to work.
fn auth_problem(mode: Option<&str>, token: bool, connect: bool) -> Option<&'static str> {
    match mode {
        Some("service-account" | "desktop-biometric") if connect => Some(
            "Remove OP_CONNECT_HOST and OP_CONNECT_TOKEN from swd before using this sign-in method.",
        ),
        Some("service-account") if !token => {
            Some("Set OP_SERVICE_ACCOUNT_TOKEN in the swd environment for unattended access.")
        }
        Some("desktop-biometric") if token => {
            Some("Remove OP_SERVICE_ACCOUNT_TOKEN from swd to use local approval.")
        }
        _ => None,
    }
}

impl OnePasswordProvider {
    pub(crate) fn new(
        id: String,
        config: SecretProviderConfig,
        runner: Arc<dyn ProcessRunner>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            id,
            config,
            runner,
            clock,
        }
    }

    fn check_auth(&self) -> Result<(), SecretError> {
        let present = |name| std::env::var_os(name).is_some_and(|v| !v.is_empty());
        let message = auth_problem(
            self.config.auth_mode.as_deref(),
            present("OP_SERVICE_ACCOUNT_TOKEN"),
            present("OP_CONNECT_HOST") || present("OP_CONNECT_TOKEN"),
        );
        match message {
            None => Ok(()),
            Some(message) => Err(SecretError::ProviderUnavailable {
                provider: self.id.clone(),
                message: message.to_owned(),
            }),
        }
    }

    fn effective_vault<'a>(&'a self, binding: &'a SecretBindingConfig) -> Option<&'a str> {
        binding
            .vault
            .as_deref()
            .or(self.config.vault.as_deref())
            .map(str::trim)
            .filter(|v| !v.is_empty())
    }
}

#[derive(Deserialize)]
struct OpItem {
    #[serde(default)]
    fields: Vec<OpField>,
}

#[derive(Deserialize)]
struct OpField {
    #[serde(default)]
    id: String,
    #[serde(default)]
    label: String,
    #[serde(default)]
    purpose: String,
    #[serde(default)]
    value: Option<String>,
}

#[derive(Deserialize)]
struct OpAccount {
    #[serde(default)]
    url: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    user_uuid: String,
    #[serde(default)]
    account_uuid: String,
    #[serde(default)]
    shorthand: String,
}

impl OpAccount {
    fn matches_filter(&self, filter: &str) -> bool {
        let wanted = filter.trim();
        if wanted.is_empty() {
            return true;
        }
        let url_shorthand = self
            .url
            .strip_prefix("https://")
            .unwrap_or(&self.url)
            .split('.')
            .next()
            .unwrap_or("");
        self.url.eq_ignore_ascii_case(wanted)
            || self.account_uuid.eq_ignore_ascii_case(wanted)
            || self.user_uuid.eq_ignore_ascii_case(wanted)
            || (!self.shorthand.is_empty() && self.shorthand.eq_ignore_ascii_case(wanted))
            || (!url_shorthand.is_empty() && url_shorthand.eq_ignore_ascii_case(wanted))
    }

    fn display_hint(&self) -> String {
        if !self.shorthand.is_empty() {
            self.shorthand.clone()
        } else if !self.url.is_empty() {
            self.url.clone()
        } else if !self.email.is_empty() {
            self.email.clone()
        } else {
            self.account_uuid.clone()
        }
    }
}

fn classify_op_stderr(
    raw_msg: String,
    configured_account: Option<&str>,
) -> (ProviderState, Option<String>, Option<String>) {
    let lower = raw_msg.to_ascii_lowercase();
    if lower.contains("no accounts configured")
        || lower.contains("not signed in")
        || lower.contains("sign in")
    {
        (
            ProviderState::Unauthenticated,
            Some("1Password CLI has no active account connection yet.".into()),
            Some(
                "Open 1Password → Settings → Developer → enable \"Integrate with 1Password CLI\" (restart 1Password if an update is pending), or run `op signin`."
                    .into(),
            ),
        )
    } else if lower.contains("no account found") || lower.contains("found no accounts for filter") {
        let detail = match configured_account {
            Some(acct) => format!(
                "1Password CLI did not recognise account {acct:?}. Use the account shorthand, sign-in URL, or UUID from `op account list`, or leave Account blank."
            ),
            None => "1Password CLI could not find an enabled account.".into(),
        };
        (
            ProviderState::Unauthenticated,
            Some(detail),
            Some(
                "Open 1Password → Settings → Developer → enable \"Integrate with 1Password CLI\" (restart 1Password if an update is pending), or leave Account blank."
                    .into(),
            ),
        )
    } else if lower.contains("locked")
        || lower.contains("biometric")
        || lower.contains("authorization")
        || lower.contains("cancelled")
        || lower.contains("canceled")
    {
        (
            ProviderState::Locked,
            Some(raw_msg),
            Some(
                "Unlock the 1Password app and approve the biometric/CLI prompt, then retry.".into(),
            ),
        )
    } else {
        (
            ProviderState::Error,
            Some(raw_msg),
            Some(
                "Check that the 1Password app is unlocked and CLI integration is enabled in Settings → Developer."
                    .into(),
            ),
        )
    }
}

impl SecretProvider for OnePasswordProvider {
    fn id(&self) -> &str {
        &self.id
    }

    fn kind(&self) -> &'static str {
        "1password"
    }

    fn capabilities(&self) -> ProviderCaps {
        ProviderCaps {
            read: true,
            write: true,
            supports_otp: true,
            biometric: cfg!(target_os = "macos")
                && self.config.auth_mode.as_deref() != Some("service-account"),
            list_items: true,
        }
    }

    fn health<'a>(&'a self) -> EffectFuture<'a, ProviderHealth> {
        Box::pin(async move {
            let configured_account = self
                .config
                .account
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let Err(error) = self.check_auth() {
                return ProviderHealth {
                    id: self.id.clone(),
                    kind: self.kind().into(),
                    state: ProviderState::Unauthenticated,
                    capabilities: self.capabilities(),
                    vault: self.config.vault.clone(),
                    detail: Some(error.to_string()),
                    remediation: Some(error.to_string()),
                };
            }
            let service = self.config.auth_mode.as_deref() == Some("service-account");
            // `op account list --format=json` verifies CLI integration and configured accounts
            // without failing lazily like `op whoami` under desktop app integration, and without
            // triggering repeated Touch ID prompts during background refreshes.
            let args = vec![
                if service { "vault" } else { "account" }.into(),
                "list".into(),
                "--format".into(),
                "json".into(),
            ];
            let (state, detail, remediation) = match self.runner.run(req("op", args)).await {
                Ok(out) if service && out.status == 0 => (ProviderState::Ready, None, None),
                Ok(out) if out.status == 0 => {
                    match serde_json::from_slice::<Vec<OpAccount>>(&out.stdout) {
                        Ok(accounts) if accounts.is_empty() => (
                            ProviderState::Unauthenticated,
                            Some("No 1Password accounts are connected to the CLI yet.".into()),
                            Some(
                                "Open 1Password → Settings → Developer → enable \"Integrate with 1Password CLI\" (restart 1Password if an update is pending), or run `op signin`."
                                    .into(),
                            ),
                        ),
                        Ok(accounts) => {
                            if let Some(acct) = configured_account
                                && !accounts.iter().any(|a| a.matches_filter(acct))
                            {
                                let hints: Vec<String> = accounts
                                    .iter()
                                    .map(OpAccount::display_hint)
                                    .filter(|s| !s.is_empty())
                                    .collect();
                                let available = if hints.is_empty() {
                                    "run `op account list`".to_owned()
                                } else {
                                    hints.join(", ")
                                };
                                (
                                    ProviderState::Unauthenticated,
                                    Some(format!(
                                        "Account {acct:?} was not found in 1Password CLI."
                                    )),
                                    Some(format!(
                                        "Set Account to one of your connected accounts ({available}), or leave Account blank."
                                    )),
                                )
                            } else {
                                (ProviderState::Ready, None, None)
                            }
                        }
                        Err(_) => (ProviderState::Ready, None, None),
                    }
                }
                Ok(_) if service => (
                    ProviderState::Unauthenticated,
                    Some("1Password could not list vaults for this service account.".into()),
                    Some("Check the service account token and its vault access, then retry.".into()),
                ),
                Ok(out) => classify_op_stderr(first_stderr_line(&out), configured_account),
                Err(ProcessError::Spawn { .. }) if service => (
                    ProviderState::MissingCli,
                    Some("Cannot start the 1Password CLI.".into()),
                    Some("Install the 1Password CLI and make op available to swd.".into()),
                ),
                Err(_) if service => (
                    ProviderState::Error,
                    Some("The service account check failed.".into()),
                    Some("Check connectivity and vault access, then retry.".into()),
                ),
                Err(ProcessError::Spawn { .. }) => (
                    ProviderState::MissingCli,
                    Some("`op` CLI is not installed on PATH".into()),
                    Some("Install the 1Password CLI (`brew install --cask 1password-cli`) and enable desktop integration in 1Password → Settings → Developer.".into()),
                ),
                Err(ProcessError::Timeout { .. }) => (
                    ProviderState::Locked,
                    Some("Timed out waiting for 1Password CLI.".into()),
                    Some("Unlock 1Password and approve any authorization prompt, then retry.".into()),
                ),
                Err(err) => (
                    ProviderState::Error,
                    Some(err.to_string()),
                    Some("Verify that 1Password is unlocked and CLI integration is enabled.".into()),
                ),
            };
            ProviderHealth {
                id: self.id.clone(),
                kind: self.kind().into(),
                state,
                capabilities: self.capabilities(),
                vault: self.config.vault.clone(),
                detail,
                remediation,
            }
        })
    }

    fn resolve<'a>(
        &'a self,
        binding: &'a SecretBindingConfig,
    ) -> EffectFuture<'a, Result<ResolvedSecret, SecretError>> {
        Box::pin(async move {
            self.check_auth()?;
            let mut args = vec!["item".into(), "get".into(), binding.item.clone()];
            if let Some(vault) = self.effective_vault(binding) {
                args.extend(["--vault".into(), vault.to_owned()]);
            }
            if let Some(acct) = self
                .config
                .account
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                args.extend(["--account".into(), acct.to_owned()]);
            }
            if binding.kind == SecretBindingKind::Otp {
                args.push("--otp".into());
                let out = self
                    .runner
                    .run(req("op", args))
                    .await
                    .map_err(|e| classify_process_err(&self.id, &e))?;
                if out.status != 0 {
                    return Err(op_nonzero_error(&self.id, &out));
                }
                let code = String::from_utf8_lossy(&out.stdout).trim().to_owned();
                if code.is_empty() {
                    return Err(SecretError::ProviderUnavailable {
                        provider: self.id.clone(),
                        message: format!("1Password item {:?} returned no OTP code", binding.item),
                    });
                }
                return Ok(ResolvedSecret::otp(code, totp_ttl(self.clock.as_ref())));
            }

            args.extend(["--format".into(), "json".into()]);
            let out = self
                .runner
                .run(req("op", args))
                .await
                .map_err(|e| classify_process_err(&self.id, &e))?;
            if out.status != 0 {
                return Err(op_nonzero_error(&self.id, &out));
            }
            let item: OpItem = serde_json::from_slice(&out.stdout).map_err(|_| {
                SecretError::ProviderUnavailable {
                    provider: self.id.clone(),
                    message: "1Password returned unreadable item JSON".into(),
                }
            })?;
            extract_op_secret(&self.id, binding, &item)
        })
    }

    fn list_items<'a>(
        &'a self,
        query: Option<&'a str>,
    ) -> EffectFuture<'a, Result<Vec<SecretItemMeta>, SecretError>> {
        Box::pin(async move {
            self.check_auth()?;
            #[derive(Deserialize)]
            struct Summary {
                #[serde(default)]
                id: String,
                #[serde(default)]
                title: String,
                #[serde(default)]
                vault: Option<VaultRef>,
            }
            #[derive(Deserialize)]
            struct VaultRef {
                #[serde(default)]
                name: String,
            }
            let mut args = vec![
                "item".into(),
                "list".into(),
                "--format".into(),
                "json".into(),
            ];
            if let Some(vault) = self
                .config
                .vault
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                args.extend(["--vault".into(), vault.to_owned()]);
            }
            if let Some(acct) = self
                .config
                .account
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                args.extend(["--account".into(), acct.to_owned()]);
            }
            let out = self
                .runner
                .run(req_list("op", args))
                .await
                .map_err(|e| classify_process_err(&self.id, &e))?;
            if out.status != 0 {
                return Err(op_nonzero_error(&self.id, &out));
            }
            if out.truncated > 0 {
                return Err(SecretError::ProviderUnavailable {
                    provider: self.id.clone(),
                    message: "1Password item list exceeded the 16 MiB response cap; configure a default vault on this provider to narrow results".into(),
                });
            }
            let items: Vec<Summary> = serde_json::from_slice(&out.stdout).map_err(|_| {
                SecretError::ProviderUnavailable {
                    provider: self.id.clone(),
                    message: "1Password returned unreadable item list JSON".into(),
                }
            })?;
            let needle = query.map(|q| q.trim().to_ascii_lowercase());
            Ok(items
                .into_iter()
                .filter(|it| {
                    needle
                        .as_deref()
                        .filter(|q| !q.is_empty())
                        .is_none_or(|q| it.title.to_ascii_lowercase().contains(q))
                })
                .take(100)
                .map(|it| SecretItemMeta {
                    id: it.id,
                    title: it.title,
                    vault: it.vault.map(|v| v.name).filter(|n| !n.is_empty()),
                    has_otp: false,
                    fields: Vec::new(),
                })
                .collect())
        })
    }

    fn store<'a>(
        &'a self,
        item: &'a str,
        account: Option<&'a str>,
        secret: &'a str,
    ) -> EffectFuture<'a, Result<(), SecretError>> {
        Box::pin(async move {
            let mut scope_args: Vec<String> = Vec::new();
            if let Some(vault) = self
                .config
                .vault
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                scope_args.extend(["--vault".into(), vault.to_owned()]);
            }
            if let Some(acct) = self
                .config
                .account
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                scope_args.extend(["--account".into(), acct.to_owned()]);
            }

            // If an item with the same title already exists, archive it before creating the
            // replacement so repeated `secrets.store.v1` calls stay idempotent without duplicates
            // and the secret still travels strictly via stdin (`op item create -`, never argv).
            let mut lookup_args = vec![
                "item".into(),
                "get".into(),
                item.to_owned(),
                "--format".into(),
                "json".into(),
            ];
            lookup_args.extend(scope_args.iter().cloned());
            if let Ok(found) = self.runner.run(req("op", lookup_args)).await
                && found.status == 0
                && let Ok(doc) = serde_json::from_slice::<serde_json::Value>(&found.stdout)
                && let Some(existing_id) = doc
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.is_empty())
            {
                let mut archive_args = vec![
                    "item".into(),
                    "delete".into(),
                    existing_id.to_owned(),
                    "--archive".into(),
                ];
                archive_args.extend(scope_args.iter().cloned());
                let _ = self.runner.run(req("op", archive_args)).await;
            }

            // Pass the full item template over stdin (`op item create -`) so the secret
            // value never appears on process argv.
            let mut fields = vec![serde_json::json!({
                "id": "credential",
                "label": "credential",
                "type": "CONCEALED",
                "value": secret,
            })];
            if let Some(acct) = account.map(str::trim).filter(|s| !s.is_empty()) {
                fields.push(serde_json::json!({
                    "id": "username",
                    "label": "username",
                    "type": "STRING",
                    "value": acct,
                }));
            }
            let template = serde_json::json!({
                "title": item,
                "category": "API_CREDENTIAL",
                "fields": fields,
            });
            let mut args = vec!["item".into(), "create".into(), "-".into()];
            args.extend(scope_args);
            let mut proc = req("op", args);
            proc.stdin = Some(template.to_string().into_bytes());
            let out = self
                .runner
                .run(proc)
                .await
                .map_err(|e| classify_process_err(&self.id, &e))?;
            if out.status != 0 {
                return Err(op_nonzero_error(&self.id, &out));
            }
            Ok(())
        })
    }
}

fn op_nonzero_error(provider: &str, out: &ProcessOutput) -> SecretError {
    let msg = first_stderr_line(out);
    let (state, detail, remediation) = classify_op_stderr(msg, None);
    let human = match (detail, remediation) {
        (Some(d), Some(r)) => format!("{d} {r}"),
        (Some(d), None) => d,
        (None, Some(r)) => r,
        (None, None) => "1Password CLI returned an error".into(),
    };
    match state {
        ProviderState::Locked | ProviderState::Unauthenticated => SecretError::ProviderLocked {
            provider: provider.to_owned(),
            message: human,
        },
        _ => SecretError::ProviderUnavailable {
            provider: provider.to_owned(),
            message: human,
        },
    }
}

fn find_op_field<'a>(item: &'a OpItem, wanted: &str) -> Option<&'a str> {
    item.fields
        .iter()
        .find(|f| f.label.eq_ignore_ascii_case(wanted) || f.id.eq_ignore_ascii_case(wanted))
        .and_then(|f| f.value.as_deref())
        .filter(|v| !v.is_empty())
}

fn extract_op_secret(
    provider: &str,
    binding: &SecretBindingConfig,
    item: &OpItem,
) -> Result<ResolvedSecret, SecretError> {
    let secret_field = binding
        .fields
        .get("password")
        .or_else(|| binding.fields.get("client_secret"))
        .or(binding.field.as_ref())
        .map(String::as_str);
    let value = if let Some(label) = secret_field {
        find_op_field(item, label)
    } else {
        item.fields
            .iter()
            .find(|f| f.purpose.eq_ignore_ascii_case("PASSWORD"))
            .and_then(|f| f.value.as_deref())
            .filter(|v| !v.is_empty())
            .or_else(|| find_op_field(item, "password"))
            .or_else(|| find_op_field(item, "credential"))
            .or_else(|| find_op_field(item, "client_secret"))
            .or_else(|| find_op_field(item, "token"))
    };
    let Some(secret_val) = value else {
        return Err(SecretError::ProviderUnavailable {
            provider: provider.to_owned(),
            message: format!(
                "1Password item {:?} does not hold the requested field",
                binding.item
            ),
        });
    };
    let username = if binding.kind == SecretBindingKind::UsernamePassword {
        let user_label = binding
            .fields
            .get("username")
            .or_else(|| binding.fields.get("client_id"))
            .map(String::as_str);
        user_label
            .and_then(|label| find_op_field(item, label))
            .or_else(|| {
                item.fields
                    .iter()
                    .find(|f| f.purpose.eq_ignore_ascii_case("USERNAME"))
                    .and_then(|f| f.value.as_deref())
            })
            .or_else(|| find_op_field(item, "username"))
            .or_else(|| find_op_field(item, "client_id"))
            .map(str::to_owned)
    } else {
        None
    };
    Ok(ResolvedSecret {
        bytes: SecretBytes::from_string(secret_val.to_owned()),
        kind: compute_kind(binding.kind),
        ttl_seconds: None,
        username,
    })
}

#[test]
fn explicit_auth_modes_cannot_silently_switch_identity() {
    assert!(auth_problem(Some("service-account"), false, false).is_some());
    assert!(auth_problem(Some("service-account"), true, true).is_some());
    assert!(auth_problem(Some("desktop-biometric"), true, false).is_some());
    assert_eq!(auth_problem(Some("service-account"), true, false), None);
    assert_eq!(auth_problem(Some("desktop-biometric"), false, false), None);
    assert_eq!(auth_problem(None, true, false), None);
}
