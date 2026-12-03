//! 1Password CLI (`op`) secret provider adapter supporting arbitrary item/field lookups,
//! TOTP (`--otp`), desktop biometric integration, and `OP_SERVICE_ACCOUNT_TOKEN`.

use std::sync::Arc;

use serde::Deserialize;
use sw_compute::{Clock, ProcessError, ProcessOutput, ProcessRunner, ResolvedSecret, SecretBytes};
use sw_config::{SecretBindingConfig, SecretBindingKind, SecretProviderConfig};
use sw_kernel_types::EffectFuture;

use super::{classify_process_err, first_stderr_line, map_kind, req, totp_ttl};
use crate::failure::SecretError;
use crate::provider::{
    ProviderCaps, ProviderHealth, ProviderState, SecretItemMeta, SecretProvider,
};

#[derive(Debug)]
pub(crate) struct OnePasswordProvider {
    id: String,
    config: SecretProviderConfig,
    runner: Arc<dyn ProcessRunner>,
    clock: Arc<dyn Clock>,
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
            supports_otp: true,
            biometric: true,
            list_items: true,
        }
    }

    fn health<'a>(&'a self) -> EffectFuture<'a, ProviderHealth> {
        Box::pin(async move {
            let mut args = vec!["whoami".into()];
            if let Some(acct) = self
                .config
                .account
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                args.extend(["--account".into(), acct.to_owned()]);
            }
            let (state, detail, remediation) = match self.runner.run(req("op", args)).await {
                Ok(out) if out.status == 0 => (ProviderState::Ready, None, None),
                Ok(out) => {
                    let msg = first_stderr_line(&out);
                    let lower = msg.to_ascii_lowercase();
                    if lower.contains("not signed in") || lower.contains("sign in") {
                        (
                            ProviderState::Unauthenticated,
                            Some(msg),
                            Some("Sign in to 1Password CLI (`op signin`) or enable 1Password desktop CLI integration.".into()),
                        )
                    } else if lower.contains("locked") || lower.contains("biometric") {
                        (
                            ProviderState::Locked,
                            Some(msg),
                            Some("Unlock 1Password desktop and retry.".into()),
                        )
                    } else {
                        (ProviderState::Error, Some(msg), None)
                    }
                }
                Err(ProcessError::Spawn { .. }) => (
                    ProviderState::MissingCli,
                    Some("`op` CLI is not installed on PATH".into()),
                    Some("Install the 1Password CLI (`op`) and enable desktop integration or set OP_SERVICE_ACCOUNT_TOKEN.".into()),
                ),
                Err(err) => (ProviderState::Error, Some(err.to_string()), None),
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
                .run(req("op", args))
                .await
                .map_err(|e| classify_process_err(&self.id, &e))?;
            if out.status != 0 {
                return Err(op_nonzero_error(&self.id, &out));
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
}

fn op_nonzero_error(provider: &str, out: &ProcessOutput) -> SecretError {
    let msg = first_stderr_line(out);
    let lower = msg.to_ascii_lowercase();
    if lower.contains("locked") || lower.contains("biometric") || lower.contains("not signed in") {
        SecretError::ProviderLocked {
            provider: provider.to_owned(),
            message: msg,
        }
    } else {
        SecretError::ProviderUnavailable {
            provider: provider.to_owned(),
            message: msg,
        }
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
            .map(str::to_owned)
    } else {
        None
    };
    Ok(ResolvedSecret {
        bytes: SecretBytes::from_string(secret_val.to_owned()),
        kind: map_kind(binding.kind),
        ttl_seconds: None,
        username,
    })
}
