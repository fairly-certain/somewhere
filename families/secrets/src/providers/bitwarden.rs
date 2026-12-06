//! Bitwarden CLI (`bw`) secret provider adapter supporting item field lookups and TOTP.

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
pub(crate) struct BitwardenProvider {
    id: String,
    config: SecretProviderConfig,
    runner: Arc<dyn ProcessRunner>,
    clock: Arc<dyn Clock>,
}

impl BitwardenProvider {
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
}

#[derive(Deserialize)]
struct BwStatus {
    #[serde(default)]
    status: String,
}

#[derive(Deserialize)]
struct BwItem {
    #[serde(default)]
    login: Option<BwLogin>,
    #[serde(default)]
    fields: Vec<BwField>,
    #[serde(default)]
    notes: Option<String>,
}

#[derive(Deserialize)]
struct BwLogin {
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
}

#[derive(Deserialize)]
struct BwField {
    #[serde(default)]
    name: String,
    #[serde(default)]
    value: Option<String>,
}

impl SecretProvider for BitwardenProvider {
    fn id(&self) -> &str {
        &self.id
    }

    fn kind(&self) -> &'static str {
        "bitwarden"
    }

    fn capabilities(&self) -> ProviderCaps {
        ProviderCaps {
            read: true,
            write: false,
            supports_otp: true,
            biometric: false,
            list_items: true,
        }
    }

    fn health<'a>(&'a self) -> EffectFuture<'a, ProviderHealth> {
        Box::pin(async move {
            let (state, detail, remediation) = match self
                .runner
                .run(req("bw", vec!["status".into()]))
                .await
            {
                Ok(out) if out.status == 0 => {
                    match serde_json::from_slice::<BwStatus>(&out.stdout) {
                        Ok(st) if st.status == "unlocked" => (ProviderState::Ready, None, None),
                        Ok(st) if st.status == "locked" => (
                            ProviderState::Locked,
                            Some("Bitwarden vault is locked".into()),
                            Some(
                                "Unlock Bitwarden (`bw unlock`) and export BW_SESSION for swd."
                                    .into(),
                            ),
                        ),
                        Ok(st) => (
                            ProviderState::Unauthenticated,
                            Some(format!("Bitwarden status is {:?}", st.status)),
                            Some("Sign in to Bitwarden (`bw login`) and unlock the vault.".into()),
                        ),
                        Err(_) => (
                            ProviderState::Error,
                            Some("`bw status` returned unreadable JSON".into()),
                            None,
                        ),
                    }
                }
                Ok(out) => (ProviderState::Error, Some(first_stderr_line(&out)), None),
                Err(ProcessError::Spawn { .. }) => (
                    ProviderState::MissingCli,
                    Some("`bw` CLI is not installed on PATH".into()),
                    Some(
                        "Install the Bitwarden CLI (`bw`), then run `bw login` and `bw unlock`."
                            .into(),
                    ),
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
            if binding.kind == SecretBindingKind::Otp {
                let args = vec!["get".into(), "totp".into(), binding.item.clone()];
                let out = self
                    .runner
                    .run(req("bw", args))
                    .await
                    .map_err(|e| classify_process_err(&self.id, &e))?;
                if out.status != 0 {
                    return Err(bw_nonzero_error(&self.id, &out));
                }
                let code = String::from_utf8_lossy(&out.stdout).trim().to_owned();
                if code.is_empty() {
                    return Err(SecretError::ProviderUnavailable {
                        provider: self.id.clone(),
                        message: format!("Bitwarden item {:?} returned no TOTP code", binding.item),
                    });
                }
                return Ok(ResolvedSecret::otp(code, totp_ttl(self.clock.as_ref())));
            }

            let args = vec!["get".into(), "item".into(), binding.item.clone()];
            let out = self
                .runner
                .run(req_list("bw", args))
                .await
                .map_err(|e| classify_process_err(&self.id, &e))?;
            if out.status != 0 {
                return Err(bw_nonzero_error(&self.id, &out));
            }
            let item: BwItem = serde_json::from_slice(&out.stdout).map_err(|_| {
                SecretError::ProviderUnavailable {
                    provider: self.id.clone(),
                    message: "Bitwarden returned unreadable item JSON".into(),
                }
            })?;
            extract_bw_secret(&self.id, binding, &item)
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
                name: String,
                #[serde(default)]
                login: Option<LoginSummary>,
                #[serde(default)]
                fields: Vec<FieldSummary>,
            }
            #[derive(Deserialize)]
            struct LoginSummary {
                #[serde(default)]
                totp: Option<serde_json::Value>,
            }
            #[derive(Deserialize)]
            struct FieldSummary {
                #[serde(default)]
                name: String,
            }
            let mut args = vec!["list".into(), "items".into()];
            if let Some(q) = query.map(str::trim).filter(|s| !s.is_empty()) {
                args.extend(["--search".into(), q.to_owned()]);
            }
            let out = self
                .runner
                .run(req_list("bw", args))
                .await
                .map_err(|e| classify_process_err(&self.id, &e))?;
            if out.status != 0 {
                return Err(bw_nonzero_error(&self.id, &out));
            }
            let items: Vec<Summary> = serde_json::from_slice(&out.stdout).map_err(|_| {
                SecretError::ProviderUnavailable {
                    provider: self.id.clone(),
                    message: "Bitwarden returned unreadable item list JSON".into(),
                }
            })?;
            Ok(items
                .into_iter()
                .take(100)
                .map(|it| {
                    let has_otp = it
                        .login
                        .as_ref()
                        .and_then(|l| l.totp.as_ref())
                        .is_some_and(|v| !v.is_null() && v.as_str() != Some(""));
                    let fields = it
                        .fields
                        .into_iter()
                        .map(|f| f.name)
                        .filter(|n| !n.is_empty())
                        .collect();
                    SecretItemMeta {
                        id: it.id,
                        title: it.name,
                        vault: None,
                        has_otp,
                        fields,
                    }
                })
                .collect())
        })
    }
}

fn bw_nonzero_error(provider: &str, out: &ProcessOutput) -> SecretError {
    let msg = first_stderr_line(out);
    let lower = msg.to_ascii_lowercase();
    if lower.contains("locked") || lower.contains("not logged in") {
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

fn extract_bw_secret(
    provider: &str,
    binding: &SecretBindingConfig,
    item: &BwItem,
) -> Result<ResolvedSecret, SecretError> {
    let wanted = binding
        .fields
        .get("password")
        .or_else(|| binding.fields.get("client_secret"))
        .or(binding.field.as_ref())
        .map(String::as_str);
    let value = if let Some(label) = wanted {
        if label.eq_ignore_ascii_case("password") {
            item.login.as_ref().and_then(|l| l.password.as_deref())
        } else if label.eq_ignore_ascii_case("notes") {
            item.notes.as_deref()
        } else {
            item.fields
                .iter()
                .find(|f| f.name.eq_ignore_ascii_case(label))
                .and_then(|f| f.value.as_deref())
        }
    } else {
        item.login
            .as_ref()
            .and_then(|l| l.password.as_deref())
            .or(item.notes.as_deref())
    }
    .filter(|v| !v.is_empty());

    let Some(secret_val) = value else {
        return Err(SecretError::ProviderUnavailable {
            provider: provider.to_owned(),
            message: format!(
                "Bitwarden item {:?} does not hold the requested field",
                binding.item
            ),
        });
    };
    let username = if binding.kind == SecretBindingKind::UsernamePassword {
        item.login
            .as_ref()
            .and_then(|l| l.username.clone())
            .filter(|u| !u.is_empty())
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
