//! Native OS keyring providers: macOS Keychain (`/usr/bin/security`) and Linux Freedesktop
//! Secret Service (`secret-tool` / GNOME Keyring / KWallet).

use std::sync::Arc;

#[cfg(target_os = "linux")]
use sw_compute::ProcessError;
use sw_compute::{ProcessRequest, ProcessRunner, ResolvedSecret, SecretBytes};
use sw_config::{SecretBindingConfig, SecretBindingKind, SecretProviderConfig};
use sw_kernel_types::EffectFuture;

use super::{classify_process_err, first_stderr_line, req};
use crate::failure::SecretError;
use crate::provider::{ProviderCaps, ProviderHealth, ProviderState, SecretProvider, compute_kind};

#[derive(Debug)]
pub(crate) struct KeychainProvider {
    id: String,
    config: SecretProviderConfig,
    runner: Arc<dyn ProcessRunner>,
}

impl KeychainProvider {
    pub(crate) fn new(
        id: String,
        config: SecretProviderConfig,
        runner: Arc<dyn ProcessRunner>,
    ) -> Self {
        Self { id, config, runner }
    }

    fn service_name(&self, binding: &SecretBindingConfig) -> String {
        match self
            .config
            .service_prefix
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(prefix) => format!("{prefix}{}", binding.item),
            None => binding.item.clone(),
        }
    }
}

impl SecretProvider for KeychainProvider {
    fn id(&self) -> &str {
        &self.id
    }

    fn kind(&self) -> &'static str {
        "keychain"
    }

    fn capabilities(&self) -> ProviderCaps {
        ProviderCaps {
            read: cfg!(target_os = "macos"),
            write: cfg!(target_os = "macos"),
            supports_otp: false,
            biometric: cfg!(target_os = "macos"),
            list_items: false,
        }
    }

    fn health<'a>(&'a self) -> EffectFuture<'a, ProviderHealth> {
        Box::pin(async move {
            #[cfg(not(target_os = "macos"))]
            {
                ProviderHealth {
                    id: self.id.clone(),
                    kind: self.kind().into(),
                    state: ProviderState::Unsupported,
                    capabilities: self.capabilities(),
                    vault: None,
                    detail: Some("macOS Keychain is only available on macOS".into()),
                    remediation: Some(
                        "On Linux, use kind = \"secret-service\", \"1password\", \"bitwarden\", or \"env-file\"."
                            .into(),
                    ),
                }
            }
            #[cfg(target_os = "macos")]
            {
                let (state, detail, remediation) = match self
                    .runner
                    .run(req("/usr/bin/security", vec!["show-keychain-info".into()]))
                    .await
                {
                    Ok(out) if out.status == 0 => (ProviderState::Ready, None, None),
                    Ok(out) => (
                        ProviderState::Locked,
                        Some(first_stderr_line(&out)),
                        Some(
                            "Unlock the macOS login Keychain in Keychain Access and retry.".into(),
                        ),
                    ),
                    Err(err) => (
                        ProviderState::Error,
                        Some(err.to_string()),
                        Some("Check macOS Keychain availability and retry.".into()),
                    ),
                };
                ProviderHealth {
                    id: self.id.clone(),
                    kind: self.kind().into(),
                    state,
                    capabilities: self.capabilities(),
                    vault: None,
                    detail,
                    remediation,
                }
            }
        })
    }

    fn resolve<'a>(
        &'a self,
        binding: &'a SecretBindingConfig,
    ) -> EffectFuture<'a, Result<ResolvedSecret, SecretError>> {
        Box::pin(async move {
            if binding.kind == SecretBindingKind::Otp {
                return Err(SecretError::KindMismatch {
                    binding: binding.item.clone(),
                    expected: "secret",
                    actual: "otp",
                });
            }
            if !cfg!(target_os = "macos") {
                return Err(SecretError::ProviderUnavailable {
                    provider: self.id.clone(),
                    message: "macOS Keychain is not available on this OS".into(),
                });
            }
            let mut args = vec![
                "find-generic-password".into(),
                "-s".into(),
                self.service_name(binding),
            ];
            if let Some(account) = binding
                .field
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                args.extend(["-a".into(), account.to_owned()]);
            }
            args.push("-w".into());
            let out = self
                .runner
                .run(req("/usr/bin/security", args))
                .await
                .map_err(|e| classify_process_err(&self.id, &e))?;
            if out.status != 0 {
                return Err(SecretError::ProviderUnavailable {
                    provider: self.id.clone(),
                    message: first_stderr_line(&out),
                });
            }
            let value = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            Ok(ResolvedSecret {
                bytes: SecretBytes::from_string(value),
                kind: compute_kind(binding.kind),
                ttl_seconds: None,
                username: None,
            })
        })
    }

    fn store<'a>(
        &'a self,
        item: &'a str,
        account: Option<&'a str>,
        secret: &'a str,
    ) -> EffectFuture<'a, Result<(), SecretError>> {
        Box::pin(async move {
            if !cfg!(target_os = "macos") {
                return Err(SecretError::ProviderUnavailable {
                    provider: self.id.clone(),
                    message: "macOS Keychain is not available on this OS".into(),
                });
            }
            let service = match self
                .config
                .service_prefix
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(prefix) => format!("{prefix}{item}"),
                None => item.to_owned(),
            };
            let acct = account
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("somewhere");
            let quote = |s: &str| {
                let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
                format!("\"{escaped}\"")
            };
            let cmd = format!(
                "add-generic-password -U -s {} -a {} -w {}\n",
                quote(&service),
                quote(acct),
                quote(secret),
            );
            let mut proc = req("/usr/bin/security", vec!["-i".into()]);
            proc.stdin = Some(cmd.into_bytes());
            let out = self
                .runner
                .run(proc)
                .await
                .map_err(|e| classify_process_err(&self.id, &e))?;
            if out.status != 0 {
                return Err(SecretError::ProviderUnavailable {
                    provider: self.id.clone(),
                    message: first_stderr_line(&out),
                });
            }
            Ok(())
        })
    }
}

#[derive(Debug)]
pub(crate) struct SecretServiceProvider {
    id: String,
    config: SecretProviderConfig,
    runner: Arc<dyn ProcessRunner>,
}

impl SecretServiceProvider {
    pub(crate) fn new(
        id: String,
        config: SecretProviderConfig,
        runner: Arc<dyn ProcessRunner>,
    ) -> Self {
        Self { id, config, runner }
    }
}

impl SecretProvider for SecretServiceProvider {
    fn id(&self) -> &str {
        &self.id
    }

    fn kind(&self) -> &'static str {
        "secret-service"
    }

    fn capabilities(&self) -> ProviderCaps {
        ProviderCaps {
            read: cfg!(target_os = "linux"),
            write: cfg!(target_os = "linux"),
            supports_otp: false,
            biometric: false,
            list_items: false,
        }
    }

    fn health<'a>(&'a self) -> EffectFuture<'a, ProviderHealth> {
        Box::pin(async move {
            #[cfg(not(target_os = "linux"))]
            {
                ProviderHealth {
                    id: self.id.clone(),
                    kind: self.kind().into(),
                    state: ProviderState::Unsupported,
                    capabilities: self.capabilities(),
                    vault: None,
                    detail: Some("Freedesktop Secret Service is only available on Linux".into()),
                    remediation: Some(
                        "On macOS, use kind = \"keychain\", \"1password\", \"bitwarden\", or \"env-file\"."
                            .into(),
                    ),
                }
            }
            #[cfg(target_os = "linux")]
            {
                // `secret-tool` has no `--version` flag; a lookup for a sentinel service returns
                // exit 0 (found) or exit 1 with empty stderr (not found, keyring reachable).
                let (state, detail, remediation) = match self
                    .runner
                    .run(req(
                        "secret-tool",
                        vec![
                            "lookup".into(),
                            "service".into(),
                            "__somewhere_health_probe__".into(),
                        ],
                    ))
                    .await
                {
                    Ok(out) if out.status == 0 => (ProviderState::Ready, None, None),
                    Ok(out)
                        if out.status == 1 && out.stderr.iter().all(u8::is_ascii_whitespace) =>
                    {
                        (ProviderState::Ready, None, None)
                    }
                    Ok(out) => {
                        let msg = first_stderr_line(&out);
                        let lower = msg.to_ascii_lowercase();
                        if lower.contains("locked") {
                            (
                                ProviderState::Locked,
                                Some(msg),
                                Some("Unlock your desktop keyring (GNOME Keyring / KWallet) and retry.".into()),
                            )
                        } else {
                            (
                                ProviderState::Error,
                                Some(msg),
                                Some("Ensure a Freedesktop Secret Service keyring daemon (GNOME Keyring or KWallet) is running in your session.".into()),
                            )
                        }
                    }
                    Err(ProcessError::Spawn { .. }) => (
                        ProviderState::MissingCli,
                        Some("`secret-tool` (libsecret-tools) is not installed".into()),
                        Some("Install `libsecret-tools` (`secret-tool`) on Linux.".into()),
                    ),
                    Err(err) => (
                        ProviderState::Error,
                        Some(err.to_string()),
                        Some(
                            "Ensure a Freedesktop Secret Service keyring daemon is running.".into(),
                        ),
                    ),
                };
                ProviderHealth {
                    id: self.id.clone(),
                    kind: self.kind().into(),
                    state,
                    capabilities: self.capabilities(),
                    vault: None,
                    detail,
                    remediation,
                }
            }
        })
    }

    fn resolve<'a>(
        &'a self,
        binding: &'a SecretBindingConfig,
    ) -> EffectFuture<'a, Result<ResolvedSecret, SecretError>> {
        Box::pin(async move {
            if binding.kind == SecretBindingKind::Otp {
                return Err(SecretError::KindMismatch {
                    binding: binding.item.clone(),
                    expected: "secret",
                    actual: "otp",
                });
            }
            if !cfg!(target_os = "linux") {
                return Err(SecretError::ProviderUnavailable {
                    provider: self.id.clone(),
                    message: "Freedesktop Secret Service is not available on this OS".into(),
                });
            }
            let service = match self
                .config
                .service_prefix
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(prefix) => format!("{prefix}{}", binding.item),
                None => binding.item.clone(),
            };
            let mut args = vec!["lookup".into(), "service".into(), service];
            if let Some(account) = binding
                .field
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                args.extend(["account".into(), account.to_owned()]);
            }
            let out = self
                .runner
                .run(req("secret-tool", args))
                .await
                .map_err(|e| classify_process_err(&self.id, &e))?;
            if out.status != 0 {
                return Err(SecretError::ProviderUnavailable {
                    provider: self.id.clone(),
                    message: first_stderr_line(&out),
                });
            }
            let value = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            Ok(ResolvedSecret {
                bytes: SecretBytes::from_string(value),
                kind: compute_kind(binding.kind),
                ttl_seconds: None,
                username: None,
            })
        })
    }

    fn store<'a>(
        &'a self,
        item: &'a str,
        account: Option<&'a str>,
        secret: &'a str,
    ) -> EffectFuture<'a, Result<(), SecretError>> {
        Box::pin(async move {
            if !cfg!(target_os = "linux") {
                return Err(SecretError::ProviderUnavailable {
                    provider: self.id.clone(),
                    message: "Freedesktop Secret Service is not available on this OS".into(),
                });
            }
            let service = match self
                .config
                .service_prefix
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(prefix) => format!("{prefix}{item}"),
                None => item.to_owned(),
            };
            let mut args = vec![
                "store".into(),
                format!("--label=Somewhere: {item}"),
                "service".into(),
                service,
            ];
            if let Some(acct) = account.map(str::trim).filter(|s| !s.is_empty()) {
                args.extend(["account".into(), acct.to_owned()]);
            }
            let proc = ProcessRequest {
                stdin: Some(secret.as_bytes().to_vec()),
                ..req("secret-tool", args)
            };
            let out = self
                .runner
                .run(proc)
                .await
                .map_err(|e| classify_process_err(&self.id, &e))?;
            if out.status != 0 {
                return Err(SecretError::ProviderUnavailable {
                    provider: self.id.clone(),
                    message: first_stderr_line(&out),
                });
            }
            Ok(())
        })
    }
}
