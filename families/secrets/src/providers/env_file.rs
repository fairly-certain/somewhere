//! Host dotenv (`env-file`) secret provider backed by `~/.config/somewhere/secrets.env`.

use std::path::PathBuf;

use sw_compute::{ResolvedSecret, SecretBytes};
use sw_config::{SecretBindingConfig, SecretBindingKind, SecretProviderConfig};
use sw_kernel_types::EffectFuture;

use super::map_kind;
use crate::failure::SecretError;
use crate::provider::{
    ProviderCaps, ProviderHealth, ProviderState, SecretItemMeta, SecretProvider,
};

#[derive(Debug)]
pub(crate) struct EnvFileProvider {
    id: String,
    path: PathBuf,
}

impl EnvFileProvider {
    pub(crate) fn new(id: String, config: SecretProviderConfig, home: PathBuf) -> Self {
        let path = match config
            .path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => {
                if let Some(rest) = raw.strip_prefix("~/") {
                    home.join(rest)
                } else {
                    PathBuf::from(raw)
                }
            }
            None => home.join(".config").join("somewhere").join("secrets.env"),
        };
        Self { id, path }
    }
}

impl SecretProvider for EnvFileProvider {
    fn id(&self) -> &str {
        &self.id
    }

    fn kind(&self) -> &'static str {
        "env-file"
    }

    fn capabilities(&self) -> ProviderCaps {
        ProviderCaps {
            read: true,
            supports_otp: false,
            biometric: false,
            list_items: true,
        }
    }

    fn health<'a>(&'a self) -> EffectFuture<'a, ProviderHealth> {
        Box::pin(async move {
            let (state, detail, remediation) = if self.path.exists() {
                (ProviderState::Ready, None, None)
            } else {
                (
                    ProviderState::Error,
                    Some(format!("{} does not exist", self.path.display())),
                    Some("Create the 0600 secrets file or run `sw secrets sync`.".into()),
                )
            };
            ProviderHealth {
                id: self.id.clone(),
                kind: self.kind().into(),
                state,
                capabilities: self.capabilities(),
                vault: Some(self.path.display().to_string()),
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
                return Err(SecretError::KindMismatch {
                    binding: binding.item.clone(),
                    expected: "secret",
                    actual: "otp",
                });
            }
            let text = std::fs::read_to_string(&self.path).map_err(|e| {
                SecretError::ProviderUnavailable {
                    provider: self.id.clone(),
                    message: format!("read {}: {e}", self.path.display()),
                }
            })?;
            let Some(val) = dotenv_lookup(&text, &binding.item) else {
                return Err(SecretError::ProviderUnavailable {
                    provider: self.id.clone(),
                    message: format!("{} does not define {:?}", self.path.display(), binding.item),
                });
            };
            Ok(ResolvedSecret {
                bytes: SecretBytes::from_string(val),
                kind: map_kind(binding.kind),
                ttl_seconds: None,
                username: None,
            })
        })
    }

    fn list_items<'a>(
        &'a self,
        query: Option<&'a str>,
    ) -> EffectFuture<'a, Result<Vec<SecretItemMeta>, SecretError>> {
        Box::pin(async move {
            let text = match std::fs::read_to_string(&self.path) {
                Ok(t) => t,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
                Err(e) => {
                    return Err(SecretError::ProviderUnavailable {
                        provider: self.id.clone(),
                        message: format!("read {}: {e}", self.path.display()),
                    });
                }
            };
            let needle = query.map(|q| q.trim().to_ascii_lowercase());
            let mut seen = std::collections::BTreeSet::new();
            for raw in text.lines() {
                let line = raw.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let rest = line
                    .strip_prefix("export")
                    .filter(|r| r.starts_with(char::is_whitespace))
                    .map(str::trim_start)
                    .unwrap_or(line);
                if let Some((key, _)) = rest.split_once('=') {
                    let k = key.trim();
                    if !k.is_empty()
                        && needle
                            .as_deref()
                            .filter(|q| !q.is_empty())
                            .is_none_or(|q| k.to_ascii_lowercase().contains(q))
                    {
                        seen.insert(k.to_owned());
                    }
                }
            }
            Ok(seen
                .into_iter()
                .take(100)
                .map(|name| SecretItemMeta {
                    id: name.clone(),
                    title: name,
                    vault: Some(self.path.display().to_string()),
                    has_otp: false,
                    fields: Vec::new(),
                })
                .collect())
        })
    }
}

fn dotenv_lookup(text: &str, name: &str) -> Option<String> {
    let mut found = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let rest = line
            .strip_prefix("export")
            .filter(|r| r.starts_with(char::is_whitespace))
            .map(str::trim_start)
            .unwrap_or(line);
        let Some((key, value)) = rest.split_once('=') else {
            continue;
        };
        if key.trim() != name {
            continue;
        }
        let mut v = value.trim();
        if v.len() >= 2
            && ((v.starts_with('"') && v.ends_with('"'))
                || (v.starts_with('\'') && v.ends_with('\'')))
        {
            v = &v[1..v.len() - 1];
        }
        if !v.is_empty() {
            found = Some(v.to_owned());
        }
    }
    found
}
