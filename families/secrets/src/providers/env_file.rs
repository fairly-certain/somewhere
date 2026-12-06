//! Host dotenv (`env-file`) secret provider backed by `~/.config/somewhere/secrets.env`.

use std::path::PathBuf;

use sw_compute::{ResolvedSecret, SecretBytes};
use sw_config::{SecretBindingConfig, SecretBindingKind, SecretProviderConfig};
use sw_kernel_types::EffectFuture;

use crate::failure::SecretError;
use crate::provider::{
    ProviderCaps, ProviderHealth, ProviderState, SecretItemMeta, SecretProvider, compute_kind,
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
            write: true,
            supports_otp: false,
            biometric: false,
            list_items: true,
        }
    }

    fn health<'a>(&'a self) -> EffectFuture<'a, ProviderHealth> {
        Box::pin(async move {
            let (state, detail, remediation) = match std::fs::metadata(&self.path) {
                Err(_) => (
                    ProviderState::Error,
                    Some(format!("{} does not exist", self.path.display())),
                    Some(format!(
                        "Create a private 0600 file at {} (e.g. `touch {} && chmod 600 {}`).",
                        self.path.display(),
                        self.path.display(),
                        self.path.display()
                    )),
                ),
                Ok(meta) if !meta.is_file() => (
                    ProviderState::Error,
                    Some(format!("{} is not a regular file", self.path.display())),
                    Some("Point this env-file provider at a regular 0600 file.".into()),
                ),
                Ok(meta) => match std::fs::File::open(&self.path) {
                    Err(err) => (
                        ProviderState::Error,
                        Some(format!("cannot read {}: {err}", self.path.display())),
                        Some(format!(
                            "Fix file ownership/permissions on {} (`chmod 600 {}`).",
                            self.path.display(),
                            self.path.display()
                        )),
                    ),
                    Ok(_) => {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            let mode = meta.permissions().mode() & 0o777;
                            if mode & 0o077 != 0 {
                                (
                                    ProviderState::Ready,
                                    Some(format!(
                                        "File permissions are {mode:04o}; tighten to 0600 for private secrets."
                                    )),
                                    Some(format!("Run `chmod 600 {}`.", self.path.display())),
                                )
                            } else {
                                (ProviderState::Ready, None, None)
                            }
                        }
                        #[cfg(not(unix))]
                        {
                            let _ = meta;
                            (ProviderState::Ready, None, None)
                        }
                    }
                },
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
                kind: compute_kind(binding.kind),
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

    fn store<'a>(
        &'a self,
        item: &'a str,
        _account: Option<&'a str>,
        secret: &'a str,
    ) -> EffectFuture<'a, Result<(), SecretError>> {
        Box::pin(async move {
            let key = item.trim();
            if key.is_empty()
                || !key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
            {
                return Err(SecretError::ProviderUnavailable {
                    provider: self.id.clone(),
                    message: format!("invalid env-file key {key:?}"),
                });
            }
            if let Some(parent) = self.path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| SecretError::ProviderUnavailable {
                    provider: self.id.clone(),
                    message: format!("create {}: {e}", parent.display()),
                })?;
            }
            let existing = std::fs::read_to_string(&self.path).unwrap_or_default();
            let escaped = secret.replace('\\', "\\\\").replace('"', "\\\"");
            let new_line = format!("{key}=\"{escaped}\"");
            let mut out_lines = Vec::new();
            let mut replaced = false;
            for line in existing.lines() {
                let trimmed = line.trim();
                let rest = trimmed
                    .strip_prefix("export")
                    .filter(|r| r.starts_with(char::is_whitespace))
                    .map(str::trim_start)
                    .unwrap_or(trimmed);
                if let Some((k, _)) = rest.split_once('=')
                    && k.trim() == key
                {
                    if !replaced {
                        out_lines.push(new_line.clone());
                        replaced = true;
                    }
                    continue;
                }
                out_lines.push(line.to_owned());
            }
            if !replaced {
                out_lines.push(new_line);
            }
            let body = format!("{}\n", out_lines.join("\n"));
            if let Some(parent) = self.path.parent() {
                let _ = std::fs::create_dir_all(parent);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    let _ =
                        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
                }
            }
            sw_store::durable::replace(&self.path, body.as_bytes()).map_err(|e| {
                SecretError::ProviderUnavailable {
                    provider: self.id.clone(),
                    message: format!("write {}: {e}", self.path.display()),
                }
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let _ =
                    std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o600));
            }
            Ok(())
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
