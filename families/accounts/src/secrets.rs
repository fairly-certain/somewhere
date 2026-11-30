//! `secrets.check.v1` and `secrets.sync.v1`: inspect and synchronize the host's shared
//! `~/.config/somewhere/secrets.env` file without ever placing secret values into receipts,
//! errors, or structured output.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::json;
use sw_kernel_types::EffectCall;
use sw_kernel_types::describe::CliHint;
use sw_verb::schema::open;
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, IdempotentWrite, Plain, Ran, RepeatableRead, Verb};

use crate::Family;
use crate::failure::AccountsFailure;
use crate::values::Environment;

const SHELL_PROFILES: &[&str] = &[".zshenv", ".zprofile", ".zshrc"];
const RECOMMENDED_SECRETS: &[&str] = &[
    "GITHUB_TOKEN",
    "GITLAB_ACCESS_TOKEN",
    "SOMEWHERE_DB_PASSWORD",
];

/// Empty input object for `secrets.check.v1` and `secrets.sync.v1`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct Empty {}

/// Public metadata of the host's shared `secrets.env` file — never secret values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub struct SecretsStatus {
    pub path: String,
    pub exists: bool,
    pub secure_permissions: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mode: String,
    pub names: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_recommended: Vec<String>,
}

/// `secrets.check.v1`: inspect the shared secrets file's permissions and variable names.
pub(crate) struct SecretsCheck {
    pub(crate) family: Arc<Family>,
}

/// `secrets.sync.v1`: extract exported secret assignments from zsh startup files into
/// `~/.config/somewhere/secrets.env` with `0600` permissions.
pub(crate) struct SecretsSync {
    pub(crate) family: Arc<Family>,
}

impl Verb for SecretsCheck {
    const NAME: &'static str = "secrets.check.v1";
    type Input = Empty;
    type Output = SecretsStatus;
    type Class = RepeatableRead;
    type Failure = AccountsFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Check the shared secrets file permissions and exported variable names.",
            "Never directly: invoked by sw secrets check to inspect secrets.env permissions and names.",
        )
        .example(json!({}))
        .cli(CliHint {
            path: Some(vec!["secrets".into(), "check".into()]),
            positional: Vec::new(),
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        _args: Empty,
        _call: EffectCall<'_>,
    ) -> Result<Ran<SecretsStatus>, AccountsFailure> {
        let status = check_secrets(self.family.reach.environment.as_ref())?;
        let summary = if !status.exists {
            format!("{} does not exist.", status.path)
        } else {
            format!(
                "{} has {} secret name(s) (mode {}).",
                status.path,
                status.names.len(),
                status.mode
            )
        };
        let native = json!({
            "exists": status.exists,
            "secure_permissions": status.secure_permissions,
            "count": status.names.len(),
        });
        Ok(Ran::new(status, native, summary))
    }
}

impl Verb for SecretsSync {
    const NAME: &'static str = "secrets.sync.v1";
    type Input = Empty;
    type Output = SecretsStatus;
    type Class = IdempotentWrite;
    type Failure = AccountsFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Extract exported secret assignments from zsh startup files into secrets.env (0600).",
            "Never directly: invoked by sw secrets sync to refresh secrets.env from zsh startup files.",
        )
        .example(json!({}))
        .cli(CliHint {
            path: Some(vec!["secrets".into(), "sync".into()]),
            positional: Vec::new(),
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        _args: Empty,
        _call: EffectCall<'_>,
    ) -> Result<Ran<SecretsStatus>, AccountsFailure> {
        let env = self.family.reach.environment.as_ref();
        let mut values: BTreeMap<String, String> = BTreeMap::new();
        for profile in SHELL_PROFILES {
            let Some(text) = env
                .read_shell_profile(profile)
                .map_err(AccountsFailure::SecretsSyncFailed)?
            else {
                continue;
            };
            for line in text.lines() {
                if let Some((name, value)) = parse_exported_secret(line) {
                    if let Some(previous) = values.get(&name)
                        && previous != &value
                    {
                        return Err(AccountsFailure::SecretsConflict { name });
                    }
                    values.insert(name, value);
                }
            }
        }
        let generated = self.family.reach.clock.now().to_string();
        let mut contents = format!("# generated {generated} by sw secrets sync - do not edit\n");
        for (name, value) in &values {
            contents.push_str("export ");
            contents.push_str(name);
            contents.push('=');
            contents.push_str(value);
            contents.push('\n');
        }
        env.write_secrets_file(&contents)
            .map_err(AccountsFailure::SecretsSyncFailed)?;
        let status = check_secrets(env)?;
        let summary = format!(
            "Synced {} secret name(s) into {}.",
            status.names.len(),
            status.path
        );
        let native = json!({
            "exists": status.exists,
            "secure_permissions": status.secure_permissions,
            "count": status.names.len(),
        });
        Ok(Ran::new(status, native, summary))
    }
}

fn check_secrets(env: &dyn Environment) -> Result<SecretsStatus, AccountsFailure> {
    let path = env.secrets_path();
    let Some((mode, text)) = env
        .read_secrets_file()
        .map_err(AccountsFailure::SecretsSyncFailed)?
    else {
        return Ok(SecretsStatus {
            path,
            exists: false,
            secure_permissions: false,
            mode: String::new(),
            names: Vec::new(),
            missing_recommended: Vec::new(),
        });
    };
    let perm = mode & 0o777;
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for line in text.lines() {
        if let Some(name) = parse_stored_secret_name(line.trim()) {
            seen.insert(name);
        }
    }
    let missing_recommended = RECOMMENDED_SECRETS
        .iter()
        .filter(|name| !seen.contains(**name))
        .map(|name| (*name).to_owned())
        .collect();
    Ok(SecretsStatus {
        path,
        exists: true,
        secure_permissions: perm == 0o600,
        mode: format_unix_mode(perm),
        names: seen.into_iter().collect(),
        missing_recommended,
    })
}

/// Parses `^\s*export\s+([A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD)[A-Z0-9_]*)=(.*)$`.
fn parse_exported_secret(line: &str) -> Option<(String, String)> {
    let trimmed = line.trim_start();
    let rest = trimmed.strip_prefix("export")?;
    let first = rest.chars().next()?;
    if !first.is_whitespace() {
        return None;
    }
    let rest = rest.trim_start();
    let (name, value) = rest.split_once('=')?;
    if !is_upper_ident(name) {
        return None;
    }
    let is_secret = name.contains("KEY")
        || name.contains("TOKEN")
        || name.contains("SECRET")
        || name.contains("PASSWORD");
    if !is_secret {
        return None;
    }
    Some((name.to_owned(), value.trim().to_owned()))
}

/// Parses `^(?:export\s+)?([A-Z0-9_]+)=`.
fn parse_stored_secret_name(trimmed: &str) -> Option<String> {
    let rest = if let Some(after) = trimmed.strip_prefix("export") {
        if after.chars().next().is_some_and(char::is_whitespace) {
            after.trim_start()
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    let (name, _) = rest.split_once('=')?;
    if !is_upper_ident(name) {
        return None;
    }
    Some(name.to_owned())
}

fn is_upper_ident(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

fn format_unix_mode(perm: u32) -> String {
    let mut out = String::with_capacity(10);
    out.push('-');
    for shift in [6, 3, 0] {
        let bits = (perm >> shift) & 0o7;
        out.push(if bits & 4 != 0 { 'r' } else { '-' });
        out.push(if bits & 2 != 0 { 'w' } else { '-' });
        out.push(if bits & 1 != 0 { 'x' } else { '-' });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exported_secret_parser_matches_go_rules() {
        assert_eq!(
            parse_exported_secret("  export GITLAB_ACCESS_TOKEN=glpat-123  "),
            Some(("GITLAB_ACCESS_TOKEN".into(), "glpat-123".into()))
        );
        assert_eq!(parse_exported_secret("export PATH=/usr/bin"), None);
        assert_eq!(parse_exported_secret("# export SECRET_KEY=1"), None);
        assert_eq!(parse_exported_secret("GITLAB_ACCESS_TOKEN=1"), None);
    }

    #[test]
    fn stored_secret_name_and_mode_formatting() {
        assert_eq!(
            parse_stored_secret_name("export SOMEWHERE_DB_PASSWORD=secret"),
            Some("SOMEWHERE_DB_PASSWORD".into())
        );
        assert_eq!(
            parse_stored_secret_name("REGISTRY_API_TOKEN=abc"),
            Some("REGISTRY_API_TOKEN".into())
        );
        assert_eq!(parse_stored_secret_name("# comment"), None);
        assert_eq!(format_unix_mode(0o600), "-rw-------");
        assert_eq!(format_unix_mode(0o644), "-rw-r--r--");
    }
}
