//! Process dump protection, zeroized credentials, temporary access leases, and agent auth.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::OnceLock;

use jiff::Timestamp;
use regex::Regex;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{CoreError, CoreResult};
use crate::fs;

/// Disables core dumps and sets `PR_SET_DUMPABLE = 0` on Linux.
#[cfg(target_os = "linux")]
pub fn protect_process() -> CoreResult<()> {
    use rustix::process::{DumpableBehavior, Resource, Rlimit, set_dumpable_behavior, setrlimit};
    setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
    .map_err(|err| CoreError::Security(format!("setrlimit RLIMIT_CORE=0 failed: {err}")))?;
    set_dumpable_behavior(DumpableBehavior::NotDumpable)
        .map_err(|err| CoreError::Security(format!("PR_SET_DUMPABLE=0 failed: {err}")))?;
    require_protected()
}

/// Checks that core dumps are disabled and the process is not dumpable on Linux.
#[cfg(target_os = "linux")]
pub fn require_protected() -> CoreResult<()> {
    use rustix::process::{DumpableBehavior, Resource, dumpable_behavior, getrlimit};
    let limit = getrlimit(Resource::Core);
    let dumpable = dumpable_behavior()
        .map_err(|err| CoreError::Security(format!("PR_GET_DUMPABLE failed: {err}")))?;
    if dumpable != DumpableBehavior::NotDumpable
        || limit.current != Some(0)
        || limit.maximum != Some(0)
    {
        return Err(CoreError::Security(
            "temporary access requires process dumps to be disabled".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn protect_process() -> CoreResult<()> {
    Err(CoreError::Unsupported("protect_process requires Linux"))
}

#[cfg(not(target_os = "linux"))]
pub fn require_protected() -> CoreResult<()> {
    Err(CoreError::Unsupported("require_protected requires Linux"))
}

/// Zeroized credentials and dotenv parsing helpers (`runtime/internal/credentials`).
pub mod credentials {
    use super::*;

    /// Status summary for a `secrets.env` file, containing names only (never values).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct SecretsStatus {
        pub path: String,
        pub exists: bool,
        pub secure_permissions: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mode: Option<String>,
        pub names: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub missing_recommended: Vec<String>,
    }

    /// Zeroized in-memory key/value credential map.
    #[derive(Default)]
    pub struct SecretStore {
        entries: BTreeMap<String, Zeroizing<String>>,
    }

    impl std::fmt::Debug for SecretStore {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            let keys: Vec<&str> = self.entries.keys().map(String::as_str).collect();
            f.debug_struct("SecretStore").field("keys", &keys).finish()
        }
    }

    impl SecretStore {
        pub fn new() -> Self {
            Self::default()
        }

        pub fn insert(&mut self, key: impl Into<String>, value: Zeroizing<String>) {
            self.entries.insert(key.into(), value);
        }

        pub fn get(&self, key: &str) -> Option<&str> {
            self.entries.get(key).map(|v| v.as_str())
        }

        pub fn len(&self) -> usize {
            self.entries.len()
        }

        pub fn is_empty(&self) -> bool {
            self.entries.is_empty()
        }

        pub fn keys(&self) -> Vec<String> {
            self.entries.keys().cloned().collect()
        }

        /// Parses a dotenv stream, accepting optional `export ` prefix and single/double quotes.
        pub fn parse_dotenv(text: &str) -> Self {
            let mut store = Self::new();
            for raw_line in text.lines() {
                let mut line = raw_line.trim();
                if let Some(rest) = line.strip_prefix("export ") {
                    line = rest.trim();
                }
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let Some((name, value)) = line.split_once('=') else {
                    continue;
                };
                let name = name.trim();
                if !is_valid_env_name(name) {
                    continue;
                }
                let mut value = value.trim();
                if value.len() >= 2
                    && ((value.starts_with('"') && value.ends_with('"'))
                        || (value.starts_with('\'') && value.ends_with('\'')))
                {
                    value = &value[1..value.len() - 1];
                }
                store.insert(name, Zeroizing::new(value.to_owned()));
            }
            store
        }

        /// Merges selected keys from `text` when they are currently empty/absent.
        pub fn merge_missing_dotenv(&mut self, text: &str, allowed_keys: &[&str]) {
            let parsed = Self::parse_dotenv(text);
            for key in allowed_keys {
                let already_set = self
                    .entries
                    .get(*key)
                    .is_some_and(|existing| !existing.is_empty());
                if !already_set && let Some(val) = parsed.entries.get(*key) {
                    self.entries
                        .insert((*key).to_owned(), Zeroizing::new(val.as_str().to_owned()));
                }
            }
        }

        /// Replaces any occurrence of stored secret values (length >= 4) with `[REDACTED]`.
        pub fn redact(&self, text: &str) -> String {
            let mut out = text.to_owned();
            for val in self.entries.values() {
                let s = val.as_str();
                if s.len() >= 4 {
                    out = out.replace(s, "[REDACTED]");
                }
            }
            out
        }

        /// Serializes to `export NAME=value` lines wrapped in `Zeroizing<String>`.
        pub fn to_export_dotenv(&self, generated_at: Option<Timestamp>) -> Zeroizing<String> {
            let mut out = String::new();
            if let Some(ts) = generated_at {
                out.push_str(&format!(
                    "# generated {ts} by sw secrets sync - do not edit\n"
                ));
            }
            for (k, v) in &self.entries {
                out.push_str(&format!("export {k}={}\n", v.as_str()));
            }
            Zeroizing::new(out)
        }
    }

    fn is_valid_env_name(name: &str) -> bool {
        static RE: OnceLock<Regex> = OnceLock::new();
        let re = RE.get_or_init(|| {
            Regex::new(r"^[A-Z0-9_]+$").unwrap_or_else(|err| unreachable!("static regex: {err}"))
        });
        re.is_match(name)
    }

    /// Reads and inspects a `secrets.env` file without returning any secret value.
    pub fn check_secrets_file(path: &Path) -> CoreResult<SecretsStatus> {
        let mut status = SecretsStatus {
            path: path.display().to_string(),
            exists: false,
            secure_permissions: false,
            mode: None,
            names: Vec::new(),
            missing_recommended: Vec::new(),
        };
        let meta = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(CoreError::invalid(
                    "SW_SECRETS_MISSING",
                    "shared secrets.env does not exist",
                ));
            }
            Err(err) => return Err(CoreError::io("stat secrets.env", err)),
        };
        status.exists = true;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let perm = meta.permissions().mode() & 0o777;
            status.mode = Some(format!("{perm:o}"));
            status.secure_permissions = perm == 0o600;
        }
        #[cfg(not(unix))]
        {
            let _ = meta;
            status.secure_permissions = true;
        }
        let raw = Zeroizing::new(fs::read_regular_bounded(path, 1 << 20)?);
        let text = std::str::from_utf8(&raw)
            .map_err(|_| CoreError::invalid("SW_SECRETS_INVALID", "secrets.env must be UTF-8"))?;
        let store = SecretStore::parse_dotenv(text);
        status.names = store.keys();
        for recommended in ["GITHUB_TOKEN", "GITLAB_ACCESS_TOKEN"] {
            if store.get(recommended).is_none() {
                status.missing_recommended.push(recommended.to_owned());
            }
        }
        if !status.secure_permissions {
            return Err(CoreError::invalid(
                "SW_SECRETS_PERMISSIONS_UNSAFE",
                "secrets.env permissions must be 0600",
            ));
        }
        Ok(status)
    }
}

/// Temporary access lease validation and zeroized secret wrapper (`runtime/internal/temporaryaccess`).
pub mod temporaryaccess {
    use super::*;

    /// A time-bounded access lease carrying zeroized secret bytes.
    pub struct TemporaryAccessLease {
        pub lease_id: String,
        pub issued_at: Timestamp,
        pub expires_at: Timestamp,
        secret: Zeroizing<Vec<u8>>,
    }

    impl std::fmt::Debug for TemporaryAccessLease {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("TemporaryAccessLease")
                .field("lease_id", &self.lease_id)
                .field("issued_at", &self.issued_at)
                .field("expires_at", &self.expires_at)
                .field("secret_len", &self.secret.len())
                .finish()
        }
    }

    impl TemporaryAccessLease {
        pub fn new(
            lease_id: impl Into<String>,
            issued_at: Timestamp,
            expires_at: Timestamp,
            secret: Vec<u8>,
        ) -> CoreResult<Self> {
            let lease_id = lease_id.into();
            if lease_id.is_empty() {
                return Err(CoreError::invalid(
                    "SW_TEMP_ACCESS_INVALID",
                    "temporary access lease_id must not be empty",
                ));
            }
            if expires_at <= issued_at {
                return Err(CoreError::invalid(
                    "SW_TEMP_ACCESS_INVALID",
                    "temporary access lease expires_at must be after issued_at",
                ));
            }
            Ok(Self {
                lease_id,
                issued_at,
                expires_at,
                secret: Zeroizing::new(secret),
            })
        }

        /// Returns true if the lease is valid at `now`.
        pub fn is_valid_at(&self, now: Timestamp) -> bool {
            now >= self.issued_at && now < self.expires_at
        }

        /// Borrows the secret only if the lease is valid at `now`.
        pub fn secret_at(&self, now: Timestamp) -> CoreResult<&[u8]> {
            if !self.is_valid_at(now) {
                return Err(CoreError::Security(format!(
                    "temporary access lease {} is not valid at {now}",
                    self.lease_id
                )));
            }
            Ok(self.secret.as_slice())
        }
    }
}

/// Embedded coding-agent credential catalog and helpers (`runtime/internal/agentauth`).
pub mod agentauth {
    use super::*;

    /// Embedded `stores.json` catalog.
    pub const STORES_JSON: &str = include_str!("../assets/stores.json");

    /// Embedded `credentials.py` host/guest credential helper script.
    pub const CREDENTIALS_PY: &str = include_str!("../assets/credentials.py");

    /// Embedded `seedcheck.py` seed cleanliness verification script.
    pub const SEEDCHECK_PY: &str = include_str!("../assets/seedcheck.py");

    /// Guest path relative to home for static agent tokens.
    pub const TOKEN_FILE: &str = ".config/somewhere/agent-tokens.env";

    /// One supported coding-agent credential store.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct StoreEntry {
        pub name: String,
        pub path: String,
        pub kind: String,
    }

    /// Public result metadata for a credential sync/check (never contains secret values).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct AuthResult {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub machine: Option<String>,
        pub agent: String,
        pub state: String,
        pub message: String,
    }

    /// Parses the embedded `stores.json` registry.
    pub fn stores() -> CoreResult<Vec<StoreEntry>> {
        let entries: Vec<StoreEntry> = serde_json::from_str(STORES_JSON)?;
        if entries.is_empty() {
            return Err(CoreError::invalid(
                "SW_AUTH_CATALOG_INVALID",
                "embedded agent credential catalog is empty",
            ));
        }
        Ok(entries)
    }

    /// Lists supported agent names in catalog order.
    pub fn agents() -> CoreResult<Vec<String>> {
        Ok(stores()?.into_iter().map(|entry| entry.name).collect())
    }

    /// Looks up one store entry by agent name.
    pub fn find_store(name: &str) -> CoreResult<Option<StoreEntry>> {
        Ok(stores()?.into_iter().find(|entry| entry.name == name))
    }

    /// Lists private guest store paths (including SQLite sidecars) beneath `home`.
    pub fn paths_for_home(home: &str) -> CoreResult<Vec<String>> {
        let base = home.trim_end_matches('/');
        let mut out = vec![format!("{base}/{TOKEN_FILE}")];
        for entry in stores()? {
            let file = format!("{base}/{}", entry.path);
            out.push(file.clone());
            if entry.kind == "sqlite" {
                for suffix in ["-wal", "-shm", "-journal"] {
                    out.push(format!("{file}{suffix}"));
                }
            }
        }
        Ok(out)
    }

    /// Validates that every selected agent name exists in the embedded store registry.
    pub fn validate_selection(selected: &[String]) -> CoreResult<()> {
        let supported = agents()?;
        for name in selected {
            if !supported.iter().any(|item| item == name) {
                return Err(CoreError::invalid(
                    "SW_AUTH_AGENT_INVALID",
                    format!("agent must be one of: {}", supported.join(", ")),
                ));
            }
        }
        Ok(())
    }
}
