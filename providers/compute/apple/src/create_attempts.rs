//! Persistence helpers for Apple machine create-attempt markers.

use std::path::{Path, PathBuf};
use std::sync::PoisonError;

use serde_json::json;
use sw_compute::{Action, AllocationReceipt, ProviderError, reason};
use sw_kernel_types::{Attempt, Disposition};

use crate::instance::Apple;
use crate::tools::Machine;

const MAX_CREATE_ATTEMPT_BYTES: u64 = 256;
const INCOMPLETE_SUFFIX: &str = ":incomplete";
const CREATE_ATTEMPTS_REL_COMPONENTS: &[&str] = &[
    "Library",
    "Application Support",
    "com.apple.container",
    "plugin-state",
    "machine-apiserver",
    "forge-create-attempts",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CreateAttemptMatch {
    Matched,
    Incomplete,
    Unmatched,
}

fn incomplete_key(key: &str) -> String {
    format!("{key}{INCOMPLETE_SUFFIX}")
}

pub(super) fn machine_matches_requested_memory(
    machine: &crate::tools::Machine,
    requested_mib: Option<u32>,
) -> bool {
    match requested_mib {
        None => true,
        Some(mib) => {
            machine
                .memory
                .and_then(|bytes| u32::try_from(bytes >> 20).ok())
                == Some(mib)
        }
    }
}

pub(super) fn attempt_token(attempt: &Attempt) -> String {
    format!("{}:{}", attempt.operation, attempt.restart.get())
}

pub(super) fn create_attempt_key(attempt: &Attempt, action: &Action) -> String {
    format!("{}:{action}", attempt_token(attempt))
}

pub(super) fn create_attempts_path(home: &Path, name: &str) -> Result<PathBuf, String> {
    if name.is_empty() || name == "." || name.contains(['/', '\\', '\0']) || name.contains("..") {
        return Err(format!("invalid machine name for create attempt: {name:?}"));
    }
    let mut cur = home.to_path_buf();
    for component in CREATE_ATTEMPTS_REL_COMPONENTS {
        cur.push(component);
        match std::fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(format!(
                    "refusing symlink parent directory {}",
                    cur.display()
                ));
            }
            Ok(m) if !m.file_type().is_dir() => {
                return Err(format!(
                    "refusing non-directory parent path {}",
                    cur.display()
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "stat create attempts parent {}: {e}",
                    cur.display()
                ));
            }
        }
    }
    Ok(cur.join(format!("{name}.attempt")))
}

fn read_failed(message: String) -> ProviderError {
    ProviderError::Failed {
        reason: reason::SW_PROVIDER_READ_FAILED,
        message,
    }
}

pub(super) fn read_create_attempt(home: &Path, name: &str) -> Result<Option<String>, String> {
    let path = create_attempts_path(home, name)?;
    let Some(bytes) = sw_store::durable::read_bounded_nofollow(&path, MAX_CREATE_ATTEMPT_BYTES)
        .map_err(|e| format!("read create attempt {}: {e}", path.display()))?
    else {
        return Ok(None);
    };
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|e| format!("parse create attempt {}: {e}", path.display()))
}

pub(super) fn write_create_attempt(home: &Path, name: &str, token: &str) -> Result<(), String> {
    let path = create_attempts_path(home, name)?;
    sw_store::durable::replace_private(&path, token.as_bytes())
        .map_err(|e| format!("write create attempt {}: {e}", path.display()))
}

impl Apple {
    pub(super) fn record_create_attempt(
        &self,
        name: &str,
        attempt: &Attempt,
    ) -> Result<(), ProviderError> {
        let Some(home) = self.home.as_deref() else {
            return Ok(());
        };
        let token = attempt_token(attempt);
        let _guard = self.asked.lock().unwrap_or_else(PoisonError::into_inner);
        write_create_attempt(home, name, &token).map_err(read_failed)
    }

    pub(super) fn mark_create_incomplete(&self, name: &str, key: &str, attempt: &Attempt) {
        let mut asked = self.asked.lock().unwrap_or_else(PoisonError::into_inner);
        asked.insert(incomplete_key(key), name.to_owned());
        let Some(home) = self.home.as_deref() else {
            return;
        };
        let token = format!("{}{INCOMPLETE_SUFFIX}", attempt_token(attempt));
        if let Err(err) = write_create_attempt(home, name, &token) {
            tracing::warn!(machine = %name, %err, "failed to mark apple create attempt incomplete");
        }
    }

    pub(super) fn rollback_create_attempt(&self, name: &str, key: Option<&str>) {
        let mut asked = self.asked.lock().unwrap_or_else(PoisonError::into_inner);
        match key {
            Some(k) => {
                asked.remove(k);
                asked.remove(&incomplete_key(k));
            }
            None => {
                let suffix = format!(":{}", Action::CREATE);
                let incomplete_suffix = format!("{suffix}{INCOMPLETE_SUFFIX}");
                asked.retain(|k, v| {
                    !(v == name && (k.ends_with(&suffix) || k.ends_with(&incomplete_suffix)))
                });
            }
        }
        let Some(home) = self.home.as_deref() else {
            return;
        };
        match create_attempts_path(home, name) {
            Ok(path) => {
                if let Err(err) = std::fs::remove_file(&path)
                    && err.kind() != std::io::ErrorKind::NotFound
                {
                    tracing::warn!(machine = %name, %err, "failed to remove apple create attempt marker");
                }
            }
            Err(err) => {
                tracing::warn!(machine = %name, %err, "failed to remove apple create attempt marker");
            }
        }
    }

    pub(super) fn create_attempt_match(
        &self,
        name: &str,
        key: &str,
        attempt: &Attempt,
    ) -> Result<CreateAttemptMatch, ProviderError> {
        let inc_key = incomplete_key(key);
        if let Some(home) = self.home.as_deref() {
            let expected = attempt_token(attempt);
            let expected_incomplete = format!("{expected}{INCOMPLETE_SUFFIX}");
            let asked = self.asked.lock().unwrap_or_else(PoisonError::into_inner);
            if asked.get(&inc_key).map(String::as_str) == Some(name) {
                return Ok(CreateAttemptMatch::Incomplete);
            }
            return Ok(
                match read_create_attempt(home, name)
                    .map_err(read_failed)?
                    .as_deref()
                {
                    Some(token) if token == expected => CreateAttemptMatch::Matched,
                    Some(token) if token == expected_incomplete => CreateAttemptMatch::Incomplete,
                    _ => CreateAttemptMatch::Unmatched,
                },
            );
        }
        let asked = self.asked.lock().unwrap_or_else(PoisonError::into_inner);
        if asked.get(&inc_key).map(String::as_str) == Some(name) {
            Ok(CreateAttemptMatch::Incomplete)
        } else if asked.get(key).map(String::as_str) == Some(name) {
            Ok(CreateAttemptMatch::Matched)
        } else {
            Ok(CreateAttemptMatch::Unmatched)
        }
    }

    pub(super) fn reconcile_create_found(
        &self,
        action: Action,
        name: &str,
        attempt: &Attempt,
        requested_memory_mib: Option<u32>,
        machine: &Machine,
    ) -> Result<Disposition, ProviderError> {
        let key = create_attempt_key(attempt, &action);
        let now = self.tools.now();
        let state = machine.state().to_string();
        match self.create_attempt_match(name, &key, attempt)? {
            CreateAttemptMatch::Matched
                if machine_matches_requested_memory(machine, requested_memory_mib) =>
            {
                let native = json!({"machine": name, "state": state, "at": now});
                let receipt = AllocationReceipt {
                    action,
                    resource: self.resource(machine),
                    repeated: true,
                    native: native.clone(),
                };
                Ok(Disposition::Completed {
                    outcome: receipt.receipt(&self.id),
                    observation: self.observation(native),
                })
            }
            CreateAttemptMatch::Incomplete => Ok(Disposition::Unknown {
                observation: self.observation(json!({
                    "machine": name,
                    "state": state,
                    "at": now,
                    "reason": format!(
                        "{} lists {name}, but attempt {} failed set_memory and rollback delete",
                        self.id, attempt_token(attempt)
                    ),
                })),
            }),
            CreateAttemptMatch::Matched => Ok(Disposition::Unknown {
                observation: self.observation(json!({
                    "machine": name,
                    "state": state,
                    "memory_mib": machine.memory.map(|b| b >> 20),
                    "requested_memory_mib": requested_memory_mib,
                    "at": now,
                    "reason": format!(
                        "{} lists {name} with {:?} MiB, not requested {:?} MiB",
                        self.id,
                        machine.memory.map(|b| b >> 20),
                        requested_memory_mib
                    ),
                })),
            }),
            CreateAttemptMatch::Unmatched => Ok(Disposition::Unknown {
                observation: self.observation(json!({
                    "machine": name,
                    "state": state,
                    "at": now,
                    "reason": format!(
                        "{} lists {name}, but attempt {} is not recorded as its creator",
                        self.id, attempt_token(attempt)
                    ),
                })),
            }),
        }
    }
}
