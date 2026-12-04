//! Built-in Tier 1 secret provider adapters: `1password`, `bitwarden`, `keychain` (macOS),
//! `secret-service` (Linux), and `env-file`.

mod bitwarden;
mod env_file;
mod onepassword;
mod os_keyring;

pub(crate) use bitwarden::BitwardenProvider;
pub(crate) use env_file::EnvFileProvider;
pub(crate) use onepassword::OnePasswordProvider;
pub(crate) use os_keyring::{KeychainProvider, SecretServiceProvider};

use jiff::SignedDuration;
use sw_compute::{Clock, ProcessError, ProcessOutput, ProcessRequest, SecretKind};
use sw_config::SecretBindingKind;

use crate::failure::SecretError;

const PROVIDER_TIMEOUT: SignedDuration = SignedDuration::from_secs(60);
const PROVIDER_OUTPUT_CAP: usize = 256 << 10;
const PROVIDER_LIST_OUTPUT_CAP: usize = 16 << 20;

pub(super) fn req(program: &str, args: Vec<String>) -> ProcessRequest {
    ProcessRequest {
        program: program.into(),
        args,
        stdin: None,
        timeout: PROVIDER_TIMEOUT,
        output_cap: PROVIDER_OUTPUT_CAP,
    }
}

pub(super) fn req_list(program: &str, args: Vec<String>) -> ProcessRequest {
    ProcessRequest {
        program: program.into(),
        args,
        stdin: None,
        timeout: PROVIDER_TIMEOUT,
        output_cap: PROVIDER_LIST_OUTPUT_CAP,
    }
}

/// Strips leading Go/1Password CLI `[ERROR] YYYY/MM/DD HH:MM:SS ` log prefixes from a line.
pub(super) fn strip_cli_log_prefix(line: &str) -> &str {
    let trimmed = line.trim();
    let Some(rest) = trimmed
        .strip_prefix("[ERROR]")
        .or_else(|| trimmed.strip_prefix("[WARN]"))
    else {
        return trimmed;
    };
    let rest = rest.trim_start();
    // Match `YYYY/MM/DD HH:MM:SS ` (19 chars + space).
    let bytes = rest.as_bytes();
    if bytes.len() >= 20
        && bytes[4] == b'/'
        && bytes[7] == b'/'
        && bytes[10] == b' '
        && bytes[13] == b':'
        && bytes[16] == b':'
    {
        return rest[19..].trim_start();
    }
    rest
}

pub(super) fn first_stderr_line(output: &ProcessOutput) -> String {
    let text = String::from_utf8_lossy(&output.stderr);
    let lines: Vec<&str> = text
        .lines()
        .map(strip_cli_log_prefix)
        .filter(|line| !line.is_empty())
        .take(3)
        .collect();
    if lines.is_empty() {
        return "command exited without an error message".into();
    }
    lines.join(" ").chars().take(320).collect()
}

pub(super) fn totp_ttl(clock: &dyn Clock) -> Option<u32> {
    let secs = clock.now().as_second();
    if secs < 0 {
        return None;
    }
    let rem = 30 - (secs % 30);
    u32::try_from(rem).ok()
}

pub(super) fn map_kind(kind: SecretBindingKind) -> SecretKind {
    match kind {
        SecretBindingKind::Secret => SecretKind::Secret,
        SecretBindingKind::Otp => SecretKind::Otp,
        SecretBindingKind::UsernamePassword => SecretKind::UsernamePassword,
        SecretBindingKind::SshKey => SecretKind::SshKey,
        SecretBindingKind::CertBundle => SecretKind::CertBundle,
    }
}

pub(super) fn classify_process_err(provider: &str, err: &ProcessError) -> SecretError {
    match err {
        ProcessError::Spawn { program, .. } => SecretError::ProviderUnavailable {
            provider: provider.to_owned(),
            message: format!("{program} is not installed"),
        },
        ProcessError::Timeout { program, .. } => SecretError::ProviderLocked {
            provider: provider.to_owned(),
            message: format!(
                "{program} timed out waiting for unlock or authorization; approve any prompt in the app and retry"
            ),
        },
        other => SecretError::ProviderUnavailable {
            provider: provider.to_owned(),
            message: other.to_string(),
        },
    }
}
