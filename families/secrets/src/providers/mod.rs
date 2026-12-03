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

const PROVIDER_TIMEOUT: SignedDuration = SignedDuration::from_secs(20);
const PROVIDER_OUTPUT_CAP: usize = 256 << 10;

pub(super) fn req(program: &str, args: Vec<String>) -> ProcessRequest {
    ProcessRequest {
        program: program.into(),
        args,
        stdin: None,
        timeout: PROVIDER_TIMEOUT,
        output_cap: PROVIDER_OUTPUT_CAP,
    }
}

pub(super) fn first_stderr_line(output: &ProcessOutput) -> String {
    String::from_utf8_lossy(&output.stderr)
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("command exited without an error message")
        .chars()
        .take(240)
        .collect()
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
        other => SecretError::ProviderUnavailable {
            provider: provider.to_owned(),
            message: other.to_string(),
        },
    }
}
