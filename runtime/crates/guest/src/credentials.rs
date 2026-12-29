//! Private guest credential policy and zeroized credential delivery.
//!
//! Mirrors `runtime/internal/guestcredentials/policy.go` and adds strict target,
//! environment, and path validation plus zeroized wire delivery over guest control.

use std::collections::BTreeMap;
use std::fmt;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sw_machined_core::security::agentauth;
use zeroize::Zeroizing;

use crate::control::{GuestClient, PROTOCOL_VERSION, PingResult};
use crate::{GuestError, GuestResult};

const MAX_CREDENTIAL_BYTES: usize = 1 << 20;

/// Lists private guest files delivered by credential synchronisation for `home`.
///
/// Matches Go's `guestcredentials.Copies(home)`.
pub fn credential_copies(home: &str) -> GuestResult<Vec<String>> {
    validate_home_path(home)?;
    let base = home.trim_end_matches('/');
    let mut files = vec![
        format!("{base}/.config/somewhere/secrets.env"),
        format!("{base}/.config/somewhere/.env"),
        format!("{base}/.config/somewhere/db-refresh.env"),
        format!("{base}/.ssh/id_ed25519"),
        format!("{base}/.ssh/id_ed25519.pub"),
        format!("{base}/.ssh/authorized_keys"),
        format!("{base}/.config/glab-cli/config.yml"),
        format!("{base}/.aws/credentials"),
    ];
    files.extend(agentauth::paths_for_home(base)?);
    Ok(files)
}

/// Command specification returned by [`base_check_commands`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseCheckCommand {
    pub program: String,
    pub args: Vec<String>,
    pub home: String,
    pub checked_paths: Vec<String>,
}

/// Builds the isolated `/usr/bin/python3 -I` credential-presence checks for both
/// `/home/<user>` and `/root`, matching Go's `guestcredentials.BaseChecks(user)`.
pub fn base_check_commands(user: &str) -> GuestResult<Vec<BaseCheckCommand>> {
    validate_guest_user(user)?;
    let mut commands = Vec::with_capacity(2);
    for home in [format!("/home/{user}"), "/root".to_owned()] {
        let mut files = credential_copies(&home)?;
        for extra in [
            "/.aws/config",
            "/.aws/sso/cache",
            "/.aws/cli/cache",
            "/.ssh/id_rsa",
            "/.ssh/id_ecdsa",
            "/.ssh/id_dsa",
            "/.git-credentials",
            "/.netrc",
            "/.npmrc",
            "/.pgpass",
            "/.docker/config.json",
            "/.config/containers/auth.json",
            "/.kube/config",
        ] {
            files.push(format!("{home}{extra}"));
        }
        let args = vec![
            "-I".to_owned(),
            "-c".to_owned(),
            agentauth::SEEDCHECK_PY.to_owned(),
            home.clone(),
            serde_json::to_string(&files)?,
        ];
        commands.push(BaseCheckCommand {
            program: "/usr/bin/python3".to_owned(),
            args,
            home,
            checked_paths: files,
        });
    }
    Ok(commands)
}

/// Allowlisted credential targets inside a guest home directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialTarget {
    SecretsEnv,
    DotEnv,
    DbRefreshEnv,
    SshPrivateKey,
    SshPublicKey,
    SshAuthorizedKeys,
    GlabConfig,
    AwsCredentials,
    AgentTokens,
    AgentStore(String),
}

impl CredentialTarget {
    /// Resolves this target to its canonical absolute path beneath `home`.
    pub fn resolve_path(&self, home: &str) -> GuestResult<String> {
        validate_home_path(home)?;
        let base = home.trim_end_matches('/');
        let rel = match self {
            Self::SecretsEnv => ".config/somewhere/secrets.env".to_owned(),
            Self::DotEnv => ".config/somewhere/.env".to_owned(),
            Self::DbRefreshEnv => ".config/somewhere/db-refresh.env".to_owned(),
            Self::SshPrivateKey => ".ssh/id_ed25519".to_owned(),
            Self::SshPublicKey => ".ssh/id_ed25519.pub".to_owned(),
            Self::SshAuthorizedKeys => ".ssh/authorized_keys".to_owned(),
            Self::GlabConfig => ".config/glab-cli/config.yml".to_owned(),
            Self::AwsCredentials => ".aws/credentials".to_owned(),
            Self::AgentTokens => agentauth::TOKEN_FILE.to_owned(),
            Self::AgentStore(name) => {
                let entry = agentauth::find_store(name)?.ok_or_else(|| {
                    GuestError::invalid(
                        "SW_CREDENTIAL_AGENT_UNKNOWN",
                        format!("unknown coding-agent credential store: {name}"),
                    )
                })?;
                entry.path
            }
        };
        Ok(format!("{base}/{rel}"))
    }

    /// Returns the required restrictive permission bits for this target.
    pub fn file_mode(&self) -> u32 {
        match self {
            Self::SshPublicKey => 0o644,
            _ => 0o600,
        }
    }
}

/// Returns true iff `target` is an exact allowlisted credential copy beneath `home`.
pub fn is_allowed_credential_path(home: &str, target: &str) -> bool {
    let Ok(copies) = credential_copies(home) else {
        return false;
    };
    copies.iter().any(|allowed| allowed == target)
}

/// Validates that `target` is a clean absolute path inside `home` and in the allowlist.
pub fn validate_credential_path(home: &str, target: &str) -> GuestResult<()> {
    validate_home_path(home)?;
    crate::files::validate_guest_abs_path(target)?;
    if !is_allowed_credential_path(home, target) {
        return Err(GuestError::invalid(
            "SW_CREDENTIAL_PATH_DENIED",
            format!("credential destination is not allowlisted: {target}"),
        ));
    }
    Ok(())
}

/// Validates an ASCII POSIX environment variable name (`[A-Z_][A-Z0-9_]*`).
pub fn validate_env_name(name: &str) -> GuestResult<()> {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return Err(GuestError::invalid(
            "SW_CREDENTIAL_ENV_INVALID",
            "environment variable name must not be empty",
        ));
    };
    if !matches!(first, b'A'..=b'Z' | b'_')
        || !bytes.all(|b| matches!(b, b'A'..=b'Z' | b'0'..=b'9' | b'_'))
    {
        return Err(GuestError::invalid(
            "SW_CREDENTIAL_ENV_INVALID",
            format!("invalid environment variable name: {name}"),
        ));
    }
    Ok(())
}

/// Validates and rejects dangerous or control-bearing environment entries.
pub fn sanitize_env_map(
    raw: &BTreeMap<String, Zeroizing<String>>,
) -> GuestResult<BTreeMap<String, Zeroizing<String>>> {
    let mut out = BTreeMap::new();
    for (name, value) in raw {
        validate_env_name(name)?;
        if matches!(
            name.as_str(),
            "LD_PRELOAD" | "LD_LIBRARY_PATH" | "PATH" | "IFS" | "BASH_ENV" | "ENV"
        ) {
            return Err(GuestError::invalid(
                "SW_CREDENTIAL_ENV_FORBIDDEN",
                format!("forbidden credential environment override: {name}"),
            ));
        }
        if value.contains('\0') || value.contains('\n') || value.contains('\r') {
            return Err(GuestError::invalid(
                "SW_CREDENTIAL_ENV_VALUE",
                format!("environment value for {name} contains forbidden control characters"),
            ));
        }
        out.insert(name.clone(), Zeroizing::new(value.as_str().to_owned()));
    }
    Ok(out)
}

/// Zeroized credential payload envelope; `Debug` never reveals secret bytes.
#[derive(Clone)]
pub enum CredentialPayload {
    Bytes(Zeroizing<Vec<u8>>),
    Text(Zeroizing<String>),
}

impl fmt::Debug for CredentialPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bytes(b) => f
                .debug_struct("CredentialPayload::Bytes")
                .field("len", &b.len())
                .finish(),
            Self::Text(s) => f
                .debug_struct("CredentialPayload::Text")
                .field("len", &s.len())
                .finish(),
        }
    }
}

impl CredentialPayload {
    /// Borrows raw payload bytes for transmission.
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Bytes(b) => b.as_slice(),
            Self::Text(s) => s.as_bytes(),
        }
    }

    /// Returns payload byte length.
    pub fn len(&self) -> usize {
        self.as_bytes().len()
    }

    /// Returns true if the payload is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Request envelope for delivering one zeroized credential to an allowlisted guest target.
pub struct CredentialRequest {
    pub user: String,
    pub home: String,
    pub target: CredentialTarget,
    pub payload: CredentialPayload,
    pub env: BTreeMap<String, Zeroizing<String>>,
    /// Require the guest agent to advertise `process-dumps-disabled-v1`.
    pub require_no_core: bool,
}

impl fmt::Debug for CredentialRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let env_keys: Vec<&str> = self.env.keys().map(String::as_str).collect();
        f.debug_struct("CredentialRequest")
            .field("user", &self.user)
            .field("home", &self.home)
            .field("target", &self.target)
            .field("payload", &self.payload)
            .field("env_keys", &env_keys)
            .field("require_no_core", &self.require_no_core)
            .finish()
    }
}

/// Validates target allowlist, user/home hygiene, payload bounds, and environment safety.
pub fn validate_credential_request(req: &CredentialRequest) -> GuestResult<String> {
    validate_guest_user(&req.user)?;
    let target_path = req.target.resolve_path(&req.home)?;
    validate_credential_path(&req.home, &target_path)?;
    if req.payload.is_empty() || req.payload.len() > MAX_CREDENTIAL_BYTES {
        return Err(GuestError::invalid(
            "SW_CREDENTIAL_SIZE",
            "credential payload must be between 1 byte and 1 MiB",
        ));
    }
    let _ = sanitize_env_map(&req.env)?;
    Ok(target_path)
}

/// Result summary for a completed credential delivery (contains zero secret bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialDeliveryResult {
    pub target_path: String,
    pub bytes_delivered: usize,
    pub mode: u32,
    pub ready: PingResult,
    pub sha256: String,
}

/// Delivers a validated, zeroized credential over `stream` using the fixed guest
/// `receive-file` command without ever writing secrets to host disk.
///
/// The payload buffer and temporary wire copy are wrapped in [`Zeroizing`] and
/// scrubbed immediately on return or error.
pub fn deliver_credential(
    stream: UnixStream,
    req: &CredentialRequest,
    expected_boot_id: &str,
    timeout: Duration,
) -> GuestResult<CredentialDeliveryResult> {
    let target_path = validate_credential_request(req)?;
    let mode = req.target.file_mode();
    let payload = Zeroizing::new(req.payload.as_bytes().to_vec());
    let payload_len = payload.len();
    let sha256 = sw_machined_core::fs::sha256_hex(payload.as_slice());

    let wire_req = sw_guest_protocol::request::Request {
        expected_boot_id: expected_boot_id.to_owned(),
        protocol: PROTOCOL_VERSION,
        method: "exec".to_owned(),
        user: req.user.clone(),
        argv: vec![
            "/usr/local/bin/somewhere".to_owned(),
            "internal".to_owned(),
            "receive-file".to_owned(),
            target_path.clone(),
            "--size".to_owned(),
            payload_len.to_string(),
            "--sha256".to_owned(),
            sha256.clone(),
            "--mode".to_owned(),
            format!("{mode:o}"),
        ],
        ..sw_guest_protocol::request::Request::default()
    };

    let mut client = GuestClient::new(stream, timeout);
    let result = client.execute_zeroized(wire_req, payload, req.require_no_core, 4096)?;
    if result.exit_code != 0 {
        return Err(GuestError::Control(format!(
            "guest credential receiver exited with code {}",
            result.exit_code
        )));
    }
    Ok(CredentialDeliveryResult {
        target_path,
        bytes_delivered: payload_len,
        mode,
        ready: result.ready,
        sha256,
    })
}

fn validate_guest_user(user: &str) -> GuestResult<()> {
    let mut bytes = user.bytes();
    let Some(first) = bytes.next() else {
        return Err(GuestError::invalid(
            "SW_CREDENTIAL_USER_INVALID",
            "guest user must not be empty",
        ));
    };
    if !matches!(first, b'a'..=b'z' | b'_')
        || !bytes.all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
        || user.len() > 32
    {
        return Err(GuestError::invalid(
            "SW_CREDENTIAL_USER_INVALID",
            format!("invalid guest user name: {user}"),
        ));
    }
    Ok(())
}

fn validate_home_path(home: &str) -> GuestResult<()> {
    if home.is_empty()
        || !home.starts_with('/')
        || home == "/"
        || home.contains('\0')
        || home.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(GuestError::invalid(
            "SW_CREDENTIAL_HOME_INVALID",
            format!("invalid guest home path: {home}"),
        ));
    }
    crate::files::validate_guest_abs_path(home)
}
