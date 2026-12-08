//! `Stage::Credentials`: pushes host credential copies into a mount-less guest over
//! `Executor::run` with `credentials: true` (port of `cli/internal/machine/credentials.go`).

use std::path::PathBuf;

use serde_json::{Map, json};
use sw_compute::{Executor, OperationContext, ProviderError, reason};

use crate::stages::guest_io;
use crate::stages::profile::{GuestProfile, ProvisionFlow};
use crate::stages::repositories;
use crate::stages::{LifecycleRequest, Stage, StageReport};

const AGENT_TOKEN_FILE: &str = ".config/somewhere/agent-tokens.env";

struct CredentialFile {
    host: PathBuf,
    guest: &'static str,
    mode: u32,
    agent: bool,
}

fn default_credential_files(profile: &GuestProfile) -> Vec<CredentialFile> {
    let home = &profile.home_dir;
    vec![
        CredentialFile {
            host: home.join(".config/somewhere/secrets.env"),
            guest: ".config/somewhere/secrets.env",
            mode: 0o600,
            agent: false,
        },
        CredentialFile {
            host: profile.env_file.clone(),
            guest: ".config/somewhere/.env",
            mode: 0o600,
            agent: false,
        },
        CredentialFile {
            host: home.join(".ssh/id_ed25519"),
            guest: ".ssh/id_ed25519",
            mode: 0o600,
            agent: false,
        },
        CredentialFile {
            host: home.join(".ssh/id_ed25519.pub"),
            guest: ".ssh/id_ed25519.pub",
            mode: 0o644,
            agent: false,
        },
        CredentialFile {
            host: home.join(".ssh/id_ed25519.pub"),
            guest: ".ssh/authorized_keys",
            mode: 0o600,
            agent: false,
        },
        CredentialFile {
            host: home.join(AGENT_TOKEN_FILE),
            guest: AGENT_TOKEN_FILE,
            mode: 0o600,
            agent: true,
        },
    ]
}

fn is_shell_identifier(key: &str) -> bool {
    let mut bytes = key.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Drops assignments whose key is not a valid POSIX shell identifier so guest login shells
/// never echo a secret line on syntax error.
pub(crate) fn sanitise_env_bytes(raw: &[u8]) -> (Vec<u8>, Vec<String>) {
    let text = String::from_utf8_lossy(raw);
    let mut kept: Vec<&str> = Vec::new();
    let mut dropped: Vec<String> = Vec::new();
    for line in text.split('\n') {
        let trimmed = line.trim();
        let body = trimmed.strip_prefix("export ").unwrap_or(trimmed);
        if trimmed.is_empty() || trimmed.starts_with('#') {
            kept.push(line);
            continue;
        }
        if let Some((key, _)) = body.split_once('=') {
            let key = key.trim();
            if is_shell_identifier(key) {
                kept.push(line);
            } else {
                dropped.push(key.to_owned());
            }
        } else {
            kept.push(line);
        }
    }
    if dropped.is_empty() {
        return (raw.to_vec(), dropped);
    }
    (kept.join("\n").into_bytes(), dropped)
}

/// Runs `Stage::Credentials`.
pub(crate) async fn run_credentials(
    executor: &dyn Executor,
    profile: &GuestProfile,
    op: &OperationContext,
    request: &LifecycleRequest,
) -> Result<StageReport, ProviderError> {
    let mut result = Map::new();
    result.insert("machine".into(), json!(request.machine));
    let branch = GuestProfile::branch_of(request);
    if profile.flow == ProvisionFlow::PhasedSeed {
        let mut steps =
            repositories::read_provision_steps(executor, profile, op, &request.machine, &branch)
                .await;
        if request.resume && steps.done("credentials", &branch) {
            result.insert("resumed".into(), json!(["credentials"]));
            return Ok(StageReport {
                stage: Stage::Credentials,
                ran: true,
                result,
            });
        }
        if !request.resume {
            steps.clear(&branch);
            let _ = repositories::write_provision_steps(
                executor,
                profile,
                op,
                &request.machine,
                &steps,
            )
            .await;
        }
    }
    if request.no_credentials {
        result.insert("credentials_pushed".into(), json!([]));
        return Ok(StageReport {
            stage: Stage::Credentials,
            ran: true,
            result,
        });
    }
    let guest_home = profile.guest_home();
    let mut to_push: Vec<(String, String, u32, Vec<u8>)> = Vec::new();
    for file in default_credential_files(profile) {
        if file.agent && request.no_agent_credentials {
            continue;
        }
        let Ok(meta) = std::fs::metadata(&file.host) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let raw = std::fs::read(&file.host).map_err(|e| ProviderError::Failed {
            reason: reason::SW_PROVIDER_READ_FAILED,
            message: format!("cannot read {} before pushing: {e}", file.host.display()),
        })?;
        let bytes = if file.guest.ends_with(".env") {
            let (clean, _dropped) = sanitise_env_bytes(&raw);
            clean
        } else {
            raw
        };
        let remote = format!("{guest_home}/{}", file.guest);
        to_push.push((file.guest.to_owned(), remote, file.mode, bytes));
    }
    let mut pushed: Vec<String> = Vec::with_capacity(to_push.len());
    if to_push.len() == 1 {
        let (guest, remote, mode, bytes) = to_push.into_iter().next().expect("single item");
        guest_io::push_file(executor, op, &request.machine, &remote, mode, bytes, true).await?;
        pushed.push(guest);
    } else if to_push.len() > 1 {
        // Batch all credential files into one credential-channel exec using one base64-encoded
        // line per file so pushing 5-6 files incurs one guest round-trip instead of six with zero
        // stdin pipe buffering ambiguity.
        let mut payload: Vec<u8> = Vec::new();
        for (guest, remote, mode, bytes) in to_push {
            use std::io::Write as _;
            let encoded = encode_base64(&bytes);
            let _ = writeln!(payload, "{mode:04o}\t{remote}\t{encoded}");
            pushed.push(guest);
        }
        let batch_script = r#"set -eu
umask 077
while IFS="$(printf '\t')" read -r mode dest b64; do
  [ -n "$dest" ] || continue
  mkdir -p "$(dirname "$dest")"
  tmp="${dest}.forge-tmp.$$"
  if [ -n "$b64" ]; then
    printf '%s' "$b64" | base64 -d > "$tmp"
  else
    : > "$tmp"
  fi
  chmod "$mode" "$tmp"
  mv -f "$tmp" "$dest"
done"#;
        guest_io::run_checked(
            executor,
            op,
            &request.machine,
            vec!["sh".to_owned(), "-c".to_owned(), batch_script.to_owned()],
            std::collections::BTreeMap::new(),
            Some(payload),
            true,
            jiff::SignedDuration::from_mins(2),
            "push credential files",
        )
        .await?;
    }
    pushed.sort();
    if profile.flow == ProvisionFlow::PhasedSeed {
        let mut steps =
            repositories::read_provision_steps(executor, profile, op, &request.machine, &branch)
                .await;
        steps.mark("credentials", profile.clock.now().to_string());
        let _ =
            repositories::write_provision_steps(executor, profile, op, &request.machine, &steps)
                .await;
    }
    result.insert("credentials_pushed".into(), json!(pushed));
    Ok(StageReport {
        stage: Stage::Credentials,
        ran: true,
        result,
    })
}

#[cfg(test)]
mod tests {
    use super::encode_base64;

    #[test]
    fn encode_base64_matches_rfc4648_vectors() {
        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");
        assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(encode_base64(b"A=1\nB=2\n"), "QT0xCkI9Mgo=");
    }
}
