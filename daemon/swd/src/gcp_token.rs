//! Short-lived Google Cloud OAuth2 bearer token lookup for `forged`'s broker secret reader.
//!
//! A destination using `credential: gcp_bearer` may name `account: gcloud` (the active
//! `gcloud` login, or `GCP_ACCESS_TOKEN` when set in the daemon environment) or
//! `account: gcloud:<account-email>` to pin a specific Google account. The broker caches the
//! fetched token for 5 minutes via `Credential::GcpBearer`'s TTL.

use std::sync::Arc;

use sw_compute::{ProcessError, SecretReader};
use sw_family_accounts::store::Store;
use sw_family_accounts::values::Environment;
use sw_kernel::EffectFuture;

/// Where a destination's secret is read: an environment variable named in capitals, such as
/// `GITLAB_TOKEN`, from the daemon's environment or the older private `.env` files,
/// `<account>/<field>` from the accounts store, or `gcloud[:<account>]` for short-lived
/// Google Cloud OAuth2 bearer tokens.
#[derive(Debug)]
pub struct HostSecrets {
    pub environment: Arc<dyn Environment>,
    pub store: Arc<dyn Store>,
}

fn environment_name(name: &str) -> bool {
    name.bytes().next().is_some_and(|b| b.is_ascii_uppercase())
        && name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

impl SecretReader for HostSecrets {
    fn secret<'a>(&'a self, name: &'a str) -> EffectFuture<'a, Result<Vec<u8>, ProcessError>> {
        Box::pin(async move {
            let missing = |detail: String| ProcessError::Spawn {
                program: name.to_owned(),
                message: detail,
            };
            if is_gcloud_account(name) {
                return fetch(name, &self.environment).await;
            }
            if environment_name(name) {
                return self
                    .environment
                    .var(name)
                    .or_else(|| self.environment.dotenv(name))
                    .map(String::into_bytes)
                    .ok_or_else(|| {
                        missing("no such environment variable is set for forged".into())
                    });
            }
            let Some((account, field)) = name.split_once('/') else {
                return Err(missing(
                    "an account names an environment variable in capitals, <account>/<field>, or gcloud[:<account>]"
                        .into(),
                ));
            };
            let values = self
                .store
                .get(account, &[field])
                .await
                .map_err(|e| missing(e.to_string()))?;
            values
                .get(field)
                .map(|v| v.as_bytes().to_vec())
                .ok_or_else(|| {
                    missing(format!(
                        "the {} store holds no {field} of {account}",
                        self.store.name()
                    ))
                })
        })
    }
}

/// Whether `name` selects a Google Cloud OAuth2 token (`gcloud` or `gcloud:<account>`).
pub fn is_gcloud_account(name: &str) -> bool {
    name == "gcloud" || name.starts_with("gcloud:")
}

/// Parses an account reference into an optional explicit `--account` value.
fn parse_account(name: &str) -> Result<Option<&str>, String> {
    if name == "gcloud" {
        return Ok(None);
    }
    let Some(account) = name.strip_prefix("gcloud:") else {
        return Err(format!("{name} is not a gcloud account reference"));
    };
    let account = account.trim();
    if account.is_empty()
        || account.starts_with('-')
        || !account
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'@' | b'.' | b'-' | b'_' | b'+'))
    {
        return Err(format!(
            "invalid gcloud account {account:?}; expected an account email without flags or spaces"
        ));
    }
    Ok(Some(account))
}

/// Fetches a short-lived GCP OAuth2 bearer token on the host.
pub async fn fetch(
    name: &str,
    environment: &Arc<dyn Environment>,
) -> Result<Vec<u8>, ProcessError> {
    let fail = |message: String| ProcessError::Spawn {
        program: "gcloud".to_owned(),
        message,
    };
    let account = parse_account(name).map_err(fail)?;
    if account.is_none()
        && let Some(token) = environment
            .var("GCP_ACCESS_TOKEN")
            .or_else(|| environment.dotenv("GCP_ACCESS_TOKEN"))
            .map(|t| t.trim().to_owned())
            .filter(|t| !t.is_empty())
    {
        return Ok(token.into_bytes());
    }
    let mut args = vec![
        "auth".to_owned(),
        "print-access-token".to_owned(),
        "--quiet".to_owned(),
    ];
    if let Some(acct) = account {
        args.push(format!("--account={acct}"));
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "debt(process): forged refreshes short-lived GCP OAuth tokens via host gcloud CLI"
    )]
    let mut command = tokio::process::Command::new("gcloud");
    command
        .args(&args)
        .env("CLOUDSDK_CORE_DISABLE_PROMPTS", "1")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let output = crate::spawn_tokio(&mut command)
        .map_err(|e| fail(format!("could not run gcloud auth print-access-token: {e}")))?
        .wait_with_output()
        .await
        .map_err(|e| fail(format!("could not run gcloud auth print-access-token: {e}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let first_line = stderr
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or("gcloud auth print-access-token failed");
        return Err(fail(format!(
            "{first_line} (run `gcloud auth login` or `sw accounts login gcloud`)"
        )));
    }
    let token = String::from_utf8(output.stdout)
        .map_err(|_| fail("gcloud returned non-UTF-8 token output".into()))?
        .trim()
        .to_owned();
    if token.is_empty() {
        return Err(fail(
            "gcloud returned an empty access token (run `gcloud auth login`)".into(),
        ));
    }
    Ok(token.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct FakeEnv(Option<String>);

    impl Environment for FakeEnv {
        fn var(&self, name: &str) -> Option<String> {
            (name == "GCP_ACCESS_TOKEN")
                .then(|| self.0.clone())
                .flatten()
        }

        fn dotenv(&self, _name: &str) -> Option<String> {
            None
        }
    }

    #[test]
    fn validates_gcloud_account_references() {
        assert!(is_gcloud_account("gcloud"));
        assert!(is_gcloud_account("gcloud:dev@example.com"));
        assert!(!is_gcloud_account("GCP_ACCESS_TOKEN"));
        assert_eq!(parse_account("gcloud"), Ok(None));
        assert_eq!(
            parse_account("gcloud:dev@example.com"),
            Ok(Some("dev@example.com"))
        );
        assert!(parse_account("gcloud:").is_err());
        assert!(parse_account("gcloud:--project=evil").is_err());
        assert!(parse_account("gcloud:has space").is_err());
    }

    #[tokio::test]
    async fn honors_gcp_access_token_env_override() {
        let env: Arc<dyn Environment> = Arc::new(FakeEnv(Some("ya29.test-token\n".into())));
        let token = fetch("gcloud", &env).await.expect("env override");
        assert_eq!(token, b"ya29.test-token");
    }
}
