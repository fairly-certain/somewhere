//! Short-lived Google Cloud OAuth2 bearer token lookup for `forged`'s broker secret reader.
//!
//! A destination using `credential: gcp_bearer` may name `account: gcloud` (the active
//! `gcloud` login, or `GCP_ACCESS_TOKEN` when set in the daemon environment) or
//! `account: gcloud:<account-email>` to pin a specific Google account. The broker caches the
//! fetched token for 5 minutes via `Credential::GcpBearer`'s TTL.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use sw_compute::{ProcessError, SecretReader};
use sw_family_accounts::store::Store;
use sw_family_accounts::values::Environment;
use sw_kernel::EffectFuture;

/// Strictly allowlisted environment variables passed to context-pinned `gcloud` subprocesses.
/// Clearing everything else prevents ambient `CLOUDSDK_AUTH_ACCESS_TOKEN`,
/// `CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE`, `CLOUDSDK_AUTH_ACCESS_TOKEN_FILE`,
/// `CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT`, `CLOUDSDK_CONFIG`, `GOOGLE_APPLICATION_CREDENTIALS`,
/// or `GCP_ACCESS_TOKEN` from overriding the context-pinned identity.
const PINNED_GCLOUD_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "TMPDIR",
    "TERM",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "CLOUDSDK_PYTHON",
];

/// Resolves the `gcloud` executable from `PATH` or standard user/system install locations
/// so `swd` under a minimal systemd/launchd `PATH` matches `sw provider setup` and `sw doctor`.
fn resolve_gcloud_binary() -> PathBuf {
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("gcloud");
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        for rel in [".local/bin/gcloud", "google-cloud-sdk/bin/gcloud"] {
            let candidate = home.join(rel);
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    for sys in ["/opt/homebrew/bin/gcloud", "/usr/local/bin/gcloud"] {
        let candidate = PathBuf::from(sys);
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from("gcloud")
}

/// Context-bound options constraining how `gcloud auth print-access-token` runs.
#[derive(Debug, Clone, Copy, Default)]
pub struct GcpTokenOptions<'a> {
    /// Expected Google account email from `contexts.<ctx>.integrations.gcp_account`.
    pub pinned_account: Option<&'a str>,
    /// Isolated `CLOUDSDK_CONFIG` directory from `contexts.<ctx>.integrations.gcp_config_dir`.
    pub config_dir: Option<&'a Path>,
    /// Context label used in actionable error messages.
    pub context_name: Option<&'a str>,
    /// When `true`, never fall back to ambient `GCP_ACCESS_TOKEN` env/dotenv.
    pub reject_ambient_env_token: bool,
}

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
    fetch_with_options(name, environment, GcpTokenOptions::default()).await
}

/// Resolves the effective `--account` argument, enforcing context pinning fail-closed.
fn resolve_effective_account<'a>(
    name: &'a str,
    options: &GcpTokenOptions<'a>,
) -> Result<Option<&'a str>, String> {
    let requested = parse_account(name)?;
    let pinned = options
        .pinned_account
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(pinned_acct) = pinned {
        if !sw_config::valid_gcp_account(pinned_acct) {
            return Err(format!(
                "invalid pinned gcp_account {pinned_acct:?}; expected a Google account email without flags or spaces"
            ));
        }
        if let Some(req_acct) = requested
            && !req_acct.eq_ignore_ascii_case(pinned_acct)
        {
            let ctx = options.context_name.unwrap_or("default");
            return Err(format!(
                "gcloud account {req_acct:?} does not match context {ctx:?} pinned gcp_account {pinned_acct:?}"
            ));
        }
        return Ok(Some(pinned_acct));
    }
    Ok(requested)
}

#[expect(
    clippy::disallowed_methods,
    reason = "debt(process): swd refreshes short-lived GCP OAuth tokens via host gcloud CLI"
)]
fn build_gcloud_command(
    account: Option<&str>,
    options: &GcpTokenOptions<'_>,
) -> tokio::process::Command {
    let mut args = vec![
        "auth".to_owned(),
        "print-access-token".to_owned(),
        "--quiet".to_owned(),
    ];
    if let Some(acct) = account {
        args.push(format!("--account={acct}"));
    }
    let mut command = tokio::process::Command::new(resolve_gcloud_binary());
    let pinned =
        options.reject_ambient_env_token || options.config_dir.is_some() || account.is_some();
    if pinned {
        command.env_clear();
        for key in PINNED_GCLOUD_ENV_ALLOWLIST {
            if let Some(val) = std::env::var_os(key) {
                command.env(key, val);
            }
        }
    }
    command
        .args(&args)
        .env("CLOUDSDK_CORE_DISABLE_PROMPTS", "1")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    if let Some(dir) = options.config_dir {
        command.env("CLOUDSDK_CONFIG", dir);
    }
    command
}

/// Persisted gcloud `[auth]` properties that override `--account` even when the environment
/// is cleared (`googlecloudsdk/core/credentials/store.py`).
const FORBIDDEN_GCLOUD_AUTH_KEYS: &[&str] = &[
    "impersonate_service_account",
    "access_token_file",
    "credential_file_override",
];

/// Rejects any persisted gcloud configuration inside `config_dir` that sets auth override
/// properties capable of hijacking the pinned `--account`.
fn reject_persisted_auth_overrides(config_dir: &Path) -> Result<(), String> {
    let active_name = std::fs::read_to_string(config_dir.join("active_config"))
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "default".to_owned());
    let cfg_path = config_dir
        .join("configurations")
        .join(format!("config_{active_name}"));
    let Ok(contents) = std::fs::read_to_string(&cfg_path) else {
        return Ok(());
    };
    let mut in_auth = false;
    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_auth = line[1..line.len() - 1].trim().eq_ignore_ascii_case("auth");
            continue;
        }
        if !in_auth {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if !val.is_empty() && FORBIDDEN_GCLOUD_AUTH_KEYS.contains(&key.as_str()) {
                return Err(format!(
                    "gcloud configuration {} sets auth/{key}, which overrides the pinned account; unset it before using this context",
                    cfg_path.display()
                ));
            }
        }
    }
    Ok(())
}

/// Fetches a short-lived GCP OAuth2 bearer token using explicit context-scoped constraints.
pub async fn fetch_with_options(
    name: &str,
    environment: &Arc<dyn Environment>,
    options: GcpTokenOptions<'_>,
) -> Result<Vec<u8>, ProcessError> {
    let fail = |message: String| ProcessError::Spawn {
        program: "gcloud".to_owned(),
        message,
    };
    let account = resolve_effective_account(name, &options).map_err(fail)?;
    let pinned_context = options.reject_ambient_env_token
        || options.pinned_account.is_some()
        || options.config_dir.is_some();
    if let Some(dir) = options.config_dir {
        if !dir.is_dir() {
            let ctx = options.context_name.unwrap_or("default");
            return Err(fail(format!(
                "isolated gcloud config directory {} for context {:?} does not exist (run `sw provider setup gcp --context {ctx}`)",
                dir.display(),
                ctx
            )));
        }
        reject_persisted_auth_overrides(dir).map_err(fail)?;
    } else if pinned_context && let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        reject_persisted_auth_overrides(&home.join(".config").join("gcloud")).map_err(fail)?;
    }
    if !pinned_context
        && account.is_none()
        && let Some(token) = environment
            .var("GCP_ACCESS_TOKEN")
            .or_else(|| environment.dotenv("GCP_ACCESS_TOKEN"))
            .map(|t| t.trim().to_owned())
            .filter(|t| !t.is_empty())
    {
        return Ok(token.into_bytes());
    }
    let mut command = build_gcloud_command(account, &options);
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
        let hint = match options.context_name {
            Some(ctx) if pinned_context => {
                format!("run `sw provider setup gcp --context {ctx}`")
            }
            _ => "run `gcloud auth login` or `sw accounts login gcloud`".to_owned(),
        };
        return Err(fail(format!("{first_line} ({hint})")));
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

    #[test]
    fn context_pinning_enforces_account_match_and_strips_ambient_env() {
        let opts = GcpTokenOptions {
            pinned_account: Some("work@example.com"),
            config_dir: Some(Path::new("/tmp/sw-ctx-work-gcloud")),
            context_name: Some("work"),
            reject_ambient_env_token: true,
        };
        assert_eq!(
            resolve_effective_account("gcloud", &opts),
            Ok(Some("work@example.com"))
        );
        assert_eq!(
            resolve_effective_account("gcloud:WORK@example.com", &opts),
            Ok(Some("work@example.com"))
        );
        let mismatch = resolve_effective_account("gcloud:personal@gmail.com", &opts).unwrap_err();
        assert!(mismatch.contains("does not match context"));

        let cmd = build_gcloud_command(Some("work@example.com"), &opts);
        let std_cmd = cmd.as_std();
        let args: Vec<_> = std_cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            vec![
                "auth",
                "print-access-token",
                "--quiet",
                "--account=work@example.com"
            ]
        );
        let envs: std::collections::BTreeMap<String, Option<String>> = std_cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|val| val.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert_eq!(
            envs.get("CLOUDSDK_CONFIG"),
            Some(&Some("/tmp/sw-ctx-work-gcloud".to_owned()))
        );
        assert_eq!(
            envs.get("CLOUDSDK_CORE_DISABLE_PROMPTS"),
            Some(&Some("1".to_owned()))
        );
        // Every env var on the cleared command must be in the explicit allowlist or our pinned vars.
        for key in envs.keys() {
            assert!(
                PINNED_GCLOUD_ENV_ALLOWLIST.contains(&key.as_str())
                    || key == "CLOUDSDK_CONFIG"
                    || key == "CLOUDSDK_CORE_DISABLE_PROMPTS",
                "unexpected env var {key:?} leaked into pinned gcloud command"
            );
        }
        for forbidden in [
            "CLOUDSDK_AUTH_ACCESS_TOKEN",
            "CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE",
            "CLOUDSDK_AUTH_ACCESS_TOKEN_FILE",
            "CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT",
            "GOOGLE_APPLICATION_CREDENTIALS",
            "GCP_ACCESS_TOKEN",
        ] {
            assert!(
                !envs.contains_key(forbidden),
                "forbidden ambient var {forbidden} must never appear in pinned gcloud env"
            );
        }
    }

    #[tokio::test]
    async fn pinned_context_rejects_ambient_env_token_and_missing_config_dir() {
        let env: Arc<dyn Environment> = Arc::new(FakeEnv(Some("ya29.ambient-leak".into())));
        let missing = Path::new("/nonexistent/somewhere/context/gcloud/dir");
        let err = fetch_with_options(
            "gcloud",
            &env,
            GcpTokenOptions {
                pinned_account: Some("personal@gmail.com"),
                config_dir: Some(missing),
                context_name: Some("personal"),
                reject_ambient_env_token: true,
            },
        )
        .await
        .expect_err(
            "pinned context must never read ambient GCP_ACCESS_TOKEN or missing config dir",
        );
        assert!(
            err.to_string().contains("does not exist"),
            "unexpected error: {err}"
        );

        // Persisted auth override properties in gcloud config must fail closed.
        let tmp = std::env::temp_dir().join(format!("sw-gcp-override-test-{}", std::process::id()));
        let cfg_dir = tmp.join("configurations");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::write(
            cfg_dir.join("config_default"),
            "[auth]\nimpersonate_service_account = evil@other.iam.gserviceaccount.com\n",
        )
        .unwrap();
        let override_err = reject_persisted_auth_overrides(&tmp).unwrap_err();
        assert!(override_err.contains("auth/impersonate_service_account"));
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
