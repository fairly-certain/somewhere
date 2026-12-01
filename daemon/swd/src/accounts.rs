//! What the accounts family reaches, built here because only the composition root reads the
//! environment and the filesystem: the daemon's environment and the older private `.env`
//! files, the store the configuration chose, HTTPS, the AWS source, the cloud gateway's
//! Google account and the CLI that guest commands run through.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::Deserialize;
use sw_compute::{Clock, ProcessRunner};
use sw_family_accounts::values::Environment;
use sw_family_accounts::web::Https;
use sw_family_accounts::{AwsSource, Family, Reach, StoreChoice, store};

use crate::SwdError;
use crate::config::Config;

/// The daemon's environment, and the older private `.env` files the Go CLI read, in its
/// order: beside the working directory and its parent, the somewhere checkout under the
/// home, and under `SOMEWHERE_MAC_HOME` when a guest names the Mac's home.
#[derive(Debug, Clone)]
pub struct HostEnvironment {
    home: PathBuf,
    secrets_path: PathBuf,
    dotenv: Vec<PathBuf>,
}

impl HostEnvironment {
    pub fn new(home: &Path) -> Self {
        let config_dir = home.join(".config").join("somewhere");
        let secrets_path = config_dir.join("secrets.env");
        let mut dotenv = vec![secrets_path.clone(), config_dir.join("daemon.env")];
        if let Ok(cwd) = std::env::current_dir() {
            dotenv.push(cwd.join(".env"));
            dotenv.push(cwd.join("..").join(".env"));
        }
        dotenv.push(home.join("Development").join("somewhere").join(".env"));
        if let Some(mac) = std::env::var_os("SOMEWHERE_MAC_HOME").filter(|m| !m.is_empty()) {
            dotenv.push(
                PathBuf::from(mac)
                    .join("Development")
                    .join("somewhere")
                    .join(".env"),
            );
        }
        Self {
            home: home.to_owned(),
            secrets_path,
            dotenv,
        }
    }

    /// Context-isolated host environment reading ONLY `<config_dir>/contexts/<context>/secrets.env`
    /// with zero fallback to global `.env` or `~/Development/somewhere/.env`.
    pub fn for_context(home: &Path, context: &str) -> Self {
        let config_dir = home.join(".config").join("somewhere");
        Self::for_context_in(home, &config_dir, context)
    }

    /// Context-isolated host environment rooted at an explicit `config_dir`.
    pub fn for_context_in(home: &Path, config_dir: &Path, context: &str) -> Self {
        let secrets_path = config_dir
            .join("contexts")
            .join(context)
            .join("secrets.env");
        Self {
            home: home.to_owned(),
            secrets_path: secrets_path.clone(),
            dotenv: vec![secrets_path],
        }
    }

    fn secrets_file(&self) -> &Path {
        &self.secrets_path
    }
}

/// `name`'s value in the `.env` text, as the Go reader took it: `export ` and spaces
/// trimmed, comments and blank lines skipped, the first assignment kept.
fn dotenv_value(text: &str, name: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .map(|l| l.strip_prefix("export ").unwrap_or(l).trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.split_once('='))
        .find(|(key, _)| key.trim() == name)
        .map(|(_, value)| {
            let value = value.trim();
            value
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .or_else(|| value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
                .unwrap_or(value)
                .to_owned()
        })
        .filter(|v| !v.is_empty())
}

impl Environment for HostEnvironment {
    fn var(&self, name: &str) -> Option<String> {
        std::env::var(name).ok().filter(|v| !v.is_empty())
    }

    fn dotenv(&self, name: &str) -> Option<String> {
        self.dotenv.iter().find_map(|path| {
            let text = std::fs::read_to_string(path).ok()?;
            dotenv_value(&text, name)
        })
    }

    fn secrets_path(&self) -> String {
        self.secrets_file().display().to_string()
    }

    fn read_shell_profile(&self, name: &str) -> Result<Option<String>, String> {
        let path = self.home.join(name);
        match std::fs::read_to_string(&path) {
            Ok(text) => Ok(Some(text)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("read {}: {e}", path.display())),
        }
    }

    fn read_secrets_file(&self) -> Result<Option<(u32, String)>, String> {
        use std::os::unix::fs::PermissionsExt as _;
        let path = self.secrets_file();
        let meta = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("stat {}: {e}", path.display())),
        };
        let text =
            std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        Ok(Some((meta.permissions().mode(), text)))
    }

    fn write_secrets_file(&self, contents: &str) -> Result<(), String> {
        use std::os::unix::fs::PermissionsExt as _;
        let path = self.secrets_file();
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
        sw_store::durable::replace(path, contents.as_bytes())
            .map_err(|e| format!("write {}: {e}", path.display()))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod {}: {e}", path.display()))
    }
}

/// The cloud gateway's Google account, from the record `sw vpn setup` wrote.
fn gcloud_account(home: &Path) -> Option<String> {
    #[derive(Deserialize)]
    struct Record {
        #[serde(default)]
        account: String,
    }
    let path = home
        .join(".config")
        .join("somewhere")
        .join("work-vpn")
        .join("gcp.json");
    let text = std::fs::read_to_string(path).ok()?;
    let record: Record = serde_json::from_str(&text).ok()?;
    Some(record.account).filter(|a| !a.is_empty())
}

/// Text that is empty counts as unset.
fn set(text: &str) -> Option<String> {
    Some(text.trim().to_owned()).filter(|t| !t.is_empty())
}

/// The store the configuration names: `1password` with its vault, or the Keychain.
pub fn store_choice(config: &Config) -> Result<StoreChoice, SwdError> {
    match config.accounts.store.as_str() {
        "" | "keychain" => Ok(StoreChoice::Keychain),
        "1password" => match set(&config.accounts.op_vault) {
            Some(vault) => Ok(StoreChoice::OnePassword { vault }),
            None => Err(SwdError::Config {
                reason: "SW_CONFIG_VALIDATION_FAILED",
                message: "accounts.op_vault must name a vault when accounts.store is 1password"
                    .into(),
            }),
        },
        other => Err(SwdError::Config {
            reason: "SW_CONFIG_VALIDATION_FAILED",
            message: format!("accounts.store is {other}; it must be keychain or 1password"),
        }),
    }
}

/// Resolves the effective AWS session source from the active context's `integrations`
/// (`aws_profile`, `aws_region`) when set, falling back to top-level `[aws]`.
pub(crate) fn effective_aws_source(config: &Config, config_path: &Path) -> AwsSource {
    let aws = &config.aws;
    let integrations = crate::contexts::active_context(config_path, config, None)
        .ok()
        .and_then(|resolved| resolved.config)
        .and_then(|ctx| ctx.integrations);
    let profile = integrations
        .as_ref()
        .and_then(|i| i.aws_profile.as_deref())
        .and_then(set)
        .or_else(|| set(&aws.profile));
    let region = integrations
        .as_ref()
        .and_then(|i| i.aws_region.as_deref())
        .and_then(set)
        .unwrap_or_else(|| aws.region.trim().to_owned());
    AwsSource {
        profile,
        region,
        ssh: set(&aws.source_ssh),
        file: set(&aws.credentials_file).unwrap_or_else(|| "~/.aws/credentials".into()),
        login_command: aws.login_command.clone(),
    }
}

/// The family over the host: its store, HTTPS, the environment and the AWS source.
pub fn family(
    config: &Config,
    config_path: &Path,
    home: &Path,
    clock: Arc<dyn Clock>,
    runner: Arc<dyn ProcessRunner>,
) -> Result<Family, SwdError> {
    let web = Https::new().map_err(|e| SwdError::Failed(format!("the HTTPS client: {e}")))?;
    let reach = Reach {
        store: store::open(&store_choice(config)?, runner.clone()),
        environment: Arc::new(HostEnvironment::new(home)),
        web: Arc::new(web),
        runner,
        clock,
        aws: effective_aws_source(config, config_path),
        gcloud_account: gcloud_account(home),
        contract_version: sw_contract::CONTRACT_VERSION,
    };
    Ok(Family { reach })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dotenv_value_reads_as_the_go_reader_read_it() {
        let text = "# secrets\nexport GITLAB_URL=https://gitlab.example.com\nJENKINS_USER = \"example\"\nEMPTY=\nJENKINS_USER=second\n";
        assert_eq!(
            dotenv_value(text, "GITLAB_URL").as_deref(),
            Some("https://gitlab.example.com")
        );
        assert_eq!(
            dotenv_value(text, "JENKINS_USER").as_deref(),
            Some("example")
        );
        assert_eq!(dotenv_value(text, "EMPTY"), None);
        assert_eq!(dotenv_value(text, "MISSING"), None);
    }

    #[test]
    fn host_environment_reads_secrets_env_and_daemon_env() {
        let home = tempfile::tempdir().unwrap();
        let cfg = home.path().join(".config").join("somewhere");
        std::fs::create_dir_all(&cfg).unwrap();
        std::fs::write(
            cfg.join("secrets.env"),
            "export BOAT_API_KEY=boat_test_123\n",
        )
        .unwrap();
        std::fs::write(cfg.join("daemon.env"), "EXTRA_TOKEN=extra_456\n").unwrap();
        let env = HostEnvironment::new(home.path());
        assert_eq!(env.dotenv("BOAT_API_KEY").as_deref(), Some("boat_test_123"));
        assert_eq!(env.dotenv("EXTRA_TOKEN").as_deref(), Some("extra_456"));
    }

    #[test]
    fn host_environment_for_context_reads_only_context_secrets_env_with_zero_fallback() {
        let home = tempfile::tempdir().unwrap();
        let cfg = home.path().join(".config").join("somewhere");
        let repo_dir = home.path().join("Development").join("somewhere");
        let ctx_dir = cfg.join("contexts").join("personal");
        std::fs::create_dir_all(&cfg).unwrap();
        std::fs::create_dir_all(&repo_dir).unwrap();
        std::fs::create_dir_all(&ctx_dir).unwrap();

        std::fs::write(cfg.join("secrets.env"), "GLOBAL_SECRET=global_val\n").unwrap();
        std::fs::write(cfg.join("daemon.env"), "DAEMON_SECRET=daemon_val\n").unwrap();
        std::fs::write(repo_dir.join(".env"), "ACME_SECRET=acme_val\n").unwrap();
        std::fs::write(ctx_dir.join("secrets.env"), "PERSONAL_SECRET=ctx_val\n").unwrap();

        let env = HostEnvironment::for_context(home.path(), "personal");
        assert_eq!(env.dotenv("PERSONAL_SECRET").as_deref(), Some("ctx_val"));
        assert_eq!(env.dotenv("GLOBAL_SECRET"), None);
        assert_eq!(env.dotenv("DAEMON_SECRET"), None);
        assert_eq!(env.dotenv("ACME_SECRET"), None);
        assert_eq!(
            env.secrets_path(),
            ctx_dir.join("secrets.env").display().to_string()
        );
    }

    #[test]
    fn the_store_is_the_keychain_unless_1password_names_its_vault() {
        let mut config = Config::default();
        assert_eq!(store_choice(&config).unwrap(), StoreChoice::Keychain);
        config.accounts.store = "1password".into();
        assert!(store_choice(&config).is_err());
        config.accounts.op_vault = "Shared with Grok Bot".into();
        assert_eq!(
            store_choice(&config).unwrap(),
            StoreChoice::OnePassword {
                vault: "Shared with Grok Bot".into()
            }
        );
        config.accounts.store = "vault".into();
        assert!(store_choice(&config).is_err());
    }

    #[test]
    fn effective_aws_source_prefers_active_context_integrations() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        std::fs::write(
            &cfg_path,
            r#"
[aws]
profile = "global-profile"
region = "us-east-1"

[contexts.work.integrations]
aws_profile = "work-mfa"
aws_source_profile = "work"
aws_region = "eu-west-1"
"#,
        )
        .unwrap();
        std::fs::write(dir.path().join("active-context"), "work\n").unwrap();
        let cfg = sw_config::load(&cfg_path).unwrap();
        let source = effective_aws_source(&cfg, &cfg_path);
        assert_eq!(source.profile.as_deref(), Some("work-mfa"));
        assert_eq!(source.region, "eu-west-1");
    }
}
