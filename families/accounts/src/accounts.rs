//! The external accounts Forge uses, each checked with its service: GitLab, Jenkins,
//! GitHub, YouTrack, Google Cloud, AWS and Tailscale. A token account's values come from
//! the environment, then the store, then the older private `.env` files, then the default;
//! a CLI login's own tool keeps its credential, and Forge only asks it who it is.
//!
//! An account's state is [`AccountState`], decided once per check and matched
//! exhaustively: `Present` with who the service says the account is, or `Missing`,
//! `Rejected`, `Expired`, `Unreachable` or `Failed`, each with its sentence. A token account
//! missing a required value is `Missing` without a request.

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::{Value, json};
use sw_compute::{Clock, ProcessError, ProcessOutput, ProcessRequest, ProcessRunner};

use crate::aws::{AwsSource, SessionState};
use crate::store::Store;
use crate::values::{Environment, Source, Values, real};
use crate::web::{Auth, Method, Web, WebError, WebRequest, WebResponse};

/// The Tailscale API an OAuth client signs in to.
const TAILSCALE_API: &str = "https://api.tailscale.com";

/// How long a CLI's check may take.
const CLI_TIMEOUT: SignedDuration = SignedDuration::from_secs(20);

/// How a person signs in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Values the person enters.
    Token,
    /// The service's own CLI, in a terminal.
    CliLogin,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Token => "token",
            Kind::CliLogin => "cli-login",
        }
    }
}

/// One value an account takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub name: &'static str,
    pub label: &'static str,
    pub secret: bool,
    /// Environment variables that win over the store, first first.
    pub env: &'static [&'static str],
    /// The names the older private `.env` files use for it.
    pub dotenv: &'static [&'static str],
    pub default: Option<String>,
    pub optional: bool,
}

impl Field {
    const fn new(name: &'static str, label: &'static str) -> Self {
        Self {
            name,
            label,
            secret: false,
            env: &[],
            dotenv: &[],
            default: None,
            optional: false,
        }
    }
}

/// Every account Forge knows, in the order apps show them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    Gitlab,
    Jenkins,
    Github,
    Youtrack,
    Gcloud,
    Aws,
    Tailscale,
}

impl Service {
    pub const ALL: [Service; 7] = [
        Service::Gitlab,
        Service::Jenkins,
        Service::Github,
        Service::Youtrack,
        Service::Gcloud,
        Service::Aws,
        Service::Tailscale,
    ];

    pub fn id(self) -> &'static str {
        match self {
            Service::Gitlab => "gitlab",
            Service::Jenkins => "jenkins",
            Service::Github => "github",
            Service::Youtrack => "youtrack",
            Service::Gcloud => "gcloud",
            Service::Aws => "aws",
            Service::Tailscale => "tailscale",
        }
    }

    pub fn of(id: &str) -> Option<Service> {
        Service::ALL.into_iter().find(|s| s.id() == id)
    }

    pub fn title(self) -> &'static str {
        match self {
            Service::Gitlab => "GitLab",
            Service::Jenkins => "Jenkins",
            Service::Github => "GitHub",
            Service::Youtrack => "YouTrack",
            Service::Gcloud => "Google Cloud",
            Service::Aws => "AWS",
            Service::Tailscale => "Tailscale",
        }
    }

    pub fn kind(self) -> Kind {
        match self {
            Service::Gitlab | Service::Jenkins | Service::Tailscale => Kind::Token,
            Service::Github | Service::Youtrack | Service::Gcloud | Service::Aws => Kind::CliLogin,
        }
    }

    /// Where a person finds the values, in a sentence.
    fn help(self) -> Option<&'static str> {
        Some(match self {
            Service::Gitlab => {
                "Somewhere reads GitLab pipelines to find branch builds. Create a personal access token with the read_api scope in GitLab, under Preferences, Access tokens."
            }
            Service::Jenkins => {
                "Somewhere authenticates configured service integrations as you. Create an API token in Jenkins under your name, Configure, API Token."
            }
            Service::Github => {
                "Somewhere uses the GitHub CLI's sign-in for repositories and pull requests. gh keeps its own token; GH_TOKEN in the environment wins over it."
            }
            Service::Youtrack => {
                "Somewhere uses the YouTrack CLI's sign-in for issues. The CLI keeps a permanent token for each instance; YOUTRACK_TOKEN in the environment wins over it."
            }
            Service::Gcloud => {
                "Somewhere starts, stops and reads the cloud gateway's machine with gcloud, signed in as the Google account that owns its project. Only the cloud gateway needs it; a gateway on this Mac does not."
            }
            Service::Tailscale => {
                "The work VPN gateway joins the tailnet and cleans up its node with a Tailscale OAuth client, created in the Tailscale admin console under Settings, OAuth clients."
            }
            Service::Aws => return None,
        })
    }

    /// The values the account takes; Google Cloud's account defaults to the cloud
    /// gateway's.
    pub fn fields(self, gcloud_account: Option<&str>) -> Vec<Field> {
        match self {
            Service::Gitlab => vec![
                Field {
                    env: &["GITLAB_URL"],
                    dotenv: &["GITLAB_URL"],
                    ..Field::new("url", "GitLab URL")
                },
                Field {
                    secret: true,
                    env: &["GITLAB_ACCESS_TOKEN", "GITLAB_TOKEN"],
                    dotenv: &["GITLAB_ACCESS_TOKEN"],
                    ..Field::new("token", "Access token (read_api)")
                },
            ],
            Service::Jenkins => vec![
                Field {
                    env: &["JENKINS_URL"],
                    dotenv: &["JENKINS_URL"],
                    ..Field::new("url", "Jenkins URL")
                },
                Field {
                    env: &["JENKINS_USER"],
                    dotenv: &["JENKINS_USER"],
                    ..Field::new("user", "User name")
                },
                Field {
                    secret: true,
                    env: &["JENKINS_API_TOKEN"],
                    dotenv: &["JENKINS_API_TOKEN"],
                    ..Field::new("token", "API token")
                },
            ],
            Service::Github => vec![Field {
                default: Some("github.com".into()),
                optional: true,
                ..Field::new("host", "GitHub host")
            }],
            Service::Youtrack => vec![Field {
                env: &["YOUTRACK_BASE_URL"],
                optional: true,
                ..Field::new("url", "YouTrack URL")
            }],
            Service::Gcloud => vec![Field {
                default: gcloud_account.map(str::to_owned),
                optional: true,
                ..Field::new("account", "Google account")
            }],
            Service::Aws => Vec::new(),
            Service::Tailscale => vec![
                Field::new("client_id", "OAuth client ID"),
                Field {
                    secret: true,
                    ..Field::new("client_secret", "OAuth client secret")
                },
            ],
        }
    }
}

/// Who the service says an account is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Identity {
    pub id: String,
    pub name: String,
    pub url: String,
}

/// An account's state (the module's head says each).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountState {
    Present(Identity),
    Missing(String),
    Rejected(String),
    Expired(String),
    Unreachable(String),
    Failed(String),
}

impl AccountState {
    /// The contract's account state.
    pub fn wire(&self) -> &'static str {
        match self {
            AccountState::Present(_) => "ok",
            AccountState::Missing(_) => "missing",
            AccountState::Rejected(_) => "rejected",
            AccountState::Expired(_) => "expired",
            AccountState::Unreachable(_) => "unreachable",
            AccountState::Failed(_) => "failed",
        }
    }

    fn message(&self) -> Option<&str> {
        match self {
            AccountState::Present(_) => None,
            AccountState::Missing(m)
            | AccountState::Rejected(m)
            | AccountState::Expired(m)
            | AccountState::Unreachable(m)
            | AccountState::Failed(m) => Some(m),
        }
    }
}

/// An account checked now: its values, where each came from, and its state.
#[derive(Debug, Clone)]
pub struct Checked {
    pub service: Service,
    pub fields: Vec<Field>,
    pub values: Values,
    pub sources: BTreeMap<String, Source>,
    pub state: AccountState,
}

impl Checked {
    /// The contract's `Account` row. A secret's value never leaves; a plain value does.
    pub fn row(&self) -> Value {
        let service = self.service;
        let fields: Vec<Value> = self
            .fields
            .iter()
            .map(|field| {
                let value = self.values.get(field.name);
                let mut item = json!({
                    "name": field.name,
                    "label": field.label,
                    "secret": field.secret,
                    "set": value.is_some(),
                });
                if let Some(value) = value.filter(|_| !field.secret) {
                    item["value"] = json!(value);
                }
                if let Some(source) = self.sources.get(field.name) {
                    item["source"] = json!(source.as_str());
                }
                item
            })
            .collect();
        let mut row = json!({
            "id": service.id(),
            "title": service.title(),
            "kind": service.kind().as_str(),
            "state": self.state.wire(),
            "login": service.kind() == Kind::CliLogin,
            "fields": fields,
        });
        if let AccountState::Present(identity) = &self.state
            && (!identity.name.is_empty() || !identity.id.is_empty())
        {
            let name = if identity.name.is_empty() {
                &identity.id
            } else {
                &identity.name
            };
            let mut who = json!({ "name": name });
            if !identity.id.is_empty() {
                who["id"] = json!(identity.id);
            }
            if !identity.url.is_empty() {
                who["url"] = json!(identity.url);
            }
            row["identity"] = who;
        }
        if let Some(message) = self.state.message() {
            row["problem"] = problem(service, &self.state, message);
        }
        row
    }
}

/// Why a check failed, with the button that fixes it.
fn problem(service: Service, state: &AccountState, message: &str) -> Value {
    let (id, title) = (service.id(), service.title());
    if let AccountState::Unreachable(_) = state {
        return json!({
            "code": "failed",
            "message": message,
            "hint": format!("Somewhere could not reach {title}. Check the network or the work VPN, then check again."),
        });
    }
    let (hint, action) = match service.kind() {
        Kind::CliLogin => (
            service.help().map_or_else(
                || format!("Sign in to {title} with its own login, in Terminal. Your password stays with {title}."),
                str::to_owned,
            ),
            json!({"kind": "login", "title": format!("Log in to {title}"), "account": id, "args": ["accounts", "login", id]}),
        ),
        Kind::Token => (
            service.help().map_or_else(
                || format!("Enter the {title} values, which Somewhere keeps in your chosen store and checks with {title}."),
                str::to_owned,
            ),
            json!({"kind": "settings", "title": format!("Set up {title}"), "account": id, "args": ["accounts", "set", id]}),
        ),
    };
    json!({"code": "failed", "message": message, "hint": hint, "actions": [action]})
}

/// What the accounts' checks reach, which `forged` gives the family.
#[derive(Debug, Clone)]
pub struct Reach {
    pub store: Arc<dyn Store>,
    pub environment: Arc<dyn Environment>,
    pub web: Arc<dyn Web>,
    pub runner: Arc<dyn ProcessRunner>,
    pub clock: Arc<dyn Clock>,
    pub aws: AwsSource,
    pub gcloud_account: Option<String>,
    pub contract_version: u32,
}

impl Reach {
    /// Resolves `service`'s values: the environment, then the store, then the older `.env`
    /// files, then the default. A store that cannot be read counts as empty, and is logged.
    pub async fn resolve(
        &self,
        service: Service,
    ) -> (Vec<Field>, Values, BTreeMap<String, Source>) {
        let fields = service.fields(self.gcloud_account.as_deref());
        let names: Vec<&str> = fields.iter().map(|f| f.name).collect();
        let stored = if names.is_empty() {
            Values::new()
        } else {
            match self.store.get(service.id(), &names).await {
                Ok(values) => values,
                Err(error) => {
                    tracing::warn!(account = service.id(), %error, "accounts.store_unreadable");
                    Values::new()
                }
            }
        };
        let mut values = Values::new();
        let mut sources = BTreeMap::new();
        for field in &fields {
            let found = field
                .env
                .iter()
                .find_map(|name| real(self.environment.var(name)))
                .map(|v| (v, Source::Environment))
                .or_else(|| {
                    stored
                        .get(field.name)
                        .map(|v| (v.to_owned(), Source::Store))
                })
                .or_else(|| {
                    field
                        .dotenv
                        .iter()
                        .find_map(|name| real(self.environment.dotenv(name)))
                        .map(|v| (v, Source::File))
                })
                .or_else(|| field.default.clone().map(|v| (v, Source::Default)));
            if let Some((value, source)) = found.filter(|(v, _)| !v.is_empty()) {
                values.insert(field.name, value);
                sources.insert(field.name.to_owned(), source);
            }
        }
        (fields, values, sources)
    }

    /// Checks `service` with its resolved values.
    pub async fn check(&self, service: Service) -> Checked {
        let (fields, values, sources) = self.resolve(service).await;
        self.check_with(service, fields, values, sources).await
    }

    /// Checks `service` with `values`.
    pub async fn check_with(
        &self,
        service: Service,
        fields: Vec<Field>,
        values: Values,
        sources: BTreeMap<String, Source>,
    ) -> Checked {
        let missing = fields
            .iter()
            .any(|f| !f.optional && values.get(f.name).is_none());
        let state = if service.kind() == Kind::Token && missing {
            AccountState::Missing("Not set up.".into())
        } else {
            match service {
                Service::Gitlab => self.gitlab(&values).await,
                Service::Jenkins => self.jenkins(&values).await,
                Service::Github => self.github(&values).await,
                Service::Youtrack => self.youtrack(&values).await,
                Service::Gcloud => self.gcloud(&values).await,
                Service::Aws => self.aws().await,
                Service::Tailscale => self.tailscale(&values).await,
            }
        };
        Checked {
            service,
            fields,
            values,
            sources,
            state,
        }
    }

    /// Every account, checked in the order apps show them.
    pub async fn all(&self) -> Vec<Checked> {
        let mut checked = Vec::with_capacity(Service::ALL.len());
        for service in Service::ALL {
            checked.push(self.check(service).await);
        }
        checked
    }

    async fn json_get<T: for<'de> Deserialize<'de>>(
        &self,
        url: String,
        auth: Auth,
    ) -> Result<T, AccountState> {
        let answer = self.web.send(WebRequest::get(url, auth)).await;
        answered(answer)
    }

    async fn gitlab(&self, values: &Values) -> AccountState {
        #[derive(Deserialize)]
        struct User {
            #[serde(default)]
            username: String,
            #[serde(default)]
            name: String,
        }
        let Some(url) = values.get("url") else {
            return AccountState::Missing("GitLab URL is not configured.".into());
        };
        let token = values.get("token").unwrap_or_default();
        match self
            .json_get::<User>(
                format!("{}/api/v4/user", url.trim_end_matches('/')),
                Auth::Header {
                    name: "PRIVATE-TOKEN",
                    value: token.to_owned(),
                },
            )
            .await
        {
            Ok(user) => AccountState::Present(Identity {
                id: user.username,
                name: user.name,
                url: url.to_owned(),
            }),
            Err(state) => state,
        }
    }

    async fn jenkins(&self, values: &Values) -> AccountState {
        #[derive(Deserialize)]
        struct Me {
            #[serde(default)]
            id: String,
            #[serde(default, rename = "fullName")]
            full_name: String,
        }
        let Some(url) = values.get("url") else {
            return AccountState::Missing("Jenkins URL is not configured.".into());
        };
        match self
            .json_get::<Me>(
                format!("{}/me/api/json?tree=id,fullName", url.trim_end_matches('/')),
                Auth::Basic {
                    user: values.get("user").unwrap_or_default().to_owned(),
                    password: values.get("token").unwrap_or_default().to_owned(),
                },
            )
            .await
        {
            Ok(me) => AccountState::Present(Identity {
                id: me.id,
                name: me.full_name,
                url: url.to_owned(),
            }),
            Err(state) => state,
        }
    }

    async fn tailscale(&self, values: &Values) -> AccountState {
        #[derive(Deserialize)]
        struct Token {
            #[serde(default)]
            access_token: String,
        }
        let id = values.get("client_id").unwrap_or_default();
        let secret = values.get("client_secret").unwrap_or_default();
        if !oauth_client(id, secret) {
            return AccountState::Rejected(
                "The values are not a Tailscale OAuth client (tskey-client-…).".into(),
            );
        }
        // Both values passed the pattern above, which admits only letters, digits and
        // dashes, so the form needs no encoding.
        let request = WebRequest {
            method: Method::Post,
            url: format!("{TAILSCALE_API}/api/v2/oauth/token"),
            auth: Auth::None,
            headers: vec![(
                "content-type".into(),
                "application/x-www-form-urlencoded".into(),
            )],
            body: Some(format!("client_id={id}&client_secret={secret}").into_bytes()),
            timeout: SignedDuration::from_secs(30),
        };
        match self.web.send(request).await {
            Err(WebError::Unreachable { .. } | WebError::TooLarge { .. }) => {
                AccountState::Unreachable("The Tailscale API is unreachable.".into())
            }
            Err(WebError::Invalid { message, .. }) => AccountState::Failed(message),
            Ok(answer) if !answer.success() => AccountState::Rejected(format!(
                "Tailscale refused the OAuth client; its API answered {}.",
                answer.status
            )),
            Ok(answer) => match serde_json::from_slice::<Token>(&answer.body) {
                Ok(token) if !token.access_token.is_empty() => AccountState::Present(Identity {
                    id: id.to_owned(),
                    name: format!("OAuth client {id}"),
                    url: String::new(),
                }),
                _ => AccountState::Rejected("Tailscale's OAuth login returned no token.".into()),
            },
        }
    }

    async fn cli(&self, program: &str, args: Vec<String>) -> Result<ProcessOutput, ProcessError> {
        self.runner
            .run(ProcessRequest {
                program: program.into(),
                args,
                stdin: None,
                timeout: CLI_TIMEOUT,
                output_cap: 64 << 10,
            })
            .await
    }

    async fn github(&self, values: &Values) -> AccountState {
        #[derive(Deserialize)]
        struct User {
            #[serde(default)]
            login: String,
            #[serde(default)]
            name: Option<String>,
        }
        let host = values.get("host").unwrap_or("github.com");
        let output = match self
            .cli(
                "gh",
                vec![
                    "api".into(),
                    "user".into(),
                    "--hostname".into(),
                    host.into(),
                ],
            )
            .await
        {
            Err(ProcessError::Spawn { .. }) => {
                return AccountState::Missing("The GitHub CLI, gh, is not installed.".into());
            }
            Err(_) => return AccountState::Unreachable(format!("gh could not reach {host}.")),
            Ok(output) => output,
        };
        if output.status != 0 {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return if stderr.contains("auth login") {
                AccountState::Missing(format!("gh is not signed in to {host}."))
            } else if stderr.contains("401") {
                AccountState::Rejected(format!("GitHub refused gh's token for {host}."))
            } else {
                AccountState::Unreachable(format!("gh could not reach {host}."))
            };
        }
        match serde_json::from_slice::<User>(&output.stdout) {
            Ok(user) => AccountState::Present(Identity {
                name: user
                    .name
                    .filter(|n| !n.is_empty())
                    .unwrap_or_else(|| user.login.clone()),
                id: user.login,
                url: format!("https://{host}"),
            }),
            Err(_) => AccountState::Failed("gh returned a user Somewhere cannot read.".into()),
        }
    }

    async fn youtrack(&self, values: &Values) -> AccountState {
        #[derive(Deserialize)]
        struct Status {
            #[serde(default)]
            url: String,
            #[serde(default)]
            login: String,
            #[serde(default, rename = "fullName")]
            full_name: String,
            #[serde(default)]
            status: String,
        }
        let mut args: Vec<String> = ["auth", "status", "--json", "--quiet"]
            .map(str::to_owned)
            .into();
        if let Some(url) = values.get("url") {
            args.extend(["--base-url".into(), url.to_owned()]);
        }
        let status = match self.cli("youtrack", args).await {
            Err(ProcessError::Spawn { .. }) => {
                return AccountState::Missing(
                    "The YouTrack CLI, youtrack, is not installed.".into(),
                );
            }
            Ok(output) if output.status == 0 => {
                serde_json::from_slice::<Status>(&output.stdout).ok()
            }
            _ => None,
        };
        let Some(status) = status else {
            return AccountState::Failed("The YouTrack CLI did not report its sign-in.".into());
        };
        if status.status == "authenticated" {
            AccountState::Present(Identity {
                name: if status.full_name.is_empty() {
                    status.login.clone()
                } else {
                    status.full_name
                },
                id: status.login,
                url: status.url,
            })
        } else if status.status.starts_with("invalid token") {
            AccountState::Rejected(format!(
                "YouTrack refused the CLI's token for {}.",
                status.url
            ))
        } else if status.status.starts_with("not configured") {
            AccountState::Missing("The YouTrack CLI is not signed in to an instance.".into())
        } else {
            AccountState::Unreachable("The YouTrack CLI could not check its sign-in.".into())
        }
    }

    /// Google Cloud: asks gcloud for a token as the account. The token is read into the
    /// runner's buffer and dropped unread.
    pub(crate) async fn gcloud(&self, values: &Values) -> AccountState {
        let account = values.get("account");
        let mut args = vec!["auth".to_owned(), "print-access-token".to_owned()];
        args.extend(account.map(str::to_owned));
        match self.cli("gcloud", args).await {
            Err(ProcessError::Spawn { .. }) => {
                AccountState::Missing("Not set up: gcloud is not installed.".into())
            }
            Ok(output) if output.status == 0 => AccountState::Present(Identity {
                id: account.unwrap_or_default().to_owned(),
                name: account.unwrap_or_default().to_owned(),
                url: String::new(),
            }),
            _ => AccountState::Expired(match account {
                Some(account) => format!("The Google Cloud login for {account} has expired."),
                None => "No Google Cloud login is active.".into(),
            }),
        }
    }

    async fn aws(&self) -> AccountState {
        let session = self
            .aws
            .session(self.runner.as_ref(), self.web.as_ref(), self.clock.now())
            .await;
        let profile = session.profile.clone();
        match session.state {
            SessionState::Present { .. } | SessionState::Expiring { .. } => {
                AccountState::Present(Identity {
                    id: profile.clone(),
                    name: profile,
                    url: String::new(),
                })
            }
            SessionState::NotConfigured => AccountState::Missing(
                "Not set up: set aws.profile and aws.login_command in config.toml.".into(),
            ),
            SessionState::Missing(m) => AccountState::Missing(m),
            SessionState::Unreachable(m) => AccountState::Unreachable(m),
            SessionState::Invalid(m) | SessionState::Expired { message: m, .. } => {
                AccountState::Expired(m)
            }
        }
    }
}

/// A JSON answer, or the state a failed request leaves the account in: no answer is
/// unreachable, 401 and 403 rejected, any other failure failed.
fn answered<T: for<'de> Deserialize<'de>>(
    answer: Result<WebResponse, WebError>,
) -> Result<T, AccountState> {
    match answer {
        Err(WebError::Unreachable { host, .. } | WebError::TooLarge { host, .. }) => Err(
            AccountState::Unreachable(format!("Service unreachable: {host}.")),
        ),
        Err(WebError::Invalid { host, message }) => Err(AccountState::Failed(format!(
            "The request to {host} is not valid: {message}."
        ))),
        Ok(answer) if answer.status == 401 || answer.status == 403 => {
            Err(AccountState::Rejected("Rejected by the service.".into()))
        }
        Ok(answer) if !answer.success() => Err(AccountState::Failed(format!(
            "The service answered {}.",
            answer.status
        ))),
        Ok(answer) => serde_json::from_slice(&answer.body).map_err(|_| {
            AccountState::Failed("The service answered with JSON Somewhere cannot read.".into())
        }),
    }
}

/// A Tailscale OAuth client: an ID of 6 to 64 letters and digits, and a secret
/// `tskey-client-` followed by 10 to 200 letters, digits and dashes.
fn oauth_client(id: &str, secret: &str) -> bool {
    let id_ok = (6..=64).contains(&id.len()) && id.chars().all(|c| c.is_ascii_alphanumeric());
    let secret_ok = secret.strip_prefix("tskey-client-").is_some_and(|rest| {
        (10..=200).contains(&rest.len())
            && rest.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    });
    id_ok && secret_ok
}
