//! A destination: one service a principal may reach through the broker, as the person
//! configures it in `access.yaml` beside `forge.yaml`, and the credential the broker adds to
//! each request to it. Only an `https` base is taken. A grant may narrow a destination's
//! methods and paths, never widen them.

use std::collections::BTreeMap;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};

/// How the secret goes on a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Credential {
    /// A header whose value is the secret, such as GitLab's `PRIVATE-TOKEN`, ProGet's
    /// `X-ApiKey` or a model provider's `x-api-key`.
    Header(String),
    /// `Authorization: Bearer <secret>`.
    Bearer,
    /// Short-lived Google Cloud OAuth2 bearer token (`Authorization: Bearer <token>`),
    /// refreshed periodically by the host secret reader (for example `gcloud`).
    GcpBearer,
    /// `Authorization: Basic` with a fixed user and the secret as its password, as Git over
    /// HTTP Basic authentication takes it.
    Basic { user: String },
    /// No credential header is added by the broker (for example pre-signed URLs).
    None,
}

impl Credential {
    /// The header the broker adds, with `secret` in it, or `None` for [`Credential::None`].
    pub fn header(&self, secret: &str) -> Option<(String, String)> {
        use base64::Engine as _;
        match self {
            Credential::Header(name) => Some((name.clone(), secret.to_owned())),
            Credential::Bearer | Credential::GcpBearer => {
                Some(("Authorization".into(), format!("Bearer {secret}")))
            }
            Credential::Basic { user } => Some((
                "Authorization".into(),
                format!(
                    "Basic {}",
                    base64::engine::general_purpose::STANDARD.encode(format!("{user}:{secret}"))
                ),
            )),
            Credential::None => None,
        }
    }

    /// How long a fetched secret for this credential stays cached before the broker asks the
    /// host secret reader again; `None` keeps it for the daemon's lifetime.
    pub fn ttl(&self) -> Option<SignedDuration> {
        match self {
            Credential::GcpBearer => Some(SignedDuration::from_mins(5)),
            Credential::Header(_)
            | Credential::Bearer
            | Credential::Basic { .. }
            | Credential::None => None,
        }
    }
}

/// One destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Destination {
    /// The first segment of a request's path through the broker: `[a-z0-9-]`, 1 to 32.
    pub name: String,
    /// The service's base URL, `https` only, without a trailing slash.
    pub base: String,
    /// Where the secret is: an environment variable's name in capitals, such as
    /// `GITLAB_TOKEN`, or `<account>/<field>` in the accounts store.
    pub account: String,
    pub credential: Credential,
    /// The methods a grant may allow, in capitals.
    #[serde(default = "every_method")]
    pub methods: Vec<String>,
    /// The path prefixes a grant may allow, each starting with `/`.
    #[serde(default = "every_path")]
    pub paths: Vec<String>,
    /// Allowed host patterns for runtime base overrides (exact DNS names or `*.<domain>`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_hosts: Vec<String>,
    /// Whether operators may override `base` at runtime via `[destinations.<name>].base`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub configurable_base: bool,
}

fn every_method() -> Vec<String> {
    ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]
        .into_iter()
        .map(str::to_owned)
        .collect()
}

fn every_path() -> Vec<String> {
    vec!["/".into()]
}

/// Why a destination or a narrowing is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct Invalid(pub String);

const METHODS: &[&str] = &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

fn plain_name(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 32
        && !text.starts_with('.')
        && !text.ends_with('.')
        && !text.contains("..")
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
}

/// A path prefix the broker can match without reading it as the service would: no `..`
/// segment and no escaped dot or slash.
pub(crate) fn plain_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    path.starts_with('/')
        && !path.split('/').any(|segment| segment == "..")
        && !lower.contains("%2e")
        && !lower.contains("%2f")
        && !lower.contains("%5c")
        && !path.contains('\\')
}

impl Destination {
    /// The destination checked: its name, an `https` base, its account, its methods and its
    /// paths. The base loses a trailing slash.
    pub fn checked(mut self) -> Result<Destination, Invalid> {
        let name = self.name.clone();
        let bad = |what: String| Invalid(format!("the destination {name}: {what}"));
        if !plain_name(&self.name) {
            return Err(bad("its name takes 1 to 32 of a-z, 0-9 and -".into()));
        }
        let Some(rest) = self.base.strip_prefix("https://") else {
            return Err(bad(format!("its base {} is not https", self.base)));
        };
        if rest.is_empty() || rest.starts_with('/') || rest.contains(['?', '#', '@', ' ']) {
            return Err(bad(format!(
                "its base {} is not a plain https URL",
                self.base
            )));
        }
        while self.base.ends_with('/') {
            self.base.pop();
        }
        if self.credential == Credential::None {
            if !self.account.is_empty() && self.account != "none" {
                return Err(bad(
                    "a credential of none must use an empty account or \"none\"".into(),
                ));
            }
        } else if self.account.trim().is_empty() {
            return Err(bad("it names no account".into()));
        }
        match &self.credential {
            Credential::Header(header)
                if header.is_empty()
                    || !header
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-') =>
            {
                return Err(bad(format!(
                    "its credential header {header:?} is not a header name"
                )));
            }
            Credential::Basic { user } if user.is_empty() || user.contains(':') => {
                return Err(bad(
                    "its basic credential's user is empty or holds a colon".into()
                ));
            }
            _ => {}
        }
        if self.methods.is_empty() || self.methods.iter().any(|m| !METHODS.contains(&m.as_str())) {
            return Err(bad(format!(
                "its methods {:?} are not among {}",
                self.methods,
                METHODS.join(", ")
            )));
        }
        if self.paths.is_empty() || self.paths.iter().any(|p| !plain_path(p)) {
            return Err(bad(format!(
                "its paths {:?} must each start with / and hold no .. segment or escaped dot or slash",
                self.paths
            )));
        }
        let mut normalized_hosts = Vec::with_capacity(self.allowed_hosts.len());
        for pattern in &self.allowed_hosts {
            normalized_hosts.push(
                crate::destination_base::validate_allowed_host_pattern(pattern).map_err(bad)?,
            );
        }
        self.allowed_hosts = normalized_hosts;
        Ok(self)
    }

    /// Validates a runtime `base` override against `configurable_base` and `allowed_hosts`,
    /// returning the normalized `https://` URL with no trailing slash.
    pub fn validate_override_base(&self, override_base: &str) -> Result<String, Invalid> {
        crate::destination_base::validate_override_base(self, override_base)
    }

    /// Returns a cloned destination with `base` replaced by the validated runtime override.
    pub fn with_runtime_base(&self, override_base: &str) -> Result<Destination, Invalid> {
        let normalized = self.validate_override_base(override_base)?;
        let mut updated = self.clone();
        updated.base = normalized;
        updated.checked()
    }

    /// The methods and paths a grant asks for, narrowed to this destination's, or refused
    /// when the grant would widen them. An empty list takes the destination's own.
    pub fn narrow(
        &self,
        methods: &[String],
        paths: &[String],
    ) -> Result<(Vec<String>, Vec<String>), Invalid> {
        let methods: Vec<String> = if methods.is_empty() {
            self.methods.clone()
        } else {
            methods.iter().map(|m| m.to_ascii_uppercase()).collect()
        };
        if let Some(wide) = methods.iter().find(|m| !self.methods.contains(m)) {
            return Err(Invalid(format!(
                "{} allows {}, not {wide}",
                self.name,
                self.methods.join(", ")
            )));
        }
        let paths: Vec<String> = if paths.is_empty() {
            self.paths.clone()
        } else {
            paths.to_vec()
        };
        if let Some(wide) = paths
            .iter()
            .find(|p| !plain_path(p) || !self.paths.iter().any(|d| p.starts_with(d.as_str())))
        {
            return Err(Invalid(format!(
                "{} allows paths under {}, not {wide}",
                self.name,
                self.paths.join(", ")
            )));
        }
        Ok((methods, paths))
    }
}

/// Every configured destination, by name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Destinations(BTreeMap<String, Destination>);

impl Destinations {
    /// The destinations `list` names, each checked, a name given twice refused.
    pub fn new(list: Vec<Destination>) -> Result<Destinations, Invalid> {
        let mut out = BTreeMap::new();
        for destination in list {
            let destination = destination.checked()?;
            let name = destination.name.clone();
            if out.insert(name.clone(), destination).is_some() {
                return Err(Invalid(format!("the destination {name} is named twice")));
            }
        }
        Ok(Destinations(out))
    }

    pub fn get(&self, name: &str) -> Option<&Destination> {
        self.0.get(name)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gitlab() -> Destination {
        Destination {
            name: "gitlab".into(),
            base: "https://gitlab.example.com/".into(),
            account: "GITLAB_TOKEN".into(),
            credential: Credential::Header("PRIVATE-TOKEN".into()),
            methods: vec!["GET".into(), "POST".into()],
            paths: vec!["/api/v4/".into(), "/group/".into()],
            allowed_hosts: Vec::new(),
            configurable_base: false,
        }
    }

    #[test]
    fn a_destination_is_https_with_plain_paths() {
        let checked = gitlab().checked().unwrap();
        assert_eq!(checked.base, "https://gitlab.example.com");
        for (field, broken) in [
            (
                "base",
                Destination {
                    base: "http://gitlab.example.com".into(),
                    ..gitlab()
                },
            ),
            (
                "name",
                Destination {
                    name: "Git Lab".into(),
                    ..gitlab()
                },
            ),
            (
                "paths",
                Destination {
                    paths: vec!["/api/../admin".into()],
                    ..gitlab()
                },
            ),
            (
                "paths",
                Destination {
                    paths: vec!["/api/%2e%2e/admin".into()],
                    ..gitlab()
                },
            ),
            (
                "methods",
                Destination {
                    methods: vec!["TRACE".into()],
                    ..gitlab()
                },
            ),
            (
                "account",
                Destination {
                    account: " ".into(),
                    ..gitlab()
                },
            ),
        ] {
            assert!(broken.checked().is_err(), "{field}");
        }
    }

    #[test]
    fn a_grant_narrows_and_never_widens() {
        let d = gitlab().checked().unwrap();
        assert_eq!(
            d.narrow(&[], &[]).unwrap(),
            (
                vec!["GET".into(), "POST".into()],
                vec!["/api/v4/".into(), "/group/".into()]
            )
        );
        assert_eq!(
            d.narrow(&["get".into()], &["/api/v4/projects".into()])
                .unwrap(),
            (vec!["GET".into()], vec!["/api/v4/projects".into()])
        );
        assert!(d.narrow(&["DELETE".into()], &[]).is_err());
        assert!(d.narrow(&[], &["/admin".into()]).is_err());
        assert!(d.narrow(&[], &["/api/v4/../../admin".into()]).is_err());
    }

    #[test]
    fn each_credential_is_one_header() {
        assert_eq!(
            Credential::Header("X-ApiKey".into()).header("s3cret"),
            Some(("X-ApiKey".into(), "s3cret".into()))
        );
        assert_eq!(
            Credential::Bearer.header("s3cret"),
            Some(("Authorization".into(), "Bearer s3cret".into()))
        );
        assert_eq!(
            Credential::GcpBearer.header("ya29.tok"),
            Some(("Authorization".into(), "Bearer ya29.tok".into()))
        );
        assert_eq!(
            Credential::GcpBearer.ttl(),
            Some(SignedDuration::from_mins(5))
        );
        assert_eq!(Credential::Bearer.ttl(), None);
        assert_eq!(Credential::None.header("ignored"), None);
        assert_eq!(Credential::None.ttl(), None);
        assert_eq!(
            serde_json::from_str::<Credential>("\"gcp_bearer\"").unwrap(),
            Credential::GcpBearer
        );
        assert_eq!(
            serde_json::from_str::<Credential>("\"none\"").unwrap(),
            Credential::None
        );
        assert_eq!(
            Credential::Basic {
                user: "oauth2".into()
            }
            .header("s3cret"),
            Some(("Authorization".into(), "Basic b2F1dGgyOnMzY3JldA==".into()))
        );
    }

    #[test]
    fn credential_none_requires_empty_or_none_account() {
        let base_none = Destination {
            name: "boat-transfer".into(),
            base: "https://on.boat.dev".into(),
            account: String::new(),
            credential: Credential::None,
            methods: vec!["GET".into(), "PUT".into()],
            paths: vec!["/".into()],
            allowed_hosts: vec!["*.on.boat.dev".into()],
            configurable_base: false,
        };
        assert!(base_none.clone().checked().is_ok());
        assert!(
            Destination {
                account: "none".into(),
                ..base_none.clone()
            }
            .checked()
            .is_ok()
        );
        for bad_account in ["BOAT_API_KEY", "BOAT_TOKEN", " ", "vault/token", "NONE"] {
            let bad = Destination {
                account: bad_account.into(),
                ..base_none.clone()
            };
            assert!(
                bad.checked().is_err(),
                "expected Credential::None to reject account {bad_account:?}"
            );
        }
    }
}
