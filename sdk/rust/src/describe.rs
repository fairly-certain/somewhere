//! What a kind says of itself that its code cannot: its constraints, how an instance's
//! configuration narrows them, where it may reach, its readiness steps, where a seal keeps a
//! capture, and how many calls it runs at once. [`manifest`](crate::manifest) writes the
//! bundle's manifest from it.

use std::path::PathBuf;

use sw_bundle::{Narrowing, Sealed};
use sw_compute::Constraints;

/// How the broker adds a destination's secret to each request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Credential {
    /// A header whose value is the secret, such as `PRIVATE-TOKEN` or `x-api-key`.
    Header(String),
    /// `Authorization: Bearer <secret>`.
    Bearer,
    /// `Authorization: Basic` with a fixed user and the secret as its password.
    Basic { user: String },
}

impl Credential {
    /// The manifest's form, as access.yaml writes it.
    pub fn to_json(&self) -> serde_json::Value {
        match self {
            Credential::Header(name) => serde_json::json!({"header": name}),
            Credential::Bearer => serde_json::json!("bearer"),
            Credential::Basic { user } => serde_json::json!({"basic": {"user": user}}),
        }
    }
}

/// A place the kind's process may reach, by name. [`Net`](crate::Net) refuses any other name
/// before anything is sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Destination {
    /// A Unix socket on the daemon's host, which the daemon's own client reaches for the
    /// process: the configuration's string at `pointer`, else `default`. No credential.
    Unix {
        name: String,
        pointer: String,
        default: Option<PathBuf>,
    },
    /// An HTTPS service, reached through the broker's socket in the process's private
    /// directory. The broker adds the credential from the secret the person keeps under
    /// `account`: an environment variable's name in capitals, or `<account>/<field>` in the
    /// accounts store. The process never holds it.
    Https {
        name: String,
        /// The service's `https` base URL, without a trailing slash.
        base: String,
        account: String,
        credential: Credential,
        /// The methods the kind uses, in capitals; every method when empty.
        methods: Vec<String>,
        /// The path prefixes the kind uses, each starting with `/`; every path when empty.
        paths: Vec<String>,
    },
}

impl Destination {
    /// A Unix socket named `name`, at the configuration's `pointer` or `default`.
    pub fn unix(
        name: impl Into<String>,
        pointer: impl Into<String>,
        default: Option<&str>,
    ) -> Self {
        Destination::Unix {
            name: name.into(),
            pointer: pointer.into(),
            default: default.map(PathBuf::from),
        }
    }

    /// An HTTPS service named `name` at `base`, whose secret the person keeps under
    /// `account` and the broker adds as `credential` says.
    pub fn https(
        name: impl Into<String>,
        base: impl Into<String>,
        account: impl Into<String>,
        credential: Credential,
    ) -> Self {
        Destination::Https {
            name: name.into(),
            base: base.into(),
            account: account.into(),
            credential,
            methods: Vec::new(),
            paths: Vec::new(),
        }
    }

    pub fn name(&self) -> &str {
        match self {
            Destination::Unix { name, .. } | Destination::Https { name, .. } => name,
        }
    }

    /// The manifest's form of an HTTPS destination; none for a Unix socket.
    pub fn manifest(&self) -> Option<serde_json::Value> {
        match self {
            Destination::Unix { .. } => None,
            Destination::Https {
                name,
                base,
                account,
                credential,
                methods,
                paths,
            } => {
                let mut value = serde_json::json!({
                    "name": name,
                    "base": base.trim_end_matches('/'),
                    "account": account,
                    "credential": credential.to_json(),
                });
                if !methods.is_empty() {
                    value["methods"] = serde_json::json!(methods);
                }
                if !paths.is_empty() {
                    value["paths"] = serde_json::json!(paths);
                }
                Some(value)
            }
        }
    }
}

/// What [`Kind::describe`](crate::Kind::describe) answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Describe {
    /// The kind's constraints, which an instance narrows and never widens.
    pub constraints: Constraints,
    /// The JSON Pointers of the configuration members that narrow the constraints.
    pub narrowing: Narrowing,
    pub destinations: Vec<Destination>,
    /// The readiness steps, in order. None means the kind has no checklist.
    pub ready: Vec<String>,
    /// Whether this kind implements `economics.observe`.
    pub economics: bool,
    /// Where a capture's receipt keeps the capture's ID, for a kind that captures.
    pub sealed: Option<Sealed>,
    /// How many calls one process runs at once, 1 to 64.
    pub in_flight: u32,
    /// The memory, CPU and processes its process asks to be limited to (K4): an untrusted
    /// bundle runs within them, and the operator's ceilings hold them.
    pub resources: sw_bundle::Resources,
    /// The hosts the bundle runs on, as `GOOS/GOARCH`, or `any`.
    pub platforms: Vec<String>,
}

impl Describe {
    /// A kind with `constraints`, reaching nothing, with no checklist, two calls at once, on
    /// any host.
    pub fn new(constraints: Constraints) -> Describe {
        Describe {
            constraints,
            narrowing: Narrowing::default(),
            destinations: Vec::new(),
            ready: Vec::new(),
            economics: false,
            sealed: None,
            in_flight: 2,
            resources: sw_bundle::Resources::default(),
            platforms: vec!["any".into()],
        }
    }
}
