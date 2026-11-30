//! The gateway adapters, one per placement that has a gateway, each over a narrow
//! dependency `forged` hands the family:
//!
//! - **[`NativeGateway`]**: the gateway's HTTP API on its control socket, through the HTTP
//!   client for Unix sockets: `POST /v1/control`, `GET /v1/health` and `GET` or `POST
//!   /v1/rules`. Only this user can open the socket.
//! - **[`RemoteGateway`]**: `sw-vpnd` on the cloud machine over Tailscale SSH, through the
//!   process runner: `request`, with the control request and any code on standard input,
//!   `health`, `rules` and `version`. The machine itself is read through the CLI's Google
//!   Cloud record ([`crate::cli::Cli::machine`]).
//!
//! What a call can end as is [`GatewayError`]: the gateway does not answer, it speaks
//! another protocol, or it refused.

use std::path::PathBuf;
use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::{Value, json};
use sw_compute::{HttpRequest, ProcessRequest, ProcessRunner, UnixHttp};

use crate::placement::Placement;
use crate::protocol::{Health, PROTOCOL, Request, Response, Rules};
use crate::rules::RuleChange;

/// Why a gateway call did not answer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GatewayError {
    /// Nothing answered: the gateway is not running, or the tailnet or SSH did not get there.
    #[error("{0}")]
    Unreachable(String),
    /// It answered in a protocol or a state this build does not speak.
    #[error("the gateway needs a compatible Forge: {0}")]
    Incompatible(String),
    /// It answered and refused, saying why.
    #[error("{0}")]
    Refused(String),
}

/// How long a control request, a health report and a rules read or change may take.
const CONTROL_TIMEOUT: SignedDuration = SignedDuration::from_secs(15);
const HEALTH_TIMEOUT: SignedDuration = SignedDuration::from_secs(20);
const RULES_TIMEOUT: SignedDuration = SignedDuration::from_secs(60);

/// The most bytes of an answer read.
const LIMIT: usize = 1 << 20;

/// The native gateway's HTTP API on its control socket.
#[derive(Debug, Clone)]
pub struct NativeGateway {
    pub socket: PathBuf,
    pub http: Arc<dyn UnixHttp>,
}

impl NativeGateway {
    async fn exchange(
        &self,
        method: &str,
        path: &str,
        body: Option<Vec<u8>>,
        timeout: SignedDuration,
    ) -> Result<Vec<u8>, GatewayError> {
        let answer = self
            .http
            .request(HttpRequest {
                socket: self.socket.clone(),
                method: method.into(),
                path: path.into(),
                headers: Vec::new(),
                body,
                timeout,
                limit: LIMIT,
                transfer: sw_compute::Transfer::InMemory,
            })
            .await
            .map_err(|_| {
                GatewayError::Unreachable(
                    "the native gateway is not running; run sw vpn setup".into(),
                )
            })?;
        match answer.status {
            200 => Ok(answer.body),
            404 | 403 => Err(GatewayError::Incompatible(format!(
                "the gateway does not offer {path}; restart it from this build"
            ))),
            _ => Err(GatewayError::Refused(
                String::from_utf8_lossy(&answer.body)
                    .trim()
                    .chars()
                    .take(400)
                    .collect(),
            )),
        }
    }
}

/// `sw-vpnd` on the cloud machine, over Tailscale SSH.
#[derive(Debug, Clone)]
pub struct RemoteGateway {
    /// The machine's Tailscale DNS name.
    pub target: String,
    pub runner: Arc<dyn ProcessRunner>,
}

/// The cloud gateway's daemon, where `sw-vpnd` installs it.
const DAEMON: &str = "/usr/local/sbin/sw-vpnd";

impl RemoteGateway {
    /// Runs one fixed `sw-vpnd` command as root on the gateway.
    async fn command(
        &self,
        args: &[&str],
        stdin: Option<Vec<u8>>,
        timeout: SignedDuration,
    ) -> Result<Vec<u8>, GatewayError> {
        let valid = self.target.ends_with(".ts.net")
            && self
                .target
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-');
        if !valid {
            return Err(GatewayError::Refused(
                "the gateway target must be a Tailscale DNS name".into(),
            ));
        }
        let mut argv = vec![
            "ssh".to_owned(),
            format!("root@{}", self.target),
            DAEMON.into(),
        ];
        argv.extend(args.iter().map(|a| (*a).to_owned()));
        let output = self
            .runner
            .run(ProcessRequest {
                program: "tailscale".into(),
                args: argv,
                stdin,
                timeout,
                output_cap: LIMIT,
            })
            .await
            .map_err(|e| GatewayError::Unreachable(e.to_string()))?;
        if output.status != 0 {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let line = stderr.lines().map(str::trim).rfind(|l| !l.is_empty());
            return Err(GatewayError::Unreachable(match line {
                Some(line) if line.len() < 300 => format!("gateway command failed: {line}"),
                _ => "gateway command failed through Tailscale SSH; check tailnet connectivity, SSH policy and the gateway service".into(),
            }));
        }
        Ok(output.stdout)
    }

    /// The build of the daemon the gateway runs, none when it predates reporting it.
    pub async fn version(&self) -> Option<Value> {
        let data = self
            .command(&["version"], None, SignedDuration::from_secs(20))
            .await
            .ok()?;
        let build: Value = serde_json::from_slice(&data).ok()?;
        build
            .get("commit")
            .and_then(Value::as_str)
            .is_some_and(|c| !c.is_empty())
            .then_some(build)
    }
}

/// The gateway the configured placement names.
#[derive(Debug, Clone)]
pub enum Gateway {
    Native(NativeGateway),
    Remote(RemoteGateway),
}

impl Gateway {
    pub fn placement(&self) -> Placement {
        match self {
            Gateway::Native(_) => Placement::Native,
            Gateway::Remote(_) => Placement::Remote,
        }
    }

    /// One control request. A code goes on standard input or in the request body, never
    /// in an argument, and the serialised request is dropped as soon as it is sent.
    pub async fn control(&self, request: &Request<'_>) -> Result<Response, GatewayError> {
        let body = serde_json::to_vec(request)
            .map_err(|e| GatewayError::Refused(format!("the control request: {e}")))?;
        let data = match self {
            Gateway::Native(native) => {
                native
                    .exchange("POST", "/v1/control", Some(body), CONTROL_TIMEOUT)
                    .await?
            }
            Gateway::Remote(remote) => {
                remote
                    .command(&["request"], Some(body), CONTROL_TIMEOUT)
                    .await?
            }
        };
        let response: Response = serde_json::from_slice(&data).map_err(|_| {
            GatewayError::Incompatible("the gateway's control answer does not read".into())
        })?;
        if response.status.protocol != PROTOCOL {
            return Err(GatewayError::Incompatible(format!(
                "control protocol {}, this Forge speaks {PROTOCOL}",
                response.status.protocol
            )));
        }
        Ok(response)
    }

    /// The gateway's own health check. A check that cannot run is a problem, never an error.
    pub async fn health(&self) -> Health {
        let data = match self {
            Gateway::Native(native) => native
                .exchange("GET", "/v1/health", None, HEALTH_TIMEOUT)
                .await
                .map_err(|e| format!("native gateway health check unavailable: {e}")),
            Gateway::Remote(remote) => remote
                .command(&["health"], None, HEALTH_TIMEOUT)
                .await
                .map_err(|_| {
                    "gateway health check unavailable; upgrade the gateway daemon".to_owned()
                }),
        };
        match data {
            Ok(data) => serde_json::from_slice(&data).unwrap_or_else(|_| {
                Health::unavailable("gateway returned an invalid health report")
            }),
            Err(problem) => Health::unavailable(problem),
        }
    }

    /// The hostname rules, or the rules after one change.
    pub async fn rules(&self, change: Option<&RuleChange>) -> Result<Rules, GatewayError> {
        let data = match (self, change) {
            (Gateway::Native(native), None) => {
                native
                    .exchange("GET", "/v1/rules", None, RULES_TIMEOUT)
                    .await?
            }
            (Gateway::Native(native), Some(change)) => {
                let body = serde_json::to_vec(&json!({"args": change.args()}))
                    .map_err(|e| GatewayError::Refused(e.to_string()))?;
                native
                    .exchange("POST", "/v1/rules", Some(body), RULES_TIMEOUT)
                    .await?
            }
            (Gateway::Remote(remote), None) => {
                remote.command(&["rules"], None, RULES_TIMEOUT).await?
            }
            (Gateway::Remote(remote), Some(change)) => {
                let [action, name] = change.args();
                remote
                    .command(&["rules", action, name], None, RULES_TIMEOUT)
                    .await?
            }
        };
        serde_json::from_slice(&data).map_err(|_| {
            GatewayError::Incompatible("gateway returned invalid hostname rules".into())
        })
    }
}
