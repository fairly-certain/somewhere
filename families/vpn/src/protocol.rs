//! The gateway's control protocol, version 1, as `sw-vpnd` and the native gateway speak
//! it, and the contract shapes the family's results and rows take from it: `VPNStatus`,
//! `Health`, `HostnameRules` and `HostnameRuleRow`.
//!
//! A VPN state is a closed set ([`VpnState`]). A state this build does not know means the
//! gateway is newer, so it is refused as incompatible rather than guessed at.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sw_kernel_types::Secret;

/// The control protocol this build speaks.
pub const PROTOCOL: u32 = 1;

/// What a control request asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Status,
    Connect,
    Disconnect,
    Code,
    Off,
    On,
}

/// One control request. A code is transient request data: it is never printed, and the
/// request that carries it is dropped once sent.
#[derive(Serialize)]
pub struct Request<'a> {
    protocol: u32,
    action: Action,
    #[serde(skip_serializing_if = "Option::is_none")]
    attempt_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<&'a str>,
}

impl fmt::Debug for Request<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("action", &self.action)
            .field("attempt_id", &self.attempt_id)
            .field("code", &self.code.map(|c| c.chars().count()))
            .finish()
    }
}

impl<'a> Request<'a> {
    /// A request with no code.
    pub fn new(action: Action) -> Self {
        Self {
            protocol: PROTOCOL,
            action,
            attempt_id: None,
            code: None,
        }
    }

    /// The code the person gave for the gateway's request `attempt`.
    pub fn code(attempt: &'a str, code: &'a Secret) -> Self {
        Self {
            protocol: PROTOCOL,
            action: Action::Code,
            attempt_id: Some(attempt),
            code: Some(code.expose()),
        }
    }

    pub fn action(&self) -> Action {
        self.action
    }
}

/// The gateway's answer to a code for a request that is no longer current. It crosses the
/// protocol as text, so it is matched exactly.
pub const STALE_ATTEMPT: &str =
    "authentication request is stale; refresh status before entering a fresh code";

/// A control answer: an error the gateway refused with, and its status after the request.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct Response {
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub status: Status,
}

/// The gateway's VPN status as it sends it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Status {
    #[serde(default)]
    pub protocol: u32,
    #[serde(default)]
    pub desired_connected: bool,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub attempt_id: String,
    #[serde(default)]
    pub problem: String,
}

/// The contract's VPN states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VpnState {
    Disconnected,
    Connecting,
    Authenticating,
    NeedsCode,
    Connected,
    Reconnecting,
    AuthenticationFailed,
    ManualRenewalRequired,
    Off,
}

impl VpnState {
    pub const ALL: [VpnState; 9] = [
        VpnState::Disconnected,
        VpnState::Connecting,
        VpnState::Authenticating,
        VpnState::NeedsCode,
        VpnState::Connected,
        VpnState::Reconnecting,
        VpnState::AuthenticationFailed,
        VpnState::ManualRenewalRequired,
        VpnState::Off,
    ];

    pub fn wire(self) -> &'static str {
        match self {
            VpnState::Disconnected => "disconnected",
            VpnState::Connecting => "connecting",
            VpnState::Authenticating => "authenticating",
            VpnState::NeedsCode => "needs-code",
            VpnState::Connected => "connected",
            VpnState::Reconnecting => "reconnecting",
            VpnState::AuthenticationFailed => "authentication-failed",
            VpnState::ManualRenewalRequired => "manual-renewal-required",
            VpnState::Off => "off",
        }
    }

    /// The tunnel waits on the person: a code to enter, a code refused, or a session to
    /// renew by hand. Nothing but the person's sign-in moves it on.
    pub fn needs_login(self) -> bool {
        matches!(
            self,
            VpnState::NeedsCode | VpnState::AuthenticationFailed | VpnState::ManualRenewalRequired
        )
    }

    /// On its way to connected without the person.
    pub fn moving(self) -> bool {
        matches!(
            self,
            VpnState::Connecting | VpnState::Reconnecting | VpnState::Authenticating
        )
    }
}

impl fmt::Display for VpnState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.wire())
    }
}

/// A VPN state this build does not know.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown VPN state {0:?}")]
pub struct UnknownState(pub String);

impl FromStr for VpnState {
    type Err = UnknownState;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        VpnState::ALL
            .into_iter()
            .find(|s| s.wire() == text)
            .ok_or_else(|| UnknownState(text.to_owned()))
    }
}

impl Status {
    /// The state, refused when this build does not know it.
    pub fn vpn_state(&self) -> Result<VpnState, UnknownState> {
        self.state.parse()
    }

    /// The contract's `VPNStatus`; the attempt only while a code is asked for.
    pub fn contract(&self, contract_version: u32) -> Result<Value, UnknownState> {
        let state = self.vpn_state()?;
        let mut out = json!({
            "contract_version": contract_version,
            "state": state.wire(),
            "desired_connected": self.desired_connected,
        });
        if state == VpnState::NeedsCode && !self.attempt_id.is_empty() {
            out["attempt_id"] = json!(self.attempt_id);
        }
        if !self.problem.is_empty() {
            out["problem"] = json!(self.problem);
        }
        Ok(out)
    }
}

/// The gateway's own health report.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct Health {
    #[serde(default)]
    pub services: BTreeMap<String, String>,
    #[serde(default)]
    pub tunnel: String,
    #[serde(default)]
    pub unapproved_routes: Vec<String>,
    #[serde(default)]
    pub vpn_dns: String,
    #[serde(default)]
    pub problems: Vec<String>,
    #[serde(default)]
    pub key_expiry: Option<String>,
    #[serde(default)]
    pub daemon: Option<Value>,
    #[serde(default)]
    pub control_service: Option<Value>,
    #[serde(default)]
    pub proxy: Option<Value>,
    #[serde(default)]
    pub address_pool: Option<Value>,
    #[serde(default)]
    pub dns: Option<Value>,
}

impl Health {
    /// A health report that could not be read, as one problem.
    pub fn unavailable(problem: impl Into<String>) -> Self {
        Self {
            problems: vec![problem.into()],
            ..Self::default()
        }
    }

    /// Runtime degradation problems worth surfacing in `readiness.check.vpn.v1` beyond
    /// the tunnel-down state that the `switch` row already reports.
    pub fn runtime_problems(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .problems
            .iter()
            .filter(|p| p.as_str() != "work VPN tunnel is down")
            .cloned()
            .collect();
        if !self.unapproved_routes.is_empty() && !out.iter().any(|p| p.contains("await approval")) {
            out.push(format!(
                "Tailscale routes await approval: {}",
                self.unapproved_routes.join(", ")
            ));
        }
        out
    }

    /// The contract's `Health`: ok when there is no problem.
    pub fn contract(&self) -> Value {
        let mut out = Map::new();
        out.insert("ok".into(), json!(self.problems.is_empty()));
        out.insert("services".into(), json!(self.services));
        out.insert("problems".into(), json!(self.problems));
        if !self.tunnel.is_empty() {
            out.insert("tunnel".into(), json!(self.tunnel));
        }
        if !self.unapproved_routes.is_empty() {
            out.insert("unapproved_routes".into(), json!(self.unapproved_routes));
        }
        if !self.vpn_dns.is_empty() {
            out.insert("vpn_dns".into(), json!(self.vpn_dns));
        }
        for (name, value) in [
            ("key_expiry", self.key_expiry.as_ref().map(|k| json!(k))),
            ("daemon", self.daemon.clone()),
            ("control_service", self.control_service.clone()),
            ("proxy", self.proxy.clone()),
            ("address_pool", self.address_pool.clone()),
            ("dns", self.dns.clone()),
        ] {
            if let Some(value) = value.filter(|v| !v.is_null()) {
                out.insert(name.into(), value);
            }
        }
        Value::Object(out)
    }
}

/// The gateway's hostname rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Rules {
    #[serde(default)]
    pub proxy_domains: Vec<String>,
    #[serde(default)]
    pub direct_domains: Vec<String>,
    #[serde(default)]
    pub direct_dns_server: String,
    #[serde(default)]
    pub dns_domains: Vec<String>,
    #[serde(default)]
    pub routes: Vec<String>,
    #[serde(default)]
    pub synthetic_prefix: String,
    /// The gateway's tailnet address, where clients send rule DNS queries; empty until the
    /// gateway has joined the tailnet.
    #[serde(default)]
    pub dns_address: String,
}

impl Rules {
    /// The contract's `HostnameRules`.
    pub fn contract(&self, contract_version: u32) -> Value {
        let mut out = json!({
            "contract_version": contract_version,
            "proxy_domains": self.proxy_domains,
            "direct_domains": self.direct_domains,
            "dns_domains": self.dns_domains,
            "routes": self.routes,
            "synthetic_prefix": self.synthetic_prefix,
            "direct_dns_server": self.direct_dns_server,
        });
        if !self.dns_address.is_empty() {
            out["dns_address"] = json!(self.dns_address);
        }
        out
    }

    /// The rules View's rows: one `HostnameRuleRow` per name sent through the VPN, per
    /// direct exception, per suffix resolved through the VPN only and per advertised route,
    /// then the gateway's own row, named by its placement. Each carries its key,
    /// `<kind>/<name>`.
    pub fn rows(&self, placement: &str) -> Vec<Value> {
        let mut rows = Vec::new();
        for (kind, names) in [
            ("rule", &self.proxy_domains),
            ("exception", &self.direct_domains),
            ("dns", &self.dns_domains),
            ("route", &self.routes),
        ] {
            rows.extend(
                names.iter().map(
                    |name| json!({"key": format!("{kind}/{name}"), "kind": kind, "name": name}),
                ),
            );
        }
        let mut gateway = json!({
            "key": format!("gateway/{placement}"),
            "kind": "gateway",
            "name": placement,
            "synthetic_prefix": self.synthetic_prefix,
            "direct_dns_server": self.direct_dns_server,
        });
        if !self.dns_address.is_empty() {
            gateway["dns_address"] = json!(self.dns_address);
        }
        rows.push(gateway);
        rows
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_state_outside_the_set_is_refused_and_a_code_never_prints() {
        for state in VpnState::ALL {
            assert_eq!(state.wire().parse::<VpnState>(), Ok(state));
        }
        let newer = Status {
            state: "quantum".into(),
            ..Status::default()
        };
        assert!(newer.contract(7).is_err());
        let asking = Status {
            state: "needs-code".into(),
            attempt_id: "a-1".into(),
            ..Status::default()
        };
        assert_eq!(
            asking.contract(7).expect("known")["attempt_id"],
            json!("a-1")
        );
        let connected = Status {
            state: "connected".into(),
            attempt_id: "a-1".into(),
            ..Status::default()
        };
        assert!(
            connected
                .contract(7)
                .expect("known")
                .get("attempt_id")
                .is_none()
        );

        let code = Secret::new("123456".into());
        let request = Request::code("a-1", &code);
        assert!(!format!("{request:?}").contains("123456"));
        let sent = serde_json::to_value(&request).expect("json");
        assert_eq!(sent["action"], "code");
        assert_eq!(sent["code"], "123456");
        assert_eq!(
            serde_json::to_value(Request::new(Action::Status)).expect("json"),
            json!({"protocol": 1, "action": "status"})
        );
    }

    #[test]
    fn the_rules_rows_name_each_kind_and_end_with_the_gateway() {
        let rules = Rules {
            proxy_domains: vec!["corp.example.com".into()],
            direct_domains: vec!["www.corp.example.com".into()],
            dns_domains: vec!["corp.internal".into()],
            routes: vec!["10.0.0.0/8".into()],
            synthetic_prefix: "100.64.100.0/22".into(),
            direct_dns_server: "1.1.1.1".into(),
            dns_address: "100.64.0.1".into(),
        };
        let rows = rules.rows("native");
        let keys: Vec<&str> = rows.iter().filter_map(|r| r["key"].as_str()).collect();
        assert_eq!(
            keys,
            [
                "rule/corp.example.com",
                "exception/www.corp.example.com",
                "dns/corp.internal",
                "route/10.0.0.0/8",
                "gateway/native"
            ]
        );
        assert_eq!(rows[4]["dns_address"], "100.64.0.1");
        let health = Health::unavailable("gateway health check unavailable").contract();
        assert_eq!(health["ok"], false);
        assert_eq!(health["services"], json!({}));
    }

    #[test]
    fn health_deserialises_legacy_and_phase1_pool_and_dns_telemetry() {
        let legacy: Health =
            serde_json::from_value(json!({"tunnel": "up", "vpn_dns": "ok"})).expect("legacy");
        assert!(legacy.address_pool.is_none());
        assert!(legacy.dns.is_none());
        assert!(legacy.runtime_problems().is_empty());

        let rich: Health = serde_json::from_value(json!({
            "tunnel": "missing",
            "vpn_dns": "not-checked",
            "unapproved_routes": ["198.19.0.0/16"],
            "address_pool": {"prefix": "198.19.0.0/24", "used": 254, "capacity": 254, "utilization_pct": 100},
            "dns": {"assign_failed": 3, "upstream_failed": 0, "blocked_needs_code": 1},
            "problems": [
                "work VPN tunnel is down",
                "synthetic address pool exhausted (254/254 in 198.19.0.0/24, 3 DNS assignment failures)"
            ]
        }))
        .expect("phase1");
        let contract = rich.contract();
        assert_eq!(contract["ok"], false);
        assert_eq!(contract["unapproved_routes"], json!(["198.19.0.0/16"]));
        assert_eq!(contract["address_pool"]["used"], 254);
        assert_eq!(contract["dns"]["assign_failed"], 3);
        let runtime = rich.runtime_problems();
        assert_eq!(runtime.len(), 2);
        assert!(runtime[0].contains("pool exhausted"));
        assert!(runtime[1].contains("198.19.0.0/16"));
    }
}
