//! High-level VPN operating mode (`vpn.mode`: `none`, `external`, or `managed`) and
//! lightweight TCP reachability probing for `external` mode.

use std::fmt;
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// High-level VPN operating mode (`vpn.mode` in `forge.yaml`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VpnMode {
    /// No VPN managed or probed; direct host networking.
    None,
    /// User manages their own VPN client; Forge checks optional TCP `probe_targets`.
    External,
    /// Forge manages the split-DNS / tunnel gateway (`remote`, `native`, `userspace`).
    #[default]
    Managed,
}

impl VpnMode {
    pub fn as_str(self) -> &'static str {
        match self {
            VpnMode::None => "none",
            VpnMode::External => "external",
            VpnMode::Managed => "managed",
        }
    }
}

impl fmt::Display for VpnMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A `vpn.mode` this build does not know.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown VPN mode {0:?}; use none, external or managed")]
pub struct UnknownMode(pub String);

impl FromStr for VpnMode {
    type Err = UnknownMode;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text.trim() {
            "none" => Ok(VpnMode::None),
            "external" => Ok(VpnMode::External),
            "" | "managed" => Ok(VpnMode::Managed),
            other => Err(UnknownMode(other.to_owned())),
        }
    }
}

/// Checks TCP reachability of one `host:port` target for `vpn.mode: external`.
pub trait TargetProber: Send + Sync + fmt::Debug {
    fn probe(&self, target: &str) -> Result<(), String>;
}

/// Standard TCP connect probe with a short timeout.
#[derive(Debug, Clone, Copy)]
pub struct TcpProber {
    pub timeout: Duration,
}

impl Default for TcpProber {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(2),
        }
    }
}

impl TargetProber for TcpProber {
    fn probe(&self, target: &str) -> Result<(), String> {
        let mut addrs = target
            .to_socket_addrs()
            .map_err(|e| format!("resolve failed: {e}"))?;
        let Some(addr) = addrs.next() else {
            return Err("no addresses resolved".into());
        };
        TcpStream::connect_timeout(&addr, self.timeout)
            .map(|_| ())
            .map_err(|e| format!("connect failed: {e}"))
    }
}

/// Result of probing one external VPN target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeOutcome {
    pub target: String,
    pub reachable: bool,
    pub error: Option<String>,
}

impl ProbeOutcome {
    pub fn to_json(&self) -> Value {
        json!({
            "target": self.target,
            "reachable": self.reachable,
            "error": self.error,
        })
    }
}

/// Mode-specific options passed alongside [`crate::Reach`] when registering the family.
#[derive(Debug, Clone)]
pub struct ModeOptions {
    pub mode: VpnMode,
    pub probe_targets: Vec<String>,
    pub prober: Arc<dyn TargetProber>,
    /// Whether `gateway.upgrade.v1` is registered on remote placements.
    pub signed_gateway_upgrade: bool,
    /// Optional path to append `gateway.upgrade.rolled_back` NDJSON evidence packets.
    pub evidence_path: Option<PathBuf>,
}

impl Default for ModeOptions {
    fn default() -> Self {
        Self {
            mode: VpnMode::Managed,
            probe_targets: Vec::new(),
            prober: Arc::new(TcpProber::default()),
            signed_gateway_upgrade: false,
            evidence_path: None,
        }
    }
}

impl ModeOptions {
    pub fn probe_all(&self) -> Vec<ProbeOutcome> {
        self.probe_targets
            .iter()
            .map(|target| match self.prober.probe(target) {
                Ok(()) => ProbeOutcome {
                    target: target.clone(),
                    reachable: true,
                    error: None,
                },
                Err(error) => ProbeOutcome {
                    target: target.clone(),
                    reachable: false,
                    error: Some(error),
                },
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use super::*;

    #[test]
    fn vpn_mode_parses_known_values() {
        assert_eq!("none".parse(), Ok(VpnMode::None));
        assert_eq!("external".parse(), Ok(VpnMode::External));
        assert_eq!("managed".parse(), Ok(VpnMode::Managed));
        assert_eq!("".parse(), Ok(VpnMode::Managed));
        assert!("unknown".parse::<VpnMode>().is_err());
    }

    #[test]
    fn tcp_prober_distinguishes_listening_and_closed_ports() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let open_addr = listener.local_addr().expect("local addr").to_string();

        let closed_listener = TcpListener::bind("127.0.0.1:0").expect("bind closed");
        let closed_addr = closed_listener
            .local_addr()
            .expect("closed addr")
            .to_string();
        drop(closed_listener);

        let options = ModeOptions {
            mode: VpnMode::External,
            probe_targets: vec![open_addr.clone(), closed_addr.clone()],
            prober: Arc::new(TcpProber {
                timeout: Duration::from_millis(250),
            }),
            ..ModeOptions::default()
        };
        let outcomes = options.probe_all();
        assert_eq!(outcomes.len(), 2);
        assert!(outcomes[0].reachable, "open port should be reachable");
        assert!(outcomes[0].error.is_none());
        assert!(!outcomes[1].reachable, "closed port should be unreachable");
        assert!(outcomes[1].error.is_some());
    }
}
