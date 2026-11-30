//! Where the work VPN gateway runs ([`Placement`], `vpn.placement`).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// `vpn.placement`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Placement {
    /// A cloud machine, controlled through `sw-vpnd` over Tailscale SSH. The default.
    Remote,
    /// A machine on this computer: not available yet.
    Local,
    /// A process on this computer, controlled through its HTTP API on a Unix socket.
    Native,
    /// Isolated userspace tunnel stack (`sw-vpnd multi` — WireGuard/gVisor, Tailscale, OpenConnect).
    Userspace,
}

impl Placement {
    pub fn as_str(self) -> &'static str {
        match self {
            Placement::Remote => "remote",
            Placement::Local => "local",
            Placement::Native => "native",
            Placement::Userspace => "userspace",
        }
    }

    /// Whether the gateway runs on the computer this daemon runs on, so the switch here is
    /// the gateway's own.
    pub fn here(self) -> bool {
        matches!(self, Placement::Native | Placement::Userspace)
    }
}

impl fmt::Display for Placement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A `vpn.placement` this build does not know.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown VPN placement {0:?}; use remote, local, native or userspace")]
pub struct UnknownPlacement(pub String);

impl FromStr for Placement {
    type Err = UnknownPlacement;

    /// Empty is remote, for configurations written before the setting existed.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text.trim() {
            "" | "remote" => Ok(Placement::Remote),
            "local" => Ok(Placement::Local),
            "native" => Ok(Placement::Native),
            "userspace" => Ok(Placement::Userspace),
            other => Err(UnknownPlacement(other.to_owned())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_placement_reads_as_the_cli_wrote_it() {
        assert_eq!("".parse(), Ok(Placement::Remote));
        assert_eq!("remote".parse(), Ok(Placement::Remote));
        assert_eq!("native".parse(), Ok(Placement::Native));
        assert_eq!("local".parse(), Ok(Placement::Local));
        assert_eq!("userspace".parse(), Ok(Placement::Userspace));
        assert!("boat".parse::<Placement>().is_err());
        assert!(
            Placement::Native.here() && Placement::Userspace.here() && !Placement::Remote.here()
        );
    }
}
