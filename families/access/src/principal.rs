//! Who a request is from: a machine, by its one name, or a provider bundle's process, by its
//! module and its executable's digest (K3). The broker knows a principal only from the socket
//! that accepted the connection, never from what the request says.

use std::fmt;
use std::str::FromStr;

/// A principal of brokered access.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Principal {
    /// `machine:<kind>/<name>`, the machine's name as the machines View names it.
    Machine(String),
    /// `bundle:<module>@<executable digest>`: K3 gives a bundle's process its route.
    Bundle { module: String, digest: String },
}

/// A text that is not a principal.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0:?} is not a principal: machine:<kind>/<name> or bundle:<module>@<digest>")]
pub struct NotAPrincipal(pub String);

impl Principal {
    /// The machine `name`, as the machines View names it.
    pub fn machine(name: impl Into<String>) -> Self {
        Principal::Machine(name.into())
    }
}

impl fmt::Display for Principal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Principal::Machine(name) => write!(f, "machine:{name}"),
            Principal::Bundle { module, digest } => write!(f, "bundle:{module}@{digest}"),
        }
    }
}

impl FromStr for Principal {
    type Err = NotAPrincipal;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let bad = || NotAPrincipal(text.to_owned());
        if let Some(name) = text.strip_prefix("machine:") {
            if name.is_empty() || name.contains(char::is_whitespace) {
                return Err(bad());
            }
            return Ok(Principal::Machine(name.to_owned()));
        }
        let (module, digest) = text
            .strip_prefix("bundle:")
            .and_then(|rest| rest.split_once('@'))
            .ok_or_else(bad)?;
        if module.is_empty() || digest.is_empty() {
            return Err(bad());
        }
        Ok(Principal::Bundle {
            module: module.to_owned(),
            digest: digest.to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_principal_reads_back_as_written() {
        for text in ["machine:docker/int-1", "bundle:docker@sha256:ab12"] {
            assert_eq!(text.parse::<Principal>().unwrap().to_string(), text);
        }
        for bad in ["int-1", "machine:", "bundle:docker", "bundle:@x", "user:me"] {
            assert!(bad.parse::<Principal>().is_err(), "{bad}");
        }
    }
}
