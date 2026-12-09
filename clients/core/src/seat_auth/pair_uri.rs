//! The single-use seat pairing URI:
//! `sw://pair?daemon=<id>&token=<tok>&tls_pin=<hex>&addrs=<csv>&iroh=<opt>&relays=<csv>`.

use serde::{Deserialize, Serialize};

use super::SeatAuthError;

const PREFIX: &str = "sw://pair?";

/// A parsed `sw://pair?...` URI. Unknown query parameters are ignored, so a later daemon may
/// add one without breaking an older controller.
#[derive(Clone, Default, Deserialize, Eq, PartialEq, Serialize, uniffi::Record)]
pub struct SeatPairUri {
    /// The host daemon's ID.
    pub daemon: String,
    /// The single-use pairing token.
    pub token: String,
    /// The SHA-256 of the daemon's TLS leaf (or SPKI), 64 lowercase hex digits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_pin: Option<String>,
    /// Direct `host:port` addresses (LAN or Tailnet).
    #[serde(default)]
    pub addrs: Vec<String>,
    /// The daemon's iroh endpoint ID, for off-Tailnet WAN pairing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iroh: Option<String>,
    /// Sovereign relay URLs the iroh dial may use.
    #[serde(default)]
    pub relays: Vec<String>,
}

impl std::fmt::Debug for SeatPairUri {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeatPairUri")
            .field("daemon", &self.daemon)
            .field("has_token", &!self.token.is_empty())
            .field("tls_pin", &self.tls_pin)
            .field("addrs", &self.addrs)
            .field("iroh", &self.iroh)
            .field("relays", &self.relays)
            .finish()
    }
}

impl SeatPairUri {
    /// Parses a pairing URI. `daemon` and `token` are required; `tls_pin`, when present, must
    /// be 64 hex digits (it is lowercased).
    pub fn parse(raw: &str) -> Result<Self, SeatAuthError> {
        let raw = raw.trim();
        let query = raw
            .get(..PREFIX.len())
            .filter(|p| p.eq_ignore_ascii_case(PREFIX))
            .and_then(|_| raw.get(PREFIX.len()..))
            .ok_or_else(|| invalid(format!("a pairing URI starts with {PREFIX}")))?;
        let query = query.split('#').next().unwrap_or_default();
        let mut uri = Self::default();
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            match key {
                "daemon" => uri.daemon = decode(value)?,
                "token" => uri.token = decode(value)?,
                "tls_pin" => uri.tls_pin = non_empty(decode(value)?),
                "addrs" => uri.addrs = decode_csv(value)?,
                "iroh" => uri.iroh = non_empty(decode(value)?),
                "relays" => uri.relays = decode_csv(value)?,
                _ => {}
            }
        }
        if uri.daemon.trim().is_empty() {
            return Err(invalid("the pairing URI has no daemon".into()));
        }
        if uri.token.trim().is_empty() {
            return Err(invalid("the pairing URI has no token".into()));
        }
        if let Some(pin) = &mut uri.tls_pin {
            if pin.len() != 64 || !pin.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(invalid("tls_pin must be 64 hex digits".into()));
            }
            *pin = pin.to_ascii_lowercase();
        }
        Ok(uri)
    }

    /// Formats the URI in its canonical parameter order, omitting empty optional parameters.
    #[must_use]
    pub fn format(&self) -> String {
        let mut out = format!(
            "{PREFIX}daemon={}&token={}",
            encode(&self.daemon),
            encode(&self.token)
        );
        if let Some(pin) = self.tls_pin.as_deref().filter(|s| !s.is_empty()) {
            out.push_str(&format!("&tls_pin={}", encode(pin)));
        }
        if !self.addrs.is_empty() {
            out.push_str(&format!("&addrs={}", encode_csv(&self.addrs)));
        }
        if let Some(iroh) = self.iroh.as_deref().filter(|s| !s.is_empty()) {
            out.push_str(&format!("&iroh={}", encode(iroh)));
        }
        if !self.relays.is_empty() {
            out.push_str(&format!("&relays={}", encode_csv(&self.relays)));
        }
        out
    }
}

impl std::fmt::Display for SeatPairUri {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.format())
    }
}

fn invalid(detail: String) -> SeatAuthError {
    SeatAuthError::Invalid { detail }
}

fn non_empty(s: String) -> Option<String> {
    (!s.trim().is_empty()).then_some(s)
}

fn is_kept(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'.' | b'_' | b'~' | b':' | b'/' | b'@' | b'[' | b']'
        )
}

fn encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if is_kept(b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn encode_csv(items: &[String]) -> String {
    items
        .iter()
        .map(|s| encode(s))
        .collect::<Vec<_>>()
        .join(",")
}

fn decode(value: &str) -> Result<String, SeatAuthError> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b'%' {
            let hex = value
                .get(i + 1..i + 3)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
                .ok_or_else(|| invalid(format!("bad percent-escape in {value:?}")))?;
            out.push(hex);
            i += 3;
        } else {
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| invalid(format!("{value:?} is not UTF-8")))
}

fn decode_csv(value: &str) -> Result<Vec<String>, SeatAuthError> {
    value
        .split(',')
        .filter(|s| !s.trim().is_empty())
        .map(decode)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_every_field() {
        let uri = SeatPairUri {
            daemon: "dmn_01HOST".into(),
            token: "pair_tok&=1".into(),
            tls_pin: Some("AB".repeat(32)),
            addrs: vec!["100.64.1.10:7443".into(), "[fd7a::1]:7443".into()],
            iroh: Some("e".repeat(64)),
            relays: vec![
                "https://relay.example.org".into(),
                "https://r2.example.org/a,b".into(),
            ],
        };
        let text = uri.format();
        assert!(text.starts_with("sw://pair?daemon=dmn_01HOST&token=pair_tok%26%3D1&tls_pin="));
        let parsed = SeatPairUri::parse(&text).unwrap();
        assert_eq!(parsed.tls_pin.as_deref(), Some("ab".repeat(32).as_str()));
        assert_eq!(parsed.addrs, uri.addrs);
        assert_eq!(parsed.relays, uri.relays);
        assert_eq!(parsed.iroh, uri.iroh);
        assert_eq!(parsed.token, uri.token);
        assert!(!format!("{parsed:?}").contains("pair_tok"));
    }

    #[test]
    fn minimal_uri_and_refusals() {
        let parsed = SeatPairUri::parse("sw://pair?daemon=d1&token=t1&future=x").unwrap();
        assert_eq!(parsed.format(), "sw://pair?daemon=d1&token=t1");
        assert!(parsed.addrs.is_empty() && parsed.iroh.is_none());
        for bad in [
            "https://pair?daemon=d1&token=t1",
            "sw://pair?daemon=d1",
            "sw://pair?token=t1",
            "sw://pair?daemon=d1&token=t1&tls_pin=abc",
            "sw://pair?daemon=d1&token=%zz",
        ] {
            assert!(SeatPairUri::parse(bad).is_err(), "{bad}");
        }
    }
}
