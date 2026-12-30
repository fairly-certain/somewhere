//! Seat capability sets, sovereign relay descriptors and viewer media endpoints.

use serde::{Deserialize, Serialize};

use super::SeatAuthError;

/// The capability names a seat grant or session request carries, in sorted order.
pub const SEAT_CAPABILITY_NAMES: [&str; 7] = [
    "camera",
    "clipboard_read",
    "clipboard_write",
    "diagnostics_stress",
    "input",
    "mic",
    "view",
];

fn is_false(v: &bool) -> bool {
    !*v
}

/// The capabilities a controller asks for, or a grant allows, on one seat.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize, uniffi::Record)]
pub struct SeatCapabilities {
    #[serde(default)]
    pub view: bool,
    #[serde(default)]
    pub input: bool,
    #[serde(default)]
    pub clipboard_read: bool,
    #[serde(default)]
    pub clipboard_write: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub mic: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub camera: bool,
    #[serde(default)]
    pub diagnostics_stress: bool,
}

impl SeatCapabilities {
    /// Watch only.
    #[must_use]
    pub fn view_only() -> Self {
        Self {
            view: true,
            ..Self::default()
        }
    }

    /// Watch, drive the keyboard and pointer, and use mic/camera.
    #[must_use]
    pub fn interactive() -> Self {
        Self {
            view: true,
            input: true,
            mic: true,
            camera: true,
            ..Self::default()
        }
    }

    /// Interactive plus both clipboard directions (never diagnostics stress).
    #[must_use]
    pub fn full() -> Self {
        Self {
            view: true,
            input: true,
            clipboard_read: true,
            clipboard_write: true,
            mic: true,
            camera: true,
            diagnostics_stress: false,
        }
    }

    /// A named preset: `view` (or `view_only`), `interactive` or `full`.
    pub fn preset(name: &str) -> Result<Self, SeatAuthError> {
        match name.trim().to_ascii_lowercase().as_str() {
            "view" | "view_only" | "view-only" => Ok(Self::view_only()),
            "interactive" => Ok(Self::interactive()),
            "full" => Ok(Self::full()),
            other => Err(SeatAuthError::Invalid {
                detail: format!("unknown seat capability preset {other:?} (view|interactive|full)"),
            }),
        }
    }

    /// The enabled capability names, sorted and comma-joined (`"camera,input,mic,view"`): the
    /// form the canonical `sw-seat-session-v1` message signs.
    #[must_use]
    pub fn caps_csv(&self) -> String {
        let enabled = [
            self.camera,
            self.clipboard_read,
            self.clipboard_write,
            self.diagnostics_stress,
            self.input,
            self.mic,
            self.view,
        ];
        SEAT_CAPABILITY_NAMES
            .iter()
            .zip(enabled)
            .filter_map(|(name, on)| on.then_some(*name))
            .collect::<Vec<_>>()
            .join(",")
    }

    /// Parses a comma-separated capability list; unknown names are refused.
    pub fn from_csv(raw: &str) -> Result<Self, SeatAuthError> {
        let mut caps = Self::default();
        for name in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            match name {
                "view" => caps.view = true,
                "input" => caps.input = true,
                "clipboard_read" => caps.clipboard_read = true,
                "clipboard_write" => caps.clipboard_write = true,
                "mic" => caps.mic = true,
                "camera" => caps.camera = true,
                "diagnostics_stress" => caps.diagnostics_stress = true,
                other => {
                    return Err(SeatAuthError::Invalid {
                        detail: format!("unknown seat capability {other:?}"),
                    });
                }
            }
        }
        Ok(caps)
    }

    /// Whether every capability in `self` is also in `allowed`.
    #[must_use]
    pub fn is_subset_of(&self, allowed: &Self) -> bool {
        (!self.view || allowed.view)
            && (!self.input || allowed.input)
            && (!self.clipboard_read || allowed.clipboard_read)
            && (!self.clipboard_write || allowed.clipboard_write)
            && (!self.mic || allowed.mic)
            && (!self.camera || allowed.camera)
            && (!self.diagnostics_stress || allowed.diagnostics_stress)
    }
}

/// Public n0 relay and discovery domains refused by every sovereign relay descriptor.
///
/// Mirrors `sw_sovereign::FORBIDDEN_PUBLIC_N0_SUFFIXES` directly because `sw-client-core`
/// must stay runtime-free and free of `iroh`/`sw-sovereign`.
pub const FORBIDDEN_PUBLIC_N0_SUFFIXES: [&str; 3] = ["iroh.network", "iroh.link", "n0.computer"];

/// Whether `host` is a public n0 relay or discovery domain (`*.iroh.network`, `*.iroh.link`,
/// `*.n0.computer`, or the apex itself). Trailing dots and case are ignored.
#[must_use]
pub fn is_public_n0_relay_host(host: &str) -> bool {
    let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
    FORBIDDEN_PUBLIC_N0_SUFFIXES.iter().any(|suffix| {
        normalized == *suffix
            || normalized
                .strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

/// The host of an `http(s)://` URL, without userinfo, port or brackets; `None` when the
/// text has no `scheme://host`.
#[must_use]
pub fn url_host(url: &str) -> Option<String> {
    let (_, rest) = url.trim().split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if let Some(bracketed) = host_port.strip_prefix('[') {
        bracketed.split_once(']')?.0
    } else {
        host_port.split(':').next().unwrap_or_default()
    };
    (!host.is_empty()).then(|| host.to_owned())
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// An operator-owned (sovereign) iroh relay set: the URLs, an optional admission token the
/// relay's front door (`fc-edge`, Caddy) checks as a Bearer token, and an optional region.
#[derive(Clone, Default, Deserialize, Eq, PartialEq, Serialize, uniffi::Record)]
pub struct RelayDescriptor {
    #[serde(default)]
    pub urls: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admission_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
}

impl std::fmt::Debug for RelayDescriptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayDescriptor")
            .field("urls", &self.urls)
            .field("has_admission_token", &self.admission_token.is_some())
            .field("region", &self.region)
            .finish()
    }
}

impl RelayDescriptor {
    /// A descriptor from a comma-separated URL list.
    #[must_use]
    pub fn from_csv(raw: &str) -> Self {
        Self {
            urls: raw
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect(),
            admission_token: None,
            region: None,
        }
    }

    /// Whether the descriptor names no relay (direct paths only).
    #[must_use]
    pub fn is_disabled(&self) -> bool {
        self.urls.is_empty()
    }

    /// The sovereignty check: every URL is `https://` (or `http://` to loopback when
    /// `allow_insecure_loopback`), has a host, and is not a public n0 domain. An admission
    /// token must be a single printable header-safe token.
    pub fn validate(&self, allow_insecure_loopback: bool) -> Result<(), SeatAuthError> {
        for url in &self.urls {
            let host = url_host(url).ok_or_else(|| SeatAuthError::Invalid {
                detail: format!("relay URL {url:?} has no host"),
            })?;
            let scheme = url.trim().split_once("://").map_or("", |(s, _)| s);
            let scheme_ok = scheme.eq_ignore_ascii_case("https")
                || (allow_insecure_loopback
                    && scheme.eq_ignore_ascii_case("http")
                    && is_loopback_host(&host));
            if !scheme_ok {
                return Err(SeatAuthError::Invalid {
                    detail: format!("relay URL {url:?} must use https"),
                });
            }
            if is_public_n0_relay_host(&host) {
                return Err(SeatAuthError::Sovereignty {
                    url: url.clone(),
                    host,
                });
            }
        }
        if let Some(token) = &self.admission_token
            && (token.trim().is_empty()
                || token
                    .bytes()
                    .any(|b| b.is_ascii_control() || b == b' ' || !b.is_ascii()))
        {
            return Err(SeatAuthError::Invalid {
                detail: "relay admission token must be a non-empty header-safe token".into(),
            });
        }
        Ok(())
    }
}

/// A viewer's iroh media endpoints: one for the video-out (`VO`) channel and one for the
/// video-in/input (`VI`) channel, with the relays both may use.
#[derive(Clone, Default, Deserialize, Eq, PartialEq, Serialize, uniffi::Record)]
pub struct IrohMediaEndpoints {
    pub vo_endpoint_id: String,
    pub vi_endpoint_id: String,
    #[serde(default)]
    pub relay_urls: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admission_token: Option<String>,
}

impl std::fmt::Debug for IrohMediaEndpoints {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IrohMediaEndpoints")
            .field("vo_endpoint_id", &self.vo_endpoint_id)
            .field("vi_endpoint_id", &self.vi_endpoint_id)
            .field("relay_urls", &self.relay_urls)
            .field("has_admission_token", &self.admission_token.is_some())
            .finish()
    }
}

impl IrohMediaEndpoints {
    /// Both endpoint IDs are present and the relays pass the sovereignty check.
    pub fn validate(&self) -> Result<(), SeatAuthError> {
        if self.vo_endpoint_id.trim().is_empty() || self.vi_endpoint_id.trim().is_empty() {
            return Err(SeatAuthError::Invalid {
                detail: "viewer iroh endpoints need both vo_endpoint_id and vi_endpoint_id".into(),
            });
        }
        RelayDescriptor {
            urls: self.relay_urls.clone(),
            admission_token: self.admission_token.clone(),
            region: None,
        }
        .validate(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caps_csv_is_sorted_and_joins_enabled_names() {
        assert_eq!(
            SeatCapabilities::interactive().caps_csv(),
            "camera,input,mic,view"
        );
        assert_eq!(SeatCapabilities::default().caps_csv(), "");
        assert_eq!(
            SeatCapabilities::full().caps_csv(),
            "camera,clipboard_read,clipboard_write,input,mic,view"
        );
        let all = SeatCapabilities {
            diagnostics_stress: true,
            ..SeatCapabilities::full()
        };
        assert_eq!(
            all.caps_csv(),
            "camera,clipboard_read,clipboard_write,diagnostics_stress,input,mic,view"
        );
        assert_eq!(SeatCapabilities::from_csv(&all.caps_csv()).unwrap(), all);
        assert!(SeatCapabilities::from_csv("view,root").is_err());
        assert!(SeatCapabilities::view_only().is_subset_of(&SeatCapabilities::interactive()));
        assert!(!SeatCapabilities::full().is_subset_of(&SeatCapabilities::interactive()));
    }

    #[test]
    fn relay_descriptor_refuses_public_n0_domains() {
        for bad in [
            "https://use1-1.relay.iroh.network",
            "https://iroh.network/",
            "https://dns.iroh.link",
            "https://relay.n0.computer.",
            "https://user@EUW1.RELAY.IROH.NETWORK:443/path",
        ] {
            let err = RelayDescriptor::from_csv(bad).validate(false).unwrap_err();
            assert!(
                matches!(err, SeatAuthError::Sovereignty { .. }),
                "{bad}: {err}"
            );
        }
        let ok = RelayDescriptor {
            urls: vec![
                "https://relay.example.org".into(),
                "https://[2001:db8::1]:8443".into(),
            ],
            admission_token: Some("tok_abc".into()),
            region: Some("eu".into()),
        };
        ok.validate(false).unwrap();
        assert!(
            RelayDescriptor::from_csv("http://relay.example.org")
                .validate(true)
                .is_err()
        );
        RelayDescriptor::from_csv("http://127.0.0.1:3340")
            .validate(true)
            .unwrap();
        assert!(
            RelayDescriptor::from_csv("http://127.0.0.1:3340")
                .validate(false)
                .is_err()
        );
        assert!(
            RelayDescriptor::from_csv("notaurl")
                .validate(false)
                .is_err()
        );
        let bad_token = RelayDescriptor {
            admission_token: Some("two words".into()),
            ..RelayDescriptor::default()
        };
        assert!(bad_token.validate(false).is_err());
        assert!(!format!("{ok:?}").contains("tok_abc"));
        assert!(is_public_n0_relay_host("n0.computer"));
        assert!(!is_public_n0_relay_host("notn0.computer"));
    }
}
