//! Seat access wire types (Wave 6 frozen contract): the signed `SeatSessionRequest` a
//! controller presents to start a screen or KVM session, the capability set a
//! `SeatAccessGrant` holds, the `iroh` media endpoints of a Seat v2 viewer, the pluggable
//! `RelayDescriptor`, and the `/v1/devices/seat/*` admin requests.

use serde::{Deserialize, Serialize};

use crate::seat_crypto::{
    self, ControllerKey, MAX_CLOCK_SKEW_S, MAX_SEAT_REQUEST_WINDOW_S, SEAT_SESSION_DOMAIN,
    SeatCryptoError,
};

fn is_false(v: &bool) -> bool {
    !*v
}

/// The capabilities a grant holds and a request asks for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
    /// View, input, mic and camera: what a pairing grants unless told otherwise.
    pub const VIEW_AND_INPUT: Self = Self {
        view: true,
        input: true,
        clipboard_read: false,
        clipboard_write: false,
        mic: true,
        camera: true,
        diagnostics_stress: false,
    };

    /// Every capability: what a legacy `device_grants.json` daemon grant carried.
    pub const ALL: Self = Self {
        view: true,
        input: true,
        clipboard_read: true,
        clipboard_write: true,
        mic: true,
        camera: true,
        diagnostics_stress: true,
    };

    /// View, input, mic, camera and both clipboard directions, never `diagnostics_stress`:
    /// the `full` preset.
    pub const FULL: Self = Self {
        view: true,
        input: true,
        clipboard_read: true,
        clipboard_write: true,
        mic: true,
        camera: true,
        diagnostics_stress: false,
    };

    /// View only: the `view` preset.
    pub const VIEW_ONLY: Self = Self {
        view: true,
        input: false,
        clipboard_read: false,
        clipboard_write: false,
        mic: false,
        camera: false,
        diagnostics_stress: false,
    };

    /// A named preset: `view` (or `view_only`), `interactive` or `full`, as `sw admin seat`
    /// sends it in `caps_preset`.
    pub fn preset(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "view" | "view_only" => Some(Self::VIEW_ONLY),
            "interactive" => Some(Self::VIEW_AND_INPUT),
            "full" => Some(Self::FULL),
            _ => None,
        }
    }

    /// The capabilities a grant or pairing asks for: the explicit set when one is given,
    /// else the named preset, else `None` (the daemon's default).
    pub fn resolve(explicit: Option<Self>, preset: Option<&str>) -> Result<Option<Self>, String> {
        let named = match preset.map(str::trim).filter(|p| !p.is_empty()) {
            None => None,
            Some(name) => Some(Self::preset(name).ok_or_else(|| {
                format!("caps_preset {name:?} must be view, interactive or full")
            })?),
        };
        Ok(explicit.or(named))
    }

    /// The enabled capability names, sorted: `camera`, `clipboard_read`, `clipboard_write`,
    /// `diagnostics_stress`, `input`, `mic`, `view`.
    pub fn names(&self) -> Vec<&'static str> {
        [
            ("camera", self.camera),
            ("clipboard_read", self.clipboard_read),
            ("clipboard_write", self.clipboard_write),
            ("diagnostics_stress", self.diagnostics_stress),
            ("input", self.input),
            ("mic", self.mic),
            ("view", self.view),
        ]
        .into_iter()
        .filter_map(|(name, on)| on.then_some(name))
        .collect()
    }

    /// The comma-joined sorted capability names the signing message carries.
    pub fn csv(&self) -> String {
        self.names().join(",")
    }

    /// Only the capabilities both hold.
    pub fn intersect(&self, other: &Self) -> Self {
        Self {
            view: self.view && other.view,
            input: self.input && other.input,
            clipboard_read: self.clipboard_read && other.clipboard_read,
            clipboard_write: self.clipboard_write && other.clipboard_write,
            mic: self.mic && other.mic,
            camera: self.camera && other.camera,
            diagnostics_stress: self.diagnostics_stress && other.diagnostics_stress,
        }
    }
}

/// A Seat v2 viewer's `iroh` media endpoints for off-LAN, off-tailnet WAN sessions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IrohMediaEndpointsWire {
    pub vo_endpoint_id: String,
    pub vi_endpoint_id: String,
    #[serde(default)]
    pub relay_urls: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admission_token: Option<String>,
}

/// The operator's sovereign `iroh` relays: never the public n0 relays.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayDescriptor {
    pub urls: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admission_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
}

/// Whether `url`'s host is one of n0's public relay domains, which a sovereign seat never uses.
pub fn is_public_n0_relay(url: &str) -> bool {
    let trimmed = url.trim();
    let rest = trimmed.split_once("://").map_or(trimmed, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    let host = host_port
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.');
    let host = host.to_ascii_lowercase();
    ["iroh.network", "iroh.link", "n0.computer"]
        .iter()
        .any(|d| host == *d || host.ends_with(&format!(".{d}")))
}

/// A sovereign relay URL: HTTPS, with a host, and not one of n0's public relays.
pub fn validate_relay_url(url: &str) -> Result<String, String> {
    let trimmed = url.trim();
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err(format!("relay URL {trimmed:?} must use https://"));
    };
    if rest.is_empty() || rest.starts_with('/') {
        return Err(format!("relay URL {trimmed:?} names no host"));
    }
    if is_public_n0_relay(trimmed) {
        return Err(format!(
            "relay URL {trimmed:?} is a public n0 relay; a sovereign seat names its own"
        ));
    }
    Ok(trimmed.to_owned())
}

/// The signed request a hardware-anchored controller presents for one seat session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeatSessionRequestWire {
    pub version: u32,
    pub controller_key_id: String,
    pub controller_spki_b64: String,
    pub target_daemon: String,
    pub target_seat: String,
    pub requested_caps: SeatCapabilities,
    pub viewer_vo_pin: String,
    pub viewer_vi_pin: String,
    pub nonce: String,
    pub issued_at_unix_s: i64,
    pub expires_at_unix_s: i64,
    pub signature_b64: String,
}

/// Why a seat session request was refused, each with its `SW_*` reason.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SeatRequestError {
    #[error("unsupported seat request version {0} (expected 1)")]
    Version(u32),
    #[error("{0}")]
    Crypto(#[from] SeatCryptoError),
    #[error("the seat request's window is invalid or longer than {MAX_SEAT_REQUEST_WINDOW_S}s")]
    Window,
    #[error("the seat request is expired or not yet valid")]
    Stale,
    #[error("the seat request names target daemon {0:?}, not this daemon")]
    TargetDaemon(String),
    #[error("the seat request names seat {got:?}, not {want:?}")]
    TargetSeat { got: String, want: String },
    #[error("the seat request's {0} pin does not match the viewer's node ID")]
    Pin(&'static str),
    #[error("the seat request's nonce must be 32 lowercase hex characters")]
    Nonce,
    #[error("the seat request's {0} must be a single line")]
    Field(&'static str),
    #[error("the seat request's nonce was already used")]
    Replay,
}

impl SeatRequestError {
    /// The wire reason this refusal is reported with.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Replay => "SW_SEAT_REQUEST_REPLAYED",
            Self::Stale | Self::Window => "SW_SEAT_REQUEST_EXPIRED",
            Self::Crypto(_) => "SW_SEAT_REQUEST_SIGNATURE",
            Self::Version(_)
            | Self::TargetDaemon(_)
            | Self::TargetSeat { .. }
            | Self::Pin(_)
            | Self::Nonce
            | Self::Field(_) => "SW_SEAT_REQUEST_INVALID",
        }
    }
}

/// What a verifier holds a request to.
#[derive(Debug, Clone, Copy)]
pub struct SeatRequestExpectations<'a> {
    pub now_unix_s: i64,
    /// The names this daemon answers to: its daemon ID, short host name, and `local`.
    pub target_daemons: &'a [&'a str],
    pub target_seat: &'a str,
    pub viewer_node_id: Option<&'a str>,
    pub viewer_media_node_id: Option<&'a str>,
}

impl SeatSessionRequestWire {
    /// The canonical UTF-8 message the controller signed.
    pub fn signing_message(&self) -> String {
        format!(
            "{SEAT_SESSION_DOMAIN}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            self.controller_key_id,
            self.target_daemon,
            self.target_seat,
            self.requested_caps.csv(),
            self.viewer_vo_pin,
            self.viewer_vi_pin,
            self.nonce,
            self.issued_at_unix_s,
            self.expires_at_unix_s
        )
    }

    /// The signature, key binding, window, clock skew, target and viewer pins; the nonce's
    /// replay is the caller's [`seat_crypto::NonceCache`]. Answers the normalized key ID.
    pub fn verify(&self, expect: &SeatRequestExpectations<'_>) -> Result<String, SeatRequestError> {
        if self.version != 1 {
            return Err(SeatRequestError::Version(self.version));
        }
        // A line break in a field would let two different requests share one signing message.
        for (name, value) in [
            ("controller_key_id", &self.controller_key_id),
            ("controller_spki_b64", &self.controller_spki_b64),
            ("target_daemon", &self.target_daemon),
            ("target_seat", &self.target_seat),
            ("viewer_vo_pin", &self.viewer_vo_pin),
            ("viewer_vi_pin", &self.viewer_vi_pin),
            ("nonce", &self.nonce),
            ("signature_b64", &self.signature_b64),
        ] {
            if value.contains(['\n', '\r']) {
                return Err(SeatRequestError::Field(name));
            }
        }
        let key = ControllerKey::from_spki_b64(&self.controller_spki_b64)?;
        key.expect_key_id(&self.controller_key_id)?;
        key.verify(self.signing_message().as_bytes(), &self.signature_b64)?;
        let window = self.expires_at_unix_s - self.issued_at_unix_s;
        if !(1..=MAX_SEAT_REQUEST_WINDOW_S).contains(&window) {
            return Err(SeatRequestError::Window);
        }
        let now = expect.now_unix_s;
        if now + MAX_CLOCK_SKEW_S < self.issued_at_unix_s
            || now - MAX_CLOCK_SKEW_S > self.expires_at_unix_s
        {
            return Err(SeatRequestError::Stale);
        }
        let target = self.target_daemon.trim();
        if !expect
            .target_daemons
            .iter()
            .any(|name| !name.is_empty() && name.eq_ignore_ascii_case(target))
        {
            return Err(SeatRequestError::TargetDaemon(target.to_owned()));
        }
        let seat = self.target_seat.trim();
        if seat != "*" && !seat.eq_ignore_ascii_case(expect.target_seat) {
            return Err(SeatRequestError::TargetSeat {
                got: seat.to_owned(),
                want: expect.target_seat.to_owned(),
            });
        }
        let pin_ok = |pin: &str, node: Option<&str>| {
            node.is_some_and(|n| n.trim().eq_ignore_ascii_case(pin.trim()))
        };
        if !pin_ok(&self.viewer_vo_pin, expect.viewer_node_id) {
            return Err(SeatRequestError::Pin("viewer_vo_pin"));
        }
        if !pin_ok(&self.viewer_vi_pin, expect.viewer_media_node_id) {
            return Err(SeatRequestError::Pin("viewer_vi_pin"));
        }
        let nonce_ok = self.nonce.len() == 32
            && self
                .nonce
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !nonce_ok {
            return Err(SeatRequestError::Nonce);
        }
        Ok(key.key_id)
    }

    /// The normalized key ID this request claims, unverified.
    pub fn claimed_key_id(&self) -> Option<String> {
        seat_crypto::normalize_key_id(&self.controller_key_id).ok()
    }
}

/// `POST /v1/devices/seat/grant`. `sw admin seat grant` sends the short field names
/// (`kind`, `principal`, `seat`, `caps`, `context`) and a `caps_preset`; both spellings are
/// accepted.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeatGrantRequest {
    #[serde(alias = "kind")]
    pub principal_kind: String,
    #[serde(alias = "principal")]
    pub principal_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_spki_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, alias = "seat", skip_serializing_if = "Option::is_none")]
    pub target_seat: Option<String>,
    #[serde(default, alias = "caps", skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<SeatCapabilities>,
    /// `view` (or `view_only`), `interactive` or `full`, used when `capabilities` is omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caps_preset: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub presence: Option<String>,
    #[serde(default, alias = "context", skip_serializing_if = "Option::is_none")]
    pub context_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_s: Option<i64>,
}

/// `POST /v1/devices/seat/revoke`: by grant, or every grant of a principal.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeatRevokeRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
    #[serde(default, alias = "principal", skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<String>,
}

/// `POST /v1/devices/seat/pair`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeatPairRequest {
    #[serde(default, alias = "seat", skip_serializing_if = "Option::is_none")]
    pub target_seat: Option<String>,
    #[serde(default, alias = "caps", skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<SeatCapabilities>,
    /// `view` (or `view_only`), `interactive` or `full`, used when `capabilities` is omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caps_preset: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub presence: Option<String>,
    #[serde(default, alias = "context", skip_serializing_if = "Option::is_none")]
    pub context_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_s: Option<i64>,
}

/// `POST /v1/devices/seat/redeem`: a controller redeems a single-use pairing token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeatRedeemRequest {
    pub token: String,
    /// The key ID the controller claims; when sent, it must match `controller_spki_b64`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controller_key_id: Option<String>,
    pub controller_spki_b64: String,
    pub label: String,
    pub timestamp_unix_s: i64,
    pub signature_b64: String,
}

/// `POST /v1/devices/seat/lockdown`. A remote controller may only engage it, signed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeatLockdownRequest {
    pub locked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controller_spki_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_unix_s: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_b64: Option<String>,
}

/// `POST /v1/devices/seat/access-request`: asks a federated peer to record a pending
/// seat access request for a controller device (the peer's owner still approves locally).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeatAccessRequestSubmit {
    #[serde(alias = "target_daemon")]
    pub peer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controller_key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controller_spki_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_unix_s: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_b64: Option<String>,
}

/// `POST /v1/devices/seat/access-request/dismiss`: dismisses a pending local access request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeatAccessRequestDismiss {
    pub controller_key_id: String,
}

/// One `/v1/devices/seat/*` operation the composition root's [`crate::DeviceSeats`] serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SeatAdminOp {
    List,
    Grant(SeatGrantRequest),
    Revoke(SeatRevokeRequest),
    Pair(SeatPairRequest),
    /// `controller_key_id` is set when an enrolled remote controller signed the engage.
    Lockdown {
        locked: bool,
        controller_key_id: Option<String>,
    },
    Redeem(SeatRedeemRequest),
    /// `caller_device_key` is set when an enrolled remote client invoked the route.
    AccessRequest {
        req: SeatAccessRequestSubmit,
        caller_device_key: Option<String>,
    },
    DismissAccessRequest(SeatAccessRequestDismiss),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::seat_crypto::test_keys::{sign_der_b64, signing_key, spki_b64};

    fn signed(seed: u8, now: i64) -> SeatSessionRequestWire {
        let key = signing_key(seed);
        let spki = spki_b64(&key);
        let key_id = ControllerKey::from_spki_b64(&spki).unwrap().key_id;
        let mut req = SeatSessionRequestWire {
            version: 1,
            controller_key_id: key_id,
            controller_spki_b64: spki,
            target_daemon: "dmn_host".into(),
            target_seat: "host".into(),
            requested_caps: SeatCapabilities::VIEW_AND_INPUT,
            viewer_vo_pin: "a".repeat(64),
            viewer_vi_pin: "b".repeat(64),
            nonce: "c".repeat(32),
            issued_at_unix_s: now,
            expires_at_unix_s: now + 60,
            signature_b64: String::new(),
        };
        req.signature_b64 = sign_der_b64(&key, &req.signing_message());
        req
    }

    fn expect(now: i64) -> SeatRequestExpectations<'static> {
        SeatRequestExpectations {
            now_unix_s: now,
            target_daemons: &["dmn_host", "studio"],
            target_seat: "host",
            viewer_node_id: Some(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ),
            viewer_media_node_id: Some(
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            ),
        }
    }

    #[test]
    fn signing_message_is_the_frozen_canonical_form() {
        let req = signed(1, 1_796_840_000);
        let msg = req.signing_message();
        let lines: Vec<&str> = msg.split('\n').collect();
        assert_eq!(lines[0], "sw-seat-session-v1");
        assert_eq!(lines[4], "camera,input,mic,view");
        assert_eq!(lines.len(), 10);
        assert_eq!(
            SeatCapabilities::ALL.csv(),
            "camera,clipboard_read,clipboard_write,diagnostics_stress,input,mic,view"
        );
    }

    #[test]
    fn verify_accepts_fresh_and_refuses_tampering_skew_window_target_and_pins() {
        let now = 1_796_840_000;
        let req = signed(2, now);
        assert_eq!(
            req.verify(&expect(now + 30)).unwrap(),
            req.controller_key_id
        );

        let mut tampered = req.clone();
        tampered.requested_caps.clipboard_write = true;
        assert_eq!(
            tampered.verify(&expect(now)).unwrap_err().reason(),
            "SW_SEAT_REQUEST_SIGNATURE"
        );

        let mut wrong_key = req.clone();
        wrong_key.controller_key_id = format!("p256:{}", "0".repeat(64));
        assert!(matches!(
            wrong_key.verify(&expect(now)),
            Err(SeatRequestError::Crypto(_))
        ));

        assert_eq!(
            req.verify(&expect(now + 91)).unwrap_err(),
            SeatRequestError::Stale
        );
        assert_eq!(
            req.verify(&expect(now - 31)).unwrap_err(),
            SeatRequestError::Stale
        );

        let mut long = signed(2, now);
        long.expires_at_unix_s = now + 61;
        long.signature_b64 = sign_der_b64(&signing_key(2), &long.signing_message());
        assert_eq!(
            long.verify(&expect(now)).unwrap_err(),
            SeatRequestError::Window
        );

        let mut other = expect(now);
        other.target_daemons = &["dmn_other"];
        assert!(matches!(
            req.verify(&other),
            Err(SeatRequestError::TargetDaemon(_))
        ));

        let mut pins = expect(now);
        pins.viewer_media_node_id = Some("not-the-pin");
        assert_eq!(
            req.verify(&pins).unwrap_err(),
            SeatRequestError::Pin("viewer_vi_pin")
        );
    }

    #[test]
    fn verify_refuses_zero_windows_uppercase_nonces_and_line_breaks() {
        let now = 1_796_840_000;
        let key = signing_key(3);
        let resign = |mut req: SeatSessionRequestWire| {
            req.signature_b64 = sign_der_b64(&key, &req.signing_message());
            req
        };
        let mut zero = signed(3, now);
        zero.expires_at_unix_s = now;
        assert_eq!(
            resign(zero).verify(&expect(now)).unwrap_err(),
            SeatRequestError::Window
        );
        let mut upper = signed(3, now);
        upper.nonce = "C".repeat(32);
        assert_eq!(
            resign(upper).verify(&expect(now)).unwrap_err(),
            SeatRequestError::Nonce
        );
        let mut broken = signed(3, now);
        broken.target_seat = "host\nx".into();
        assert_eq!(
            resign(broken).verify(&expect(now)).unwrap_err(),
            SeatRequestError::Field("target_seat")
        );
    }

    #[test]
    fn admin_requests_take_the_cli_field_names_and_presets() {
        let grant: SeatGrantRequest = serde_json::from_value(serde_json::json!({
            "kind": "device",
            "principal": "p256:00",
            "seat": "host",
            "caps": { "view": true, "input": true, "clipboard_read": false,
                      "clipboard_write": false, "mic": true, "camera": true,
                      "diagnostics_stress": false },
            "caps_preset": "interactive",
            "presence": "unattended",
            "context": "org",
            "ttl_s": 60,
        }))
        .unwrap();
        assert_eq!(grant.principal_kind, "device");
        assert_eq!(grant.principal_id, "p256:00");
        assert_eq!(grant.target_seat.as_deref(), Some("host"));
        assert_eq!(grant.capabilities, Some(SeatCapabilities::VIEW_AND_INPUT));
        assert_eq!(grant.context_kind.as_deref(), Some("org"));
        let pair: SeatPairRequest =
            serde_json::from_value(serde_json::json!({ "seat": "*", "caps_preset": "view" }))
                .unwrap();
        assert_eq!(
            SeatCapabilities::resolve(pair.capabilities, pair.caps_preset.as_deref()).unwrap(),
            Some(SeatCapabilities::VIEW_ONLY)
        );
        assert_eq!(
            SeatCapabilities::resolve(None, Some("full")).unwrap(),
            Some(SeatCapabilities::FULL)
        );
        assert!(SeatCapabilities::resolve(None, Some("root")).is_err());
        let revoke: SeatRevokeRequest =
            serde_json::from_value(serde_json::json!({ "principal": "dmn_x" })).unwrap();
        assert_eq!(revoke.principal_id.as_deref(), Some("dmn_x"));
        let redeem: SeatRedeemRequest = serde_json::from_value(serde_json::json!({
            "token": "t", "controller_key_id": "p256:00", "controller_spki_b64": "s",
            "label": "l", "timestamp_unix_s": 1, "signature_b64": "g",
        }))
        .unwrap();
        assert_eq!(redeem.controller_key_id.as_deref(), Some("p256:00"));
        let access_req: SeatAccessRequestSubmit = serde_json::from_value(serde_json::json!({
            "target_daemon": "dmn_peer",
            "controller_key_id": "p256:00",
        }))
        .unwrap();
        assert_eq!(access_req.peer, "dmn_peer");
        assert_eq!(access_req.controller_key_id.as_deref(), Some("p256:00"));
        assert!(access_req.controller_spki_b64.is_none());
        assert!(
            serde_json::from_value::<SeatAccessRequestSubmit>(serde_json::json!({
                "peer": "dmn_peer",
                "extra": true,
            }))
            .is_err()
        );
        let dismiss: SeatAccessRequestDismiss =
            serde_json::from_value(serde_json::json!({ "controller_key_id": "p256:00" })).unwrap();
        assert_eq!(dismiss.controller_key_id, "p256:00");
        assert!(
            serde_json::from_value::<SeatAccessRequestDismiss>(serde_json::json!({
                "controller_key_id": "p256:00",
                "extra": 1,
            }))
            .is_err()
        );
    }

    #[test]
    fn n0_public_relays_are_refused() {
        assert!(is_public_n0_relay("https://relay.iroh.link"));
        assert!(is_public_n0_relay("https://euw1-1.relay.iroh.network./"));
        assert!(is_public_n0_relay("https://use1-1.relay.n0.computer"));
        assert!(!is_public_n0_relay("https://relay.example.org"));
        assert!(validate_relay_url("https://relay.example.org:8443").is_ok());
        assert!(validate_relay_url("http://relay.example.org").is_err());
        assert!(validate_relay_url("https://aps1-1.relay.iroh.network").is_err());
    }
}
