//! The target-local zero-trust `SeatAccessGrant` model (Wave 6): who may reach this host's
//! seats, with which capabilities, how long a grant lives, and the operator's sovereign
//! `iroh` relays. Grants live in `swd.seat-grants.db` beside the daemon and are never
//! replicated over federation.

use serde::Serialize;
use serde_json::{Value, json};
use sw_kernel::{Code, EffectError};
use sw_transport::seat_crypto;
use sw_transport::seat_wire::{RelayDescriptor, SeatCapabilities, validate_relay_url};

use crate::serve::devices_agent::{fail, generate_session_id};

/// The seat a request names when it names none.
pub(crate) const HOST_SEAT: &str = "host";
/// A grant for every seat this host serves.
pub(crate) const ANY_SEAT: &str = "*";
/// A personal grant's sliding inactivity lease: 90 days.
pub(crate) const PERSONAL_INACTIVITY_TTL_S: i64 = 7_776_000;
/// An organisation grant's sliding inactivity lease: 30 days.
pub(crate) const ORG_INACTIVITY_TTL_S: i64 = 2_592_000;
/// An ephemeral grant's hard lifetime when the admin names none: one hour.
pub(crate) const EPHEMERAL_DEFAULT_TTL_S: i64 = 3_600;
/// A pairing token's lifetime when the admin names none, and the longest it may live.
pub(crate) const PAIR_DEFAULT_TTL_S: i64 = 600;
pub(crate) const PAIR_MAX_TTL_S: i64 = 3_600;

pub(crate) const SW_SEAT_GRANT_REQUIRED: &str = "SW_SEAT_GRANT_REQUIRED";
pub(crate) const SW_SEAT_LOCKDOWN_ACTIVE: &str = "SW_SEAT_LOCKDOWN_ACTIVE";
pub(crate) const SW_SEAT_CAPABILITY_DENIED: &str = "SW_SEAT_CAPABILITY_DENIED";
pub(crate) const SW_SEAT_STORE: &str = "SW_SEAT_STORE";
pub(crate) const SW_SEAT_PAIR_TOKEN: &str = "SW_SEAT_PAIR_TOKEN";
pub(crate) const GRANT_HINT: &str = "Grant it on this host with `sw admin seat grant`, or pair a controller with `sw admin seat pair`.";

/// Who a grant admits: an enrolled P-256 controller device, or a peer daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PrincipalKind {
    Device,
    Daemon,
}

impl PrincipalKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Device => "device",
            Self::Daemon => "daemon",
        }
    }

    pub(crate) fn parse(raw: &str) -> Result<Self, EffectError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "device" => Ok(Self::Device),
            "daemon" => Ok(Self::Daemon),
            other => Err(args(format!(
                "principal_kind {other:?} must be device or daemon"
            ))),
        }
    }
}

/// How the host's person takes part when a grant is used. `sw admin seat` spells them
/// `unattended`, `ask-authority` and `ephemeral`.
pub(crate) fn normalize_presence(raw: Option<&str>) -> Result<&'static str, EffectError> {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        None | Some("standing_unattended" | "unattended") => Ok("standing_unattended"),
        Some("ask_authority" | "ask-authority") => Ok("ask_authority"),
        Some("ephemeral") => Ok("ephemeral"),
        Some(other) => Err(args(format!(
            "presence {other:?} must be standing_unattended, ask_authority or ephemeral"
        ))),
    }
}

/// `personal` (the default, a 90-day lease) or `org` (a 30-day lease).
pub(crate) fn normalize_context_kind(
    raw: Option<&str>,
) -> Result<(&'static str, i64), EffectError> {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        None | Some("personal") => Ok(("personal", PERSONAL_INACTIVITY_TTL_S)),
        Some("org") => Ok(("org", ORG_INACTIVITY_TTL_S)),
        Some(other) => Err(args(format!(
            "context_kind {other:?} must be personal or org"
        ))),
    }
}

/// `host`, `*`, `machine:<name>` or `machine:<provider>/<name>`, lowercased where case does
/// not matter.
pub(crate) fn normalize_seat(raw: Option<&str>) -> Result<String, EffectError> {
    let seat = raw.map_or(HOST_SEAT, str::trim);
    if seat.eq_ignore_ascii_case(HOST_SEAT) {
        return Ok(HOST_SEAT.to_owned());
    }
    if seat == ANY_SEAT {
        return Ok(ANY_SEAT.to_owned());
    }
    let ok = |s: &str| {
        !s.is_empty()
            && s.len() <= 128
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    let valid = seat
        .strip_prefix("machine:")
        .is_some_and(|rest| match rest.split_once('/') {
            Some((provider, name)) => ok(provider) && ok(name),
            None => ok(rest),
        });
    if valid {
        Ok(seat.to_owned())
    } else {
        Err(args(format!(
            "target_seat {seat:?} must be host, *, machine:<name> or machine:<provider>/<name>"
        )))
    }
}

/// A device principal's normalized key ID, or a daemon's trimmed ID.
pub(crate) fn normalize_principal(kind: PrincipalKind, raw: &str) -> Result<String, EffectError> {
    match kind {
        PrincipalKind::Device => {
            seat_crypto::normalize_key_id(raw).map_err(|e| args(e.to_string()))
        }
        PrincipalKind::Daemon => {
            let id = raw.trim();
            if id.is_empty() || id.len() > 256 || id.chars().any(char::is_whitespace) {
                Err(args("a daemon principal_id must be a non-empty daemon ID"))
            } else {
                Ok(id.to_owned())
            }
        }
    }
}

/// `sgr_` and 32 lowercase hex characters.
pub(crate) fn new_grant_id() -> String {
    generate_session_id("sgr_")
}

/// One grant row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct SeatAccessGrant {
    pub(crate) grant_id: String,
    pub(crate) principal_kind: PrincipalKind,
    pub(crate) principal_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) principal_spki_b64: Option<String>,
    pub(crate) label: String,
    pub(crate) target_seat: String,
    pub(crate) capabilities: SeatCapabilities,
    pub(crate) presence: String,
    pub(crate) context_kind: String,
    pub(crate) created_at_unix_s: i64,
    pub(crate) last_authenticated_unix_s: i64,
    pub(crate) inactivity_ttl_s: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) hard_expires_at_unix_s: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) revoked_at_unix_s: Option<i64>,
}

impl SeatAccessGrant {
    /// Effective expiry at which the grant ceases to be active: the earlier of its sliding
    /// inactivity lease and any hard expiry cap.
    pub(crate) fn effective_expires_at_unix_s(&self) -> i64 {
        let sliding = self
            .last_authenticated_unix_s
            .saturating_add(self.inactivity_ttl_s);
        match self.hard_expires_at_unix_s {
            Some(hard) => sliding.min(hard),
            None => sliding,
        }
    }

    /// Active at `now`: not revoked, its sliding lease and any hard expiry not passed.
    pub(crate) fn is_active(&self, now: i64) -> bool {
        self.revoked_at_unix_s.is_none() && now <= self.effective_expires_at_unix_s()
    }

    /// Whether it covers `seat`.
    pub(crate) fn covers(&self, seat: &str) -> bool {
        self.target_seat == ANY_SEAT || self.target_seat.eq_ignore_ascii_case(seat)
    }

    pub(crate) fn to_json(&self, now: i64) -> Value {
        let mut out = serde_json::to_value(self).unwrap_or_else(|_| json!({}));
        if let Some(obj) = out.as_object_mut() {
            drop(obj.insert("active".into(), json!(self.is_active(now))));
            drop(obj.insert(
                "lease_expires_at_unix_s".into(),
                json!(self.effective_expires_at_unix_s()),
            ));
        }
        out
    }
}

/// The capabilities a session may use: what the grant holds and the controller asked for.
/// `view` is required; input asked for explicitly without the grant's `input` is refused, an
/// implicit one is clamped to view-only.
pub(crate) fn clamp_capabilities(
    grant: &SeatCapabilities,
    requested: &SeatCapabilities,
    input_demanded: bool,
) -> Result<SeatCapabilities, EffectError> {
    if !grant.view {
        return Err(fail(
            Code::DecisionDenied,
            SW_SEAT_CAPABILITY_DENIED,
            "the seat grant does not hold the view capability",
        ));
    }
    if input_demanded && !grant.input {
        return Err(fail(
            Code::DecisionDenied,
            SW_SEAT_CAPABILITY_DENIED,
            "interactive control was asked for, but the seat grant is view-only",
        ));
    }
    let mut effective = grant.intersect(requested);
    effective.view = true;
    Ok(effective)
}

/// The operator's sovereign relays from `SW_IROH_RELAYS` (comma-separated HTTPS URLs, never
/// n0's public relays), `SW_IROH_RELAY_TOKEN` and `SW_IROH_RELAY_REGION`.
pub(crate) fn relay_descriptor_from(
    relays: Option<&str>,
    token: Option<&str>,
    region: Option<&str>,
) -> RelayDescriptor {
    let urls = relays
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter_map(|url| match validate_relay_url(url) {
            Ok(url) => Some(url),
            Err(error) => {
                tracing::warn!(%error, "seat.relays: ignoring relay URL");
                None
            }
        })
        .collect();
    let opt = |v: Option<&str>| {
        v.map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    RelayDescriptor {
        urls,
        admission_token: opt(token),
        region: opt(region),
    }
}

pub(crate) fn relay_descriptor_from_env() -> RelayDescriptor {
    let var = |k: &str| std::env::var(k).ok();
    relay_descriptor_from(
        var("SW_IROH_RELAYS").as_deref(),
        var("SW_IROH_RELAY_TOKEN").as_deref(),
        var("SW_IROH_RELAY_REGION").as_deref(),
    )
}

pub(crate) fn args(message: impl Into<String>) -> EffectError {
    fail(Code::Failed, "SW_INTENT_ARGUMENTS", message)
}

/// `SW_SEAT_GRANT_REQUIRED` with the remediation the operator runs on this host.
pub(crate) fn grant_required(subject: &str, seat: &str) -> EffectError {
    fail(
        Code::DecisionDenied,
        SW_SEAT_GRANT_REQUIRED,
        format!(
            "{subject} holds no active seat access grant for seat {seat:?} on this host. {GRANT_HINT}"
        ),
    )
}

pub(crate) fn lockdown_active() -> EffectError {
    fail(
        Code::DecisionDenied,
        SW_SEAT_LOCKDOWN_ACTIVE,
        "this host's seats are in emergency lockdown; clear it on the host's local socket with `sw admin seat lockdown --clear`",
    )
}
