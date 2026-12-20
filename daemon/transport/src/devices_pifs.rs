//! Seat v2 PIFS virtual filesystem capability wire types.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::seat_wire::{IrohMediaEndpointsWire, SeatSessionRequestWire};

/// `POST /v1/devices/screen/start` arguments, Seat Wire Protocol v2 (ADR-004 `W1-07a`).
/// Every v2 field is optional so a v1 caller's JSON keeps working.
#[derive(Debug, Clone, Default)]
pub struct ScreenStartParams {
    pub peer: String,
    pub source_mode: String,
    pub allow_input: bool,
    pub viewer_node_id: Option<String>,
    pub viewer_media_node_id: Option<String>,
    pub pin_scheme: Option<String>,
    pub direction: Option<String>,
    pub permissions: Option<String>,
    pub control_candidates: Vec<Value>,
    pub media_candidates: Vec<Value>,
    /// Optional receiver display frame-rate ceiling (`1..=240`, e.g. `120` for ProMotion/high-Hz).
    pub max_fps: Option<u32>,
    /// Optional PIFS virtual filesystem capability flags for the viewer session.
    pub pifs_capabilities: Option<ScreenPifsCapabilities>,
    /// Populated exclusively by transport from `Caller::remote_client().device_id`;
    /// `None` for the local socket owner. Never parsed from client JSON.
    pub owner_client_device_id: Option<String>,
    /// The seat asked for: `host` (the default) or `machine:<provider>/<name>`.
    pub seat: Option<String>,
    /// The controller's signed request; required of an enrolled remote client device.
    pub seat_request: Option<SeatSessionRequestWire>,
    /// The viewer's `iroh` media endpoints for an off-LAN, off-tailnet session.
    pub viewer_iroh: Option<IrohMediaEndpointsWire>,
    /// Populated exclusively by transport from `Caller::remote_client().device_key`.
    pub controller_key_id: Option<String>,
}

/// Optional Seat v2 PIFS virtual filesystem capability flags negotiated on screen offers/answers.
///
/// Matches `plugged-in-protocol`'s `PifsCapabilities`: missing flags default to `false`,
/// unknown future fields are ignored for N+1 forward compatibility, and non-object JSON
/// (including arrays like `[]`) is rejected fail-closed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ScreenPifsCapabilities {
    #[serde(default)]
    pub eager: bool,
    #[serde(default)]
    pub lazy_mount: bool,
}

impl<'de> Deserialize<'de> for ScreenPifsCapabilities {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = ScreenPifsCapabilities;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object with optional boolean eager/lazy_mount fields")
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: serde::de::MapAccess<'de>,
            {
                let mut eager: Option<bool> = None;
                let mut lazy_mount: Option<bool> = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "eager" => {
                            if eager.is_some() {
                                return Err(serde::de::Error::duplicate_field("eager"));
                            }
                            eager = Some(map.next_value()?);
                        }
                        "lazy_mount" => {
                            if lazy_mount.is_some() {
                                return Err(serde::de::Error::duplicate_field("lazy_mount"));
                            }
                            lazy_mount = Some(map.next_value()?);
                        }
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(ScreenPifsCapabilities {
                    eager: eager.unwrap_or(false),
                    lazy_mount: lazy_mount.unwrap_or(false),
                })
            }
        }

        deserializer.deserialize_map(Visitor)
    }
}
