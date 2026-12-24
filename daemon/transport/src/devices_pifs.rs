//! Seat v2 PIFS virtual filesystem capability wire types.

use std::net::{IpAddr, Ipv4Addr};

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
    /// Optional video chroma capability flags advertised by the viewer.
    pub video_chroma: Option<ScreenVideoChromaCapabilities>,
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
    /// Populated exclusively by transport from `RemoteClientEvidence::remote_addr`;
    /// `None` for the local socket owner or when the carrier reported no IP address.
    pub remote_client_peer_ip: Option<IpAddr>,
    /// Populated exclusively by transport from `RemoteLocalAddr`; `None` for the local socket
    /// owner or when the carrier reported no local interface address.
    pub remote_client_local_ip: Option<IpAddr>,
    /// Optional RFC 3927 §2.1 IPv4 link-local address advertised by an enrolled remote client
    /// when control-plane signalling arrives off-link (Tailscale or `iroh`).
    pub viewer_link_local_ipv4: Option<String>,
}

/// Wire request body for `POST /v1/devices/screen/start`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ScreenStartRequest {
    pub(crate) peer: String,
    #[serde(default)]
    pub(crate) source_mode: Option<String>,
    #[serde(default)]
    pub(crate) allow_input: bool,
    #[serde(default)]
    pub(crate) viewer_node_id: Option<String>,
    #[serde(default)]
    pub(crate) viewer_media_node_id: Option<String>,
    #[serde(default)]
    pub(crate) pin_scheme: Option<String>,
    #[serde(default)]
    pub(crate) direction: Option<String>,
    #[serde(default)]
    pub(crate) permissions: Option<String>,
    #[serde(default)]
    pub(crate) control_candidates: Vec<Value>,
    #[serde(default)]
    pub(crate) media_candidates: Vec<Value>,
    #[serde(default)]
    pub(crate) seat: Option<String>,
    #[serde(default)]
    pub(crate) seat_request: Option<SeatSessionRequestWire>,
    #[serde(default)]
    pub(crate) viewer_iroh: Option<IrohMediaEndpointsWire>,
    #[serde(default)]
    pub(crate) max_fps: Option<u32>,
    #[serde(default)]
    pub(crate) video_chroma: Option<ScreenVideoChromaCapabilities>,
    #[serde(default)]
    pub(crate) pifs_capabilities: Option<ScreenPifsCapabilities>,
    #[serde(default)]
    pub(crate) viewer_link_local_ipv4: Option<String>,
}

impl From<ScreenStartRequest> for ScreenStartParams {
    fn from(req: ScreenStartRequest) -> Self {
        Self {
            peer: req.peer,
            source_mode: req.source_mode.unwrap_or_else(|| "display".to_owned()),
            allow_input: req.allow_input,
            viewer_node_id: req.viewer_node_id,
            viewer_media_node_id: req.viewer_media_node_id,
            pin_scheme: req.pin_scheme,
            direction: req.direction,
            permissions: req.permissions,
            control_candidates: req.control_candidates,
            media_candidates: req.media_candidates,
            max_fps: req.max_fps,
            video_chroma: req.video_chroma,
            pifs_capabilities: req.pifs_capabilities,
            owner_client_device_id: None,
            seat: req.seat,
            seat_request: req.seat_request,
            viewer_iroh: req.viewer_iroh,
            controller_key_id: None,
            remote_client_peer_ip: None,
            remote_client_local_ip: None,
            viewer_link_local_ipv4: req.viewer_link_local_ipv4,
        }
    }
}

/// Returns `true` for a host-assignable IPv4 link-local address under RFC 3927 §2.1:
/// `169.254.0.0/16` excluding the reserved first and last `/24` blocks (`169.254.0.0/24` and
/// `169.254.255.0/24`) and cloud/container metadata endpoints (`169.254.169.254`,
/// `169.254.170.2`). Valid `.0`/`.255` host octets inside usable `/24` blocks are permitted.
#[must_use]
pub fn is_usable_link_local_v4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    ip.is_link_local()
        && octets[2] != 0
        && octets[2] != 255
        && ip != Ipv4Addr::new(169, 254, 169, 254)
        && ip != Ipv4Addr::new(169, 254, 170, 2)
}

/// Parses and validates an optional `viewer_link_local_ipv4` field against RFC 3927 §2.1.
pub fn parse_viewer_link_local_ipv4(raw: &str) -> Result<Ipv4Addr, String> {
    let trimmed = raw.trim();
    let ip: Ipv4Addr = trimmed
        .parse()
        .map_err(|_| format!("viewer_link_local_ipv4 must be an IPv4 address (got {raw:?})"))?;
    if !is_usable_link_local_v4(ip) {
        return Err(format!(
            "viewer_link_local_ipv4 {ip} must be a usable RFC 3927 link-local address (169.254.1.0..=169.254.254.255, excluding metadata endpoints)"
        ));
    }
    Ok(ip)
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

/// Optional Seat v2 video chroma/bit-depth capability flags matching `plugged-in-protocol`'s
/// `VideoChromaCapabilities` JSON object (`{"hevc_444_8": bool, "hevc_p010_10": bool}`).
///
/// Missing flags default to `false`, `false` flags are omitted on serialize, unknown future
/// fields are ignored for N+1 forward compatibility, and non-object JSON (including strings
/// and arrays) or non-boolean field values fail closed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ScreenVideoChromaCapabilities {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hevc_444_8: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hevc_p010_10: bool,
}

impl<'de> Deserialize<'de> for ScreenVideoChromaCapabilities {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = ScreenVideoChromaCapabilities;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object with optional boolean hevc_444_8/hevc_p010_10 fields")
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: serde::de::MapAccess<'de>,
            {
                let mut hevc_444_8: Option<bool> = None;
                let mut hevc_p010_10: Option<bool> = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "hevc_444_8" => {
                            if hevc_444_8.is_some() {
                                return Err(serde::de::Error::duplicate_field("hevc_444_8"));
                            }
                            hevc_444_8 = Some(map.next_value()?);
                        }
                        "hevc_p010_10" => {
                            if hevc_p010_10.is_some() {
                                return Err(serde::de::Error::duplicate_field("hevc_p010_10"));
                            }
                            hevc_p010_10 = Some(map.next_value()?);
                        }
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(ScreenVideoChromaCapabilities {
                    hevc_444_8: hevc_444_8.unwrap_or(false),
                    hevc_p010_10: hevc_p010_10.unwrap_or(false),
                })
            }
        }

        deserializer.deserialize_map(Visitor)
    }
}
