//! Seat v2 `iroh` media signaling (Decision 2): a viewer's or host's sovereign `iroh` media
//! endpoints, passed through offers, answers and the `ViewerSessionGrant` for off-LAN and
//! off-tailnet sessions, and sanitized fail-closed on every hop.
//!
//! The control (`vo`) and media (`vi`) endpoints are distinct 64-hex `iroh` endpoint IDs, and
//! every relay is the operator's own HTTPS relay, never one of n0's public relays. A message
//! carrying a valid block may name no LAN or tailnet candidate at all.

use serde_json::Value;
use sw_kernel::{Code, EffectError};
use sw_transport::seat_wire::{IrohMediaEndpointsWire, validate_relay_url};

use crate::serve::devices_agent::fail;

const MAX_RELAY_URLS: usize = 8;
const MAX_ADMISSION_TOKEN_LEN: usize = 512;
/// The key a Seat v2 message carries its `iroh` block under.
pub(crate) const IROH_FIELD: &str = "iroh";

fn protocol(message: impl Into<String>) -> EffectError {
    fail(Code::Failed, "SW_DEVICE_SEAT_PROTOCOL", message)
}

fn endpoint_id(raw: &str, field: &str) -> Result<String, EffectError> {
    let id = raw.trim();
    if id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(id.to_ascii_lowercase())
    } else {
        Err(protocol(format!(
            "iroh.{field} must be a 64-hex iroh endpoint ID"
        )))
    }
}

/// The block, normalized, or the reason it fails closed.
pub(crate) fn sanitize_iroh(
    raw: &IrohMediaEndpointsWire,
) -> Result<IrohMediaEndpointsWire, EffectError> {
    let vo = endpoint_id(&raw.vo_endpoint_id, "vo_endpoint_id")?;
    let vi = endpoint_id(&raw.vi_endpoint_id, "vi_endpoint_id")?;
    if vo == vi {
        return Err(protocol(
            "iroh.vo_endpoint_id and iroh.vi_endpoint_id must be distinct endpoints",
        ));
    }
    if raw.relay_urls.len() > MAX_RELAY_URLS {
        return Err(protocol(format!(
            "iroh.relay_urls holds at most {MAX_RELAY_URLS} relays"
        )));
    }
    let relay_urls = raw
        .relay_urls
        .iter()
        .map(|url| validate_relay_url(url).map_err(protocol))
        .collect::<Result<Vec<_>, _>>()?;
    let admission_token = raw
        .admission_token
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(|t| {
            let ok = t.len() <= MAX_ADMISSION_TOKEN_LEN && t.bytes().all(|b| b.is_ascii_graphic());
            ok.then(|| t.to_owned())
                .ok_or_else(|| protocol("iroh.admission_token must be printable ASCII"))
        })
        .transpose()?;
    Ok(IrohMediaEndpointsWire {
        vo_endpoint_id: vo,
        vi_endpoint_id: vi,
        relay_urls,
        admission_token,
    })
}

/// Sanitizes `msg`'s `iroh` block in place; `None` when it carries none.
pub(crate) fn sanitize_iroh_field(
    msg: &mut Value,
) -> Result<Option<IrohMediaEndpointsWire>, EffectError> {
    let Some(obj) = msg.as_object_mut() else {
        return Ok(None);
    };
    let raw = match obj.get(IROH_FIELD) {
        None | Some(Value::Null) => {
            drop(obj.remove(IROH_FIELD));
            return Ok(None);
        }
        Some(raw) => raw.clone(),
    };
    let parsed: IrohMediaEndpointsWire =
        serde_json::from_value(raw).map_err(|e| protocol(format!("invalid iroh block: {e}")))?;
    let clean = sanitize_iroh(&parsed)?;
    let value = serde_json::to_value(&clean).map_err(|e| protocol(e.to_string()))?;
    drop(obj.insert(IROH_FIELD.to_owned(), value));
    Ok(Some(clean))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn block(vo: &str, vi: &str, relays: &[&str]) -> Value {
        json!({ "iroh": { "vo_endpoint_id": vo, "vi_endpoint_id": vi, "relay_urls": relays } })
    }

    #[test]
    fn iroh_block_requires_distinct_hex_endpoints_and_sovereign_relays() {
        let (a, b) = ("A".repeat(64), "b".repeat(64));
        let mut ok = block(&a, &b, &["https://relay.example.org"]);
        let clean = sanitize_iroh_field(&mut ok).unwrap().unwrap();
        assert_eq!(clean.vo_endpoint_id, "a".repeat(64));
        assert_eq!(ok["iroh"]["vo_endpoint_id"], json!("a".repeat(64)));

        let mut same = block(&a, &a.to_ascii_lowercase(), &[]);
        assert!(sanitize_iroh_field(&mut same).is_err(), "vo == vi");
        let mut short = block("abc", &b, &[]);
        assert!(sanitize_iroh_field(&mut short).is_err());
        for public in [
            "https://euw1-1.relay.iroh.network",
            "https://x.n0.computer/relay",
        ] {
            let mut n0 = block(&a, &b, &[public]);
            let err = sanitize_iroh_field(&mut n0).unwrap_err();
            assert_eq!(err.reason.as_str(), "SW_DEVICE_SEAT_PROTOCOL", "{public}");
        }
        let mut http = block(&a, &b, &["http://relay.example.org"]);
        assert!(sanitize_iroh_field(&mut http).is_err());
        let mut extra = json!({ "iroh": { "vo_endpoint_id": a, "vi_endpoint_id": b, "x": 1 } });
        assert!(sanitize_iroh_field(&mut extra).is_err());
        let mut none = json!({ "session_id": "s" });
        assert!(sanitize_iroh_field(&mut none).unwrap().is_none());
    }
}
