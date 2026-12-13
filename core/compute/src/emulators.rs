//! Shared machines View limits and field validation for live and replicated observations.
use serde_json::Value;

pub const MAX_BYTES: usize = 32 * 1024;
pub const MAX_ENTRIES: usize = 32;

/// Keep only the public fields of one well-formed emulator observation.
pub fn validate(mut entry: Value) -> Option<Value> {
    let fields = entry.as_object_mut()?;
    fields.retain(|key, _| {
        matches!(
            key.as_str(),
            "id" | "platform"
                | "serial"
                | "boot_id"
                | "state"
                | "headless"
                | "controller"
                | "adb_port"
                | "stream_port"
                | "app_package"
                | "apk_sha256"
                | "js_revision"
                | "updated_at"
        )
    });
    for key in ["id", "serial"] {
        let value = fields.get(key)?.as_str()?;
        if value.is_empty()
            || value.len() > 128
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
        {
            return None;
        }
    }
    let state = fields.get("state")?.as_str()?;
    let boot_id = fields.get("boot_id")?.as_str()?;
    if (state == "ready" && boot_id.is_empty())
        || boot_id.len() > 128
        || !boot_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
    {
        return None;
    }
    if !matches!(fields.get("platform")?.as_str()?, "android" | "ios")
        || !matches!(
            state,
            "booting" | "adb_ready" | "ready" | "degraded" | "stopped"
        )
        || !matches!(
            fields.get("controller")?.as_str()?,
            "agent" | "human" | "idle"
        )
    {
        return None;
    }
    fields.get("headless")?.as_bool()?;
    for key in ["adb_port", "stream_port"] {
        if let Some(port) = fields.get(key).filter(|v| !v.is_null()) {
            std::num::NonZeroU16::try_from(u16::try_from(port.as_u64()?).ok()?).ok()?;
        }
    }
    for key in ["app_package", "apk_sha256", "js_revision", "updated_at"] {
        if let Some(value) = fields.get(key).filter(|v| !v.is_null()) {
            let s = value.as_str()?;
            if s.len() > 256 || !s.bytes().all(|b| b.is_ascii_graphic()) {
                return None;
            }
            if key == "updated_at" {
                s.parse::<jiff::Timestamp>().ok()?;
            }
        }
    }
    Some(entry)
}
