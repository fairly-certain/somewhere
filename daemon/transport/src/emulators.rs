//! Project emulator observations after the local and federated folds have merged.
//! Consume the opaque metadata tag so the unvalidated payload never accompanies the row.
use serde_json::{Map, Value};

pub(crate) fn project(row: &mut Map<String, Value>) {
    for slot in ["current", "previous"] {
        let Some(record) = row.get_mut(slot).and_then(Value::as_object_mut) else {
            continue;
        };
        let tag = record
            .get_mut("metadata")
            .and_then(Value::as_object_mut)
            .and_then(|tags| tags.remove("sw.emulators"));
        if tag.is_some() && record["metadata"].as_object().is_some_and(Map::is_empty) {
            record.remove("metadata");
        }
        let observation = record.remove("emulators").or_else(|| match tag? {
            Value::String(raw) if raw.len() <= 32768 => serde_json::from_str(&raw).ok(),
            array @ Value::Array(_) => Some(array),
            _ => None,
        });
        if let Some(Value::Array(entries)) = observation {
            let entries: Vec<_> = entries.into_iter().take(32).filter_map(validate).collect();
            if !entries.is_empty() {
                record.insert("emulators".into(), Value::Array(entries));
            }
        }
    }
}

fn validate(mut entry: Value) -> Option<Value> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn emulator() -> Value {
        json!({"id":"emu-5554", "platform":"android", "serial":"emulator-5554",
            "boot_id":"boot-uuid", "state":"ready", "headless":true, "controller":"agent",
            "adb_port":5555, "stream_port":null, "app_package":"com.example.app",
            "apk_sha256":"abc", "js_revision":"def", "updated_at":"2026-12-13T02:00:00Z"})
    }

    #[test]
    fn metadata_and_peer_rows_project_the_same_fields() {
        let mut item = emulator();
        item["extra"] = json!("private");
        let mut local = json!({"current":{"metadata":{"sw.emulators":json!([item]).to_string(), "other":"ok"}}});
        let mut peer =
            json!({"owner":"peer","current":{"emulators":[item],"metadata":{"other":"ok"}}});
        project(local.as_object_mut().unwrap());
        project(peer.as_object_mut().unwrap());
        assert_eq!(
            local["current"],
            json!({"emulators":[emulator()], "metadata":{"other":"ok"}})
        );
        assert_eq!(peer["current"], local["current"]);
        assert_eq!(peer["owner"], "peer");
    }

    #[test]
    fn bad_or_empty_observations_leave_the_machine_intact() {
        let legacy = json!({"key":"a","current":{"machine":"boat/a"}});
        let mut row = legacy.clone();
        project(row.as_object_mut().unwrap());
        assert_eq!(row, legacy);
        for bad in [json!("["), json!("{}"), json!([]), json!([null, {}, "bad"])] {
            row["current"]["metadata"] = json!({"sw.emulators":bad});
            project(row.as_object_mut().unwrap());
            assert_eq!(row, legacy);
        }
        for (key, bad) in [
            ("serial", json!("a\nb")),
            ("state", json!("invented")),
            ("controller", json!("other")),
            ("adb_port", json!(0)),
            ("adb_port", json!(65536)),
            ("boot_id", json!("")),
        ] {
            let mut item = emulator();
            item[key] = bad;
            row["current"]["emulators"] = json!([item]);
            project(row.as_object_mut().unwrap());
            assert_eq!(row, legacy);
        }
    }

    #[test]
    fn booting_emulator_allows_empty_boot_id_and_empty_app_fields() {
        let booting = json!({
            "id": "emu-5554",
            "platform": "android",
            "serial": "emulator-5554",
            "boot_id": "",
            "state": "booting",
            "headless": true,
            "controller": "idle",
            "adb_port": 5555,
            "stream_port": null,
            "app_package": "",
            "apk_sha256": "",
            "js_revision": "",
            "updated_at": "2026-12-13T02:00:00Z"
        });
        let mut row = json!({"key":"a","current":{"machine":"boat/a","metadata":{"sw.emulators":json!([booting]).to_string()}}});
        project(row.as_object_mut().unwrap());
        assert_eq!(row["current"]["emulators"], json!([booting]));
    }
}
