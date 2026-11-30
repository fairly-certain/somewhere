//! The request, ready and terminal size objects, decoded as the Go agent decodes them
//! (request with `DisallowUnknownFields` and nothing after its one object, resize with plain
//! `json.Unmarshal`) and encoded without external serde dependencies.

use std::collections::BTreeMap;

use crate::json::{self, First, TypeError, Value};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    pub rows: u16,
    pub columns: u16,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Request {
    pub expected_boot_id: String,
    pub protocol: i64,
    pub method: String,
    pub user: String,
    pub argv: Vec<String>,
    pub directory: String,
    pub environment: Option<BTreeMap<String, String>>,
    pub unset_env: Vec<String>,
    // Carried for the host's audit; the agent never logs or persists them.
    pub sensitive_args: Vec<i64>,
    pub public_env: Vec<String>,
    pub terminal: Option<Window>,
}

/// The guest agent's readiness announcement (`READY` frame).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Ready {
    pub protocol: i64,
    pub boot_id: String,
    pub version: String,
    /// What the guest serves beyond v1 (`process-dumps-disabled-v1`, and on a v2 session the
    /// methods of [`crate::v2::CAPABILITIES`]). Absent on older guests.
    pub capabilities: Vec<String>,
}

#[derive(Debug)]
pub enum Decoded {
    Invalid,
    NotOneObject,
    Request(Box<Request>),
}

const REQUEST_FIELDS: &[&str] = &[
    "expected_boot_id",
    "protocol",
    "method",
    "user",
    "argv",
    "directory",
    "environment",
    "unset_env",
    "sensitive_args",
    "public_env",
    "terminal",
];

pub fn decode_request(data: &[u8]) -> Decoded {
    let (value, trailing) = match json::first_value(data) {
        First::Invalid => return Decoded::Invalid,
        First::Value(value, trailing) => (value, trailing),
    };
    let mut request = Request::default();
    let members = match value {
        Value::Null => Vec::new(),
        Value::Object(members) => members,
        _ => return Decoded::Invalid,
    };
    let mut failed = false;
    for (key, value) in members {
        let result = match json::field(&key, REQUEST_FIELDS) {
            Some("expected_boot_id") => json::string(&mut request.expected_boot_id, value),
            Some("protocol") => json::int(&mut request.protocol, value),
            Some("method") => json::string(&mut request.method, value),
            Some("user") => json::string(&mut request.user, value),
            Some("argv") => json::slice(&mut request.argv, value, json::string),
            Some("directory") => json::string(&mut request.directory, value),
            Some("environment") => string_map(&mut request.environment, value),
            Some("unset_env") => json::slice(&mut request.unset_env, value, json::string),
            Some("sensitive_args") => json::slice(&mut request.sensitive_args, value, json::int),
            Some("public_env") => json::slice(&mut request.public_env, value, json::string),
            Some("terminal") => window(&mut request.terminal, value, true),
            _ => Err(TypeError),
        };
        failed |= result.is_err();
    }
    if failed {
        Decoded::Invalid
    } else if trailing {
        Decoded::NotOneObject
    } else {
        Decoded::Request(Box::new(request))
    }
}

/// Encodes `request` as a canonical JSON object matching `cli/internal/guestcontrol`.
pub fn encode_request(request: &Request) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.push(b'{');
    let mut first = true;
    let mut field = |out: &mut Vec<u8>, name: &str| {
        if !first {
            out.push(b',');
        }
        first = false;
        json::write_string(out, name.as_bytes());
        out.push(b':');
    };
    if !request.expected_boot_id.is_empty() {
        field(&mut out, "expected_boot_id");
        json::write_string(&mut out, request.expected_boot_id.as_bytes());
    }
    field(&mut out, "protocol");
    out.extend_from_slice(request.protocol.to_string().as_bytes());
    if !request.method.is_empty() {
        field(&mut out, "method");
        json::write_string(&mut out, request.method.as_bytes());
    }
    if !request.user.is_empty() {
        field(&mut out, "user");
        json::write_string(&mut out, request.user.as_bytes());
    }
    if !request.argv.is_empty() {
        field(&mut out, "argv");
        write_string_array(&mut out, &request.argv);
    }
    if !request.directory.is_empty() {
        field(&mut out, "directory");
        json::write_string(&mut out, request.directory.as_bytes());
    }
    if let Some(env) = &request.environment {
        field(&mut out, "environment");
        out.push(b'{');
        for (idx, (k, v)) in env.iter().enumerate() {
            if idx > 0 {
                out.push(b',');
            }
            json::write_string(&mut out, k.as_bytes());
            out.push(b':');
            json::write_string(&mut out, v.as_bytes());
        }
        out.push(b'}');
    }
    if !request.unset_env.is_empty() {
        field(&mut out, "unset_env");
        write_string_array(&mut out, &request.unset_env);
    }
    if !request.sensitive_args.is_empty() {
        field(&mut out, "sensitive_args");
        out.push(b'[');
        for (idx, v) in request.sensitive_args.iter().enumerate() {
            if idx > 0 {
                out.push(b',');
            }
            out.extend_from_slice(v.to_string().as_bytes());
        }
        out.push(b']');
    }
    if !request.public_env.is_empty() {
        field(&mut out, "public_env");
        write_string_array(&mut out, &request.public_env);
    }
    if let Some(win) = request.terminal {
        field(&mut out, "terminal");
        out.extend_from_slice(&encode_window(win));
    }
    out.push(b'}');
    out
}

/// Encodes a [`Window`] for a `RESIZE` frame or `Request.terminal`.
pub fn encode_window(win: Window) -> Vec<u8> {
    format!("{{\"rows\":{},\"columns\":{}}}", win.rows, win.columns).into_bytes()
}

fn write_string_array(out: &mut Vec<u8>, items: &[String]) {
    out.push(b'[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(b',');
        }
        json::write_string(out, item.as_bytes());
    }
    out.push(b']');
}

/// Decodes a `READY` frame payload.
pub fn decode_ready(data: &[u8]) -> Option<Ready> {
    let Value::Object(members) = json::whole_value(data)? else {
        return None;
    };
    let mut ready = Ready::default();
    for (key, value) in members {
        match json::field(&key, &["protocol", "boot_id", "version", "capabilities"]) {
            Some("protocol") => json::int(&mut ready.protocol, value).ok()?,
            Some("boot_id") => json::string(&mut ready.boot_id, value).ok()?,
            Some("version") => json::string(&mut ready.version, value).ok()?,
            // Go's []string: a wrong element type fails the whole Unmarshal.
            Some("capabilities") => {
                json::slice(&mut ready.capabilities, value, json::string).ok()?
            }
            _ => {}
        }
    }
    Some(ready)
}

/// Decodes an `EXIT` frame payload (`0..=255`).
pub fn decode_exit_code(data: &[u8]) -> Option<i32> {
    let value = json::whole_value(data)?;
    let mut code = -1i64;
    json::int(&mut code, value).ok()?;
    (0..=255).contains(&code).then_some(code as i32)
}

/// A resize frame's payload. `None` is an Unmarshal error; a `null` payload
/// yields a zero size, which the caller refuses.
pub fn decode_window(data: &[u8]) -> Option<Window> {
    let mut size = None;
    window(&mut size, json::whole_value(data)?, false).ok()?;
    Some(size.unwrap_or_default())
}

fn window(target: &mut Option<Window>, value: Value, strict: bool) -> Result<(), TypeError> {
    let members = match value {
        Value::Null => {
            *target = None;
            return Ok(());
        }
        Value::Object(members) => members,
        _ => return Err(TypeError),
    };
    let window = target.get_or_insert_with(Window::default);
    let mut result = Ok(());
    for (key, value) in members {
        let outcome = match json::field(&key, &["rows", "columns"]) {
            Some("rows") => json::uint16(&mut window.rows, value),
            Some("columns") => json::uint16(&mut window.columns, value),
            _ if strict => Err(TypeError),
            _ => Ok(()),
        };
        if outcome.is_err() {
            result = Err(TypeError);
        }
    }
    result
}

fn string_map(
    target: &mut Option<BTreeMap<String, String>>,
    value: Value,
) -> Result<(), TypeError> {
    let members = match value {
        Value::Null => {
            *target = None;
            return Ok(());
        }
        Value::Object(members) => members,
        _ => return Err(TypeError),
    };
    let map = target.get_or_insert_with(BTreeMap::new);
    let mut result = Ok(());
    for (key, value) in members {
        let mut text = String::new();
        if json::string(&mut text, value).is_err() {
            result = Err(TypeError);
        }
        map.insert(key, text);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_round_trips_between_encoder_and_strict_decoder() {
        let mut env = BTreeMap::new();
        env.insert("PATH".into(), "/home/dev/.local/bin:/usr/bin".into());
        env.insert("SOMEWHERE_MACHINE".into(), "int-7961".into());
        let original = Request {
            expected_boot_id: "boot-1".into(),
            protocol: crate::PROTOCOL_VERSION,
            method: "exec".into(),
            user: "dev".into(),
            argv: vec!["forge".into(), "stack".into(), "facts".into()],
            directory: "/home/dev/stack".into(),
            environment: Some(env),
            unset_env: vec!["SECRET".into()],
            sensitive_args: vec![2],
            public_env: vec!["PATH".into(), "SOMEWHERE_MACHINE".into()],
            terminal: Some(Window {
                rows: 40,
                columns: 120,
            }),
        };
        let encoded = encode_request(&original);
        match decode_request(&encoded) {
            Decoded::Request(decoded) => assert_eq!(*decoded, original),
            other => panic!("unexpected decode: {other:?}"),
        }
    }

    #[test]
    fn ready_and_exit_decode_cleanly() {
        let ready =
            decode_ready(br#"{"protocol":1,"boot_id":"b1","version":"rust-1","extra":true}"#)
                .unwrap();
        assert_eq!(
            ready,
            Ready {
                protocol: 1,
                boot_id: "b1".into(),
                version: "rust-1".into(),
                capabilities: Vec::new(),
            }
        );
        let protected = decode_ready(
            br#"{"protocol":1,"version":"dev","boot_id":"b","capabilities":["process-dumps-disabled-v1"]}"#,
        )
        .unwrap();
        assert_eq!(protected.capabilities, ["process-dumps-disabled-v1"]);
        assert!(decode_ready(br#"{"protocol":1,"capabilities":[1]}"#).is_none());
        assert_eq!(decode_exit_code(b"0"), Some(0));
        assert_eq!(decode_exit_code(b"137"), Some(137));
        assert_eq!(decode_exit_code(b"256"), None);
        assert_eq!(decode_exit_code(b"-1"), None);
    }
}
