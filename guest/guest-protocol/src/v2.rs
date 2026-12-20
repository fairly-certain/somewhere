//! Guest control protocol v2: one persistent connection carrying many concurrent calls.
//!
//! A connection opens exactly as v1 does: the client sends one v1 `REQUEST` frame with
//! `"protocol": 2` and `"method": "session"` (plus `user` and `expected_boot_id`), and the
//! guest answers with a v1 `READY` frame whose `protocol` is 2 and whose `capabilities` name the
//! methods it serves. A v1-only guest answers `FAILURE` instead, and the client falls back to
//! v1 `exec`. A v1 client never sees any of this.
//!
//! After `READY` both sides switch to multiplexed frames: a 9-byte header of a big-endian
//! `u32` stream ID, a kind byte and a big-endian `u32` payload length (at most 64 KiB), then the
//! payload. A message longer than one frame is sent as frames whose kind carries [`MORE`],
//! ended by one without it; frames of different streams may interleave. The client picks a
//! fresh non-zero stream ID per call, sends one [`CALL`] or [`CALL_BIN`] message and receives
//! exactly one [`RESULT`], [`RESULT_BIN`] or [`FAILURE`] message on that stream. [`CANCEL`] asks
//! the guest to abandon a call.

use std::collections::HashMap;
use std::io::{self, Read, Write};

use crate::json::Value;
use crate::jsonw::{self, DecodeError, Members, ObjectWriter};

pub const HEADER_LEN: usize = 9;
pub const MAX_FRAME: usize = 64 << 10;
/// The largest message, reassembled, either side accepts.
pub const MAX_MESSAGE: usize = 24 << 20;
/// The most bytes of partial messages one reader buffers across all streams.
pub const MAX_BUFFERED: usize = 64 << 20;
/// The most streams one reader holds a partial message for at once.
pub const MAX_PARTIAL_STREAMS: usize = 256;
/// A partial message that no frame has extended within this many frames is dropped.
pub const PARTIAL_EXPIRY_FRAMES: u64 = 1 << 16;
/// How often, in frames, the reader looks for expired partial messages.
const SWEEP_FRAMES: u64 = 1 << 12;

/// Client to guest: a call's JSON envelope ([`Call`]).
pub const CALL: u8 = 1;
/// Client to guest: a binary call envelope (`u32_be meta_len | utf8_json_meta | raw_bytes`).
pub const CALL_BIN: u8 = 2;
/// Guest to client: a call failed as a whole; JSON [`Failure`].
pub const FAILURE: u8 = 8;
/// Guest to client: a call's JSON result.
pub const RESULT: u8 = 12;
/// Client to guest: abandon the call; the payload is empty.
pub const CANCEL: u8 = 13;
/// Guest to client: a binary call result (`u32_be meta_len | utf8_json_meta | raw_bytes`).
pub const RESULT_BIN: u8 = 14;
/// Set on every frame of a message but its last.
pub const MORE: u8 = 0x80;
/// Size of the big-endian `u32` metadata length prefix in [`CALL_BIN`] and [`RESULT_BIN`].
pub const BIN_META_LEN_BYTES: usize = 4;

/// Capability negotiated in `READY` for binary payload frames (`CALL_BIN` / `RESULT_BIN`) on
/// `cas.put`, `transfer.stage_write`, and `transfer.read`.
pub const CAP_FS_BINARY_V1: &str = "fs.binary.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): guest control protocol v2 wire capability, not a kernel verb

/// The v1 request method that opens a v2 session.
pub const SESSION_METHOD: &str = "session";

/// The worker-relayed methods a v2 guest serves over a multiplexed session. Both `READY`
/// capability advertisement and `sw-guestd`'s mux relay derive from this single list.
pub const WORKER_CAPABILITIES: &[&str] = &[
    "fs.read",
    "fs.patch",
    "fs.search",
    "fs.stat",
    "fs.list",
    "exec.warm",
    "transfer.stat",
    "transfer.read",
    "transfer.stage_write",
    "transfer.commit",
    "transfer.abort",
    "cas.manifest",
    "cas.missing",
    "cas.put",
    "cas.apply",
];

/// The capabilities a v2 guest advertises in `READY`. `exec` is v1 streaming exec, still
/// served on its own connection.
pub const CAPABILITIES: &[&str] = &[
    "exec",
    "ping",
    "fs.read",
    "fs.patch",
    "fs.search",
    "fs.stat",
    "fs.list",
    "exec.warm",
    "transfer.stat",
    "transfer.read",
    "transfer.stage_write",
    "transfer.commit",
    "transfer.abort",
    "cas.manifest",
    "cas.missing",
    "cas.put",
    "cas.apply",
    CAP_FS_BINARY_V1,
];

/// One multiplexed frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub stream: u32,
    pub kind: u8,
    pub len: usize,
}

impl Header {
    /// The message kind without the [`MORE`] flag.
    pub fn base(&self) -> u8 {
        self.kind & !MORE
    }

    pub fn more(&self) -> bool {
        self.kind & MORE != 0
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
}

pub fn encode_header(stream: u32, kind: u8, len: usize) -> io::Result<[u8; HEADER_LEN]> {
    if len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "guest control v2 frame exceeds the size limit",
        ));
    }
    let mut header = [0u8; HEADER_LEN];
    header[..4].copy_from_slice(&stream.to_be_bytes());
    header[4] = kind;
    header[5..].copy_from_slice(&(len as u32).to_be_bytes());
    Ok(header)
}

pub fn decode_header(bytes: [u8; HEADER_LEN]) -> io::Result<Header> {
    let stream = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let len = u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]) as usize;
    if len > MAX_FRAME {
        return Err(invalid("guest control v2 frame exceeds the size limit"));
    }
    if stream == 0 {
        return Err(invalid("guest control v2 stream 0 is reserved"));
    }
    Ok(Header {
        stream,
        kind: bytes[4],
        len,
    })
}

/// One frame, header and payload, as one buffer for a single locked write.
pub fn encode_frame(stream: u32, kind: u8, data: &[u8]) -> io::Result<Vec<u8>> {
    let header = encode_header(stream, kind, data.len())?;
    let mut wire = Vec::with_capacity(HEADER_LEN + data.len());
    wire.extend_from_slice(&header);
    wire.extend_from_slice(data);
    Ok(wire)
}

/// Calls `send` with each frame of one message, so a shared writer can lock per frame and
/// let other streams interleave.
pub fn for_each_frame(
    stream: u32,
    kind: u8,
    data: &[u8],
    mut send: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    if data.len() > MAX_MESSAGE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "guest control v2 message exceeds the size limit",
        ));
    }
    let mut chunks = data.chunks(MAX_FRAME).peekable();
    if chunks.peek().is_none() {
        return send(&encode_frame(stream, kind, &[])?);
    }
    while let Some(chunk) = chunks.next() {
        let flag = if chunks.peek().is_some() { MORE } else { 0 };
        send(&encode_frame(stream, kind | flag, chunk)?)?;
    }
    Ok(())
}

/// Writes one whole message to an unshared writer.
pub fn write_message<W: Write>(
    writer: &mut W,
    stream: u32,
    kind: u8,
    data: &[u8],
) -> io::Result<()> {
    for_each_frame(stream, kind, data, |frame| writer.write_all(frame))
}

/// Reads one frame. The length is checked before the payload is allocated.
pub fn read_frame<R: Read>(reader: &mut R) -> io::Result<(Header, Vec<u8>)> {
    let mut bytes = [0u8; HEADER_LEN];
    reader.read_exact(&mut bytes)?;
    let header = decode_header(bytes)?;
    let mut data = vec![0u8; header.len];
    reader.read_exact(&mut data)?;
    Ok((header, data))
}

/// Joins frames into messages per stream. A final frame of another kind than a stream's
/// partial message replaces it (a guest may abandon a long result with a failure). At most
/// [`MAX_PARTIAL_STREAMS`] streams may hold a partial message; an empty continuation frame is a
/// protocol error; a partial message left untouched for [`PARTIAL_EXPIRY_FRAMES`] is dropped.
#[derive(Debug, Default)]
pub struct Assembler {
    partial: HashMap<u32, Partial>,
    buffered: usize,
    frames: u64,
}

#[derive(Debug)]
struct Partial {
    kind: u8,
    data: Vec<u8>,
    touched: u64,
}

impl Assembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds one frame; returns `(stream, kind, message)` when it completes one.
    pub fn push(
        &mut self,
        header: Header,
        data: Vec<u8>,
    ) -> io::Result<Option<(u32, u8, Vec<u8>)>> {
        self.frames += 1;
        if self.frames.is_multiple_of(SWEEP_FRAMES) {
            self.expire();
        }
        if header.more() && data.is_empty() {
            return Err(invalid("guest control v2 continuation frame is empty"));
        }
        let kind = header.base();
        let mut message = match self.partial.remove(&header.stream) {
            Some(partial) => {
                self.buffered -= partial.data.len();
                if partial.kind == kind {
                    partial.data
                } else {
                    Vec::new()
                }
            }
            None => Vec::new(),
        };
        if message.len() + data.len() > MAX_MESSAGE {
            return Err(invalid("guest control v2 message exceeds the size limit"));
        }
        message.extend_from_slice(&data);
        if !header.more() {
            return Ok(Some((header.stream, kind, message)));
        }
        if self.buffered + message.len() > MAX_BUFFERED {
            return Err(invalid(
                "guest control v2 partial messages exceed the buffer limit",
            ));
        }
        if self.partial.len() >= MAX_PARTIAL_STREAMS {
            return Err(invalid(
                "guest control v2 partial messages exceed the stream limit",
            ));
        }
        self.buffered += message.len();
        let touched = self.frames;
        self.partial.insert(
            header.stream,
            Partial {
                kind,
                data: message,
                touched,
            },
        );
        Ok(None)
    }

    /// Drops a stream's partial message.
    pub fn forget(&mut self, stream: u32) {
        if let Some(partial) = self.partial.remove(&stream) {
            self.buffered -= partial.data.len();
        }
    }

    /// Drops the partial messages no frame has extended for [`PARTIAL_EXPIRY_FRAMES`].
    fn expire(&mut self) {
        let now = self.frames;
        let buffered = &mut self.buffered;
        self.partial.retain(|_, partial| {
            let live = now - partial.touched < PARTIAL_EXPIRY_FRAMES;
            if !live {
                *buffered -= partial.data.len();
            }
            live
        });
    }
}

/// A call's envelope: the method, the guest user it runs as (empty for the session's user)
/// and its parameters object.
#[derive(Debug, Clone, PartialEq)]
pub struct Call {
    pub method: String,
    pub user: String,
    pub params: Value,
}

pub fn encode_call(method: &str, user: &str, params: &[u8]) -> Vec<u8> {
    let params: &[u8] = if params.is_empty() { b"{}" } else { params };
    let mut object = ObjectWriter::new();
    object.str("method", method);
    if !user.is_empty() {
        object.str("user", user);
    }
    object.raw("params", params).finish()
}

pub fn decode_call(data: &[u8]) -> Result<Call, DecodeError> {
    let mut members = Members::new(jsonw::parse(data)?, "call")?;
    let method = members.string("method")?;
    let user = members.string("user")?;
    let params = members.take("params").unwrap_or(Value::Null);
    members.deny_unknown()?;
    if method.is_empty() {
        return Err(DecodeError("call.method is required".into()));
    }
    Ok(Call {
        method,
        user,
        params,
    })
}

/// Lightweight top-level JSON scanner that extracts `(method, user)` from a v2 call envelope
/// without parsing or allocating `"params"`. Full envelope and parameter validation runs in the
/// worker via [`decode_call`].
pub fn peek_call_method_and_user(data: &[u8]) -> Result<(String, String), DecodeError> {
    let Some((fields, has_unknown)) = crate::json::peek_object_fields(data, &["method", "user"])
    else {
        return Err(DecodeError("invalid call JSON".into()));
    };
    if has_unknown {
        return Err(DecodeError("call has an unknown field".into()));
    }
    let mut method = String::new();
    let mut user = String::new();
    for (name, val) in fields {
        match name.as_str() {
            "method" => method = val.unwrap_or_default(),
            "user" => user = val.unwrap_or_default(),
            _ => {}
        }
    }
    if method.is_empty() {
        return Err(DecodeError("call.method is required".into()));
    }
    Ok((method, user))
}

/// Encodes a binary payload envelope: `u32_be meta_len | meta | raw`.
///
/// Enforces [`MAX_MESSAGE`] with checked arithmetic so callers never overflow or allocate an
/// oversized message.
pub fn encode_binary_envelope(meta: &[u8], raw: &[u8]) -> io::Result<Vec<u8>> {
    let meta_len = u32::try_from(meta.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "guest control v2 binary metadata exceeds u32 limit",
        )
    })?;
    let total = BIN_META_LEN_BYTES
        .checked_add(meta.len())
        .and_then(|n| n.checked_add(raw.len()))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "guest control v2 binary message length overflow",
            )
        })?;
    if total > MAX_MESSAGE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "guest control v2 message exceeds the size limit",
        ));
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&meta_len.to_be_bytes());
    out.extend_from_slice(meta);
    out.extend_from_slice(raw);
    Ok(out)
}

/// Splits a binary payload envelope into `(meta, raw)` without copying.
pub fn split_binary_envelope(data: &[u8]) -> Result<(&[u8], &[u8]), DecodeError> {
    if data.len() > MAX_MESSAGE {
        return Err(DecodeError(
            "guest control v2 binary message exceeds the size limit".into(),
        ));
    }
    if data.len() < BIN_META_LEN_BYTES {
        return Err(DecodeError(
            "guest control v2 binary payload truncated before meta_len".into(),
        ));
    }
    let meta_len = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
    let rest = &data[BIN_META_LEN_BYTES..];
    if meta_len > rest.len() {
        return Err(DecodeError(
            "guest control v2 binary meta_len exceeds payload length".into(),
        ));
    }
    Ok((&rest[..meta_len], &rest[meta_len..]))
}

/// Encodes a [`CALL_BIN`] message containing a JSON [`Call`] envelope and raw trailing bytes.
pub fn encode_binary_call(
    method: &str,
    user: &str,
    params: &[u8],
    raw: &[u8],
) -> io::Result<Vec<u8>> {
    let meta = encode_call(method, user, params);
    encode_binary_envelope(&meta, raw)
}

/// Decodes a [`CALL_BIN`] message into its JSON [`Call`] envelope and borrowed raw bytes.
pub fn decode_binary_call(data: &[u8]) -> Result<(Call, &[u8]), DecodeError> {
    let (meta, raw) = split_binary_envelope(data)?;
    Ok((decode_call(meta)?, raw))
}

/// Extracts `(method, user)` from a [`CALL_BIN`] envelope without parsing `"params"` or reading
/// the raw trailing bytes.
pub fn peek_binary_call_method_and_user(data: &[u8]) -> Result<(String, String), DecodeError> {
    let (meta, _raw) = split_binary_envelope(data)?;
    peek_call_method_and_user(meta)
}

/// A whole call's failure: a stable machine code and a human message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub code: String,
    pub message: String,
}

impl Failure {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_owned(),
            message: message.into(),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        ObjectWriter::new()
            .str("code", &self.code)
            .str("message", &self.message)
            .finish()
    }

    /// Decodes a failure payload; text that is not a failure object becomes its message.
    pub fn decode(data: &[u8]) -> Self {
        let parsed = jsonw::parse(data)
            .and_then(|value| Members::new(value, "failure"))
            .and_then(|mut members| Ok((members.string("code")?, members.string("message")?)));
        match parsed {
            Ok((code, message)) if !code.is_empty() => Self { code, message },
            _ => Self::new("failure", String::from_utf8_lossy(data)),
        }
    }
}

/// The v2 `READY` payload, fields in the order the v1 agent writes them.
pub fn encode_ready(version: &str, boot_id: &[u8], capabilities: &[&str]) -> Vec<u8> {
    let owned: Vec<String> = capabilities.iter().map(|c| (*c).to_owned()).collect();
    let mut out = ObjectWriter::new();
    out.i64("protocol", crate::PROTOCOL_VERSION_V2)
        .str("version", version)
        .raw("boot_id", &{
            let mut text = Vec::new();
            crate::json::write_string(&mut text, boot_id);
            text
        })
        .strs("capabilities", &owned)
        .finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_round_trip_and_refuse_bad_input() {
        let header = encode_header(7, CALL | MORE, 300).unwrap();
        let decoded = decode_header(header).unwrap();
        assert_eq!(
            (decoded.stream, decoded.base(), decoded.more(), decoded.len),
            (7, CALL, true, 300)
        );
        assert!(encode_header(1, CALL, MAX_FRAME + 1).is_err());
        let mut big = header;
        big[5..].copy_from_slice(&((MAX_FRAME + 1) as u32).to_be_bytes());
        assert!(decode_header(big).is_err());
        assert!(decode_header(encode_header(0, CALL, 0).unwrap()).is_err());
    }

    #[test]
    fn long_messages_split_and_reassemble_across_interleaved_streams() {
        let long: Vec<u8> = (0..(MAX_FRAME * 2 + 10)).map(|i| i as u8).collect();
        let mut wire = Vec::new();
        write_message(&mut wire, 3, RESULT, &long).unwrap();
        write_message(&mut wire, 5, FAILURE, b"x").unwrap();
        write_message(&mut wire, 9, CANCEL, b"").unwrap();
        // Move stream 5's frame between stream 3's frames.
        let mut frames = Vec::new();
        let mut reader = wire.as_slice();
        while !reader.is_empty() {
            frames.push(read_frame(&mut reader).unwrap());
        }
        assert_eq!(frames.len(), 5);
        let moved = frames.remove(3);
        frames.insert(1, moved);
        let mut assembler = Assembler::new();
        let done: Vec<_> = frames
            .into_iter()
            .filter_map(|(header, data)| assembler.push(header, data).unwrap())
            .collect();
        assert_eq!(done.len(), 3);
        assert_eq!(done[0], (5, FAILURE, b"x".to_vec()));
        assert!(done.contains(&(3, RESULT, long)));
        assert!(done.contains(&(9, CANCEL, Vec::new())));
    }

    #[test]
    fn a_failure_replaces_a_partial_result() {
        let mut assembler = Assembler::new();
        let more = Header {
            stream: 1,
            kind: RESULT | MORE,
            len: 1,
        };
        assert!(assembler.push(more, vec![1]).unwrap().is_none());
        let fail = Header {
            stream: 1,
            kind: FAILURE,
            len: 1,
        };
        assert_eq!(
            assembler.push(fail, vec![2]).unwrap(),
            Some((1, FAILURE, vec![2]))
        );
        assert_eq!(assembler.buffered, 0);
    }

    #[test]
    fn partial_messages_are_bounded_in_count_and_age() {
        let frame = |stream, kind, len| Header { stream, kind, len };
        let mut assembler = Assembler::new();
        // An empty continuation frame carries nothing and only holds state: refused.
        assert!(
            assembler
                .push(frame(1, CALL | MORE, 0), Vec::new())
                .is_err()
        );
        let mut assembler = Assembler::new();
        for stream in 1..=MAX_PARTIAL_STREAMS as u32 {
            assert!(
                assembler
                    .push(frame(stream, CALL | MORE, 1), vec![1])
                    .unwrap()
                    .is_none()
            );
        }
        let over = MAX_PARTIAL_STREAMS as u32 + 1;
        assert!(
            assembler
                .push(frame(over, CALL | MORE, 1), vec![1])
                .is_err()
        );
        // A stream left behind expires while others keep the reader busy.
        let mut assembler = Assembler::new();
        assembler.push(frame(1, CALL | MORE, 1), vec![7]).unwrap();
        for _ in 0..PARTIAL_EXPIRY_FRAMES + SWEEP_FRAMES {
            assembler.push(frame(2, CANCEL, 0), Vec::new()).unwrap();
        }
        assert!(assembler.partial.is_empty() && assembler.buffered == 0);
        // Its late final frame starts a new message instead of completing the stale one.
        assert_eq!(
            assembler.push(frame(1, CALL, 1), vec![8]).unwrap(),
            Some((1, CALL, vec![8]))
        );
    }

    #[test]
    fn envelopes_and_failures_round_trip() {
        let call = decode_call(&encode_call("fs.read", "dev", br#"{"root":"x"}"#)).unwrap();
        assert_eq!(call.method, "fs.read");
        assert_eq!(call.user, "dev");
        assert!(matches!(call.params, Value::Object(_)));
        assert!(decode_call(br#"{"method":"x","extra":1}"#).is_err());
        assert!(decode_call(br#"{"params":{}}"#).is_err());
        let failure = Failure::new("not_found", "missing");
        assert_eq!(Failure::decode(&failure.encode()), failure);
        assert_eq!(Failure::decode(b"plain").message, "plain");
    }

    #[test]
    fn v2_ready_decodes_with_the_v1_decoder() {
        let ready =
            crate::request::decode_ready(&encode_ready("1.2", b"boot", CAPABILITIES)).unwrap();
        assert_eq!(ready.protocol, 2);
        assert_eq!(ready.boot_id, "boot");
        assert!(ready.capabilities.iter().any(|c| c == "fs.patch"));
    }

    #[test]
    fn peek_call_method_and_user_matches_decode_call_without_parsing_params() {
        // Escaped strings and surrogate pairs in method/user
        let escaped = br#"{"user":"d\u0065v","method":"fs\u002eread","params":{"nested":{"arr":[1,"a\"b}","{not_a_key}"]}}}"#;
        assert_eq!(
            peek_call_method_and_user(escaped).unwrap(),
            ("fs.read".into(), "dev".into())
        );
        // Arbitrary key order with params first and duplicate keys (last wins)
        let reordered =
            br#"{"params":{"data":"xxx"},"method":"old","user":"first","method":"cas.put","user":"alice"}"#;
        assert_eq!(
            peek_call_method_and_user(reordered).unwrap(),
            ("cas.put".into(), "alice".into())
        );
        // Large base64 payload (2 MiB) parses cleanly
        let big = format!(
            r#"{{"params":{{"data_b64":"{}"}},"method":"cas.put","user":"worker"}}"#,
            "A".repeat(2 << 20)
        );
        assert_eq!(
            peek_call_method_and_user(big.as_bytes()).unwrap(),
            ("cas.put".into(), "worker".into())
        );
        // Null user leaves user empty; missing method, unknown field, non-object rejected
        assert_eq!(
            peek_call_method_and_user(br#"{"method":"ping","user":null}"#).unwrap(),
            ("ping".into(), String::new())
        );
        assert!(peek_call_method_and_user(br#"{"params":{}}"#).is_err());
        assert!(peek_call_method_and_user(br#"{"method":"ping","extra":1}"#).is_err());
        assert!(peek_call_method_and_user(br#"{"method":"","user":"dev"}"#).is_err());
        assert!(peek_call_method_and_user(br#"["ping"]"#).is_err());
        assert!(peek_call_method_and_user(br#"{"method":"ping","params":{}} trailing"#).is_err());
    }

    #[test]
    fn peek_enforces_exact_case_trailing_null_and_strict_nested_json() {
        // Exact case only: folded names are treated as unknown fields, never matched.
        assert!(peek_call_method_and_user(br#"{"METHOD":"ping"}"#).is_err());
        assert!(peek_call_method_and_user(br#"{"method":"ping","USER":"dev"}"#).is_err());
        assert!(peek_call_method_and_user(br#"{"method":"ping","Params":{}}"#).is_err());

        // Trailing duplicate null clears the earlier value (last-value wins).
        assert_eq!(
            peek_call_method_and_user(br#"{"method":"ping","user":"alice","user":null}"#).unwrap(),
            ("ping".into(), String::new())
        );
        assert!(
            peek_call_method_and_user(br#"{"method":"ping","method":null}"#).is_err(),
            "trailing null method must clear method and fail as missing"
        );

        // Malformed nested params are rejected even though params are not materialized.
        for bad in [
            &br#"{"method":"ping","params":{"a":}}"#[..],
            br#"{"method":"ping","params":[1,2,]}"#,
            br#"{"method":"ping","params":{1:2}}"#,
            br#"{"method":"ping","params":[}]}"#,
            br#"{"method":"ping","params":{"a":01}}"#,
            br#"{"method":"ping","params":{"a":1.}}"#,
            br#"{"method":"ping","params":{"a":1e}}"#,
            br#"{"method":"ping","params":{"a":"\x"}}"#,
            br#"{"method":"ping","params":{"a":"\u12"}}"#,
            br#"{"method":"ping","params":{"a":"ok" "b":1}}"#,
            br#"{"method":"ping","params":{"a":tr}}"#,
        ] {
            assert!(
                peek_call_method_and_user(bad).is_err(),
                "expected reject for {}",
                String::from_utf8_lossy(bad)
            );
        }

        // Nesting depth limit matches Parser::value (10,000 including the outer call object).
        let deep = |n: usize| {
            let mut out = br#"{"method":"ping","params":"#.to_vec();
            out.extend(std::iter::repeat_n(b'[', n));
            out.extend(std::iter::repeat_n(b']', n));
            out.push(b'}');
            out
        };
        assert!(peek_call_method_and_user(&deep(9_999)).is_ok());
        assert!(peek_call_method_and_user(&deep(10_000)).is_err());
    }

    #[test]
    fn binary_envelope_round_trips_and_enforces_bounds() {
        assert!(CAPABILITIES.contains(&CAP_FS_BINARY_V1));
        assert!(!WORKER_CAPABILITIES.contains(&CAP_FS_BINARY_V1));

        // Round-trip with non-empty raw bytes including NUL and 0xFF.
        let raw = vec![0u8, 1, 2, 0x7f, 0x80, 0xfe, 0xff];
        let wire = encode_binary_call("cas.put", "dev", br#"{"root":"r","digest":"d"}"#, &raw)
            .expect("valid binary call");
        assert_eq!(
            peek_binary_call_method_and_user(&wire).unwrap(),
            ("cas.put".into(), "dev".into())
        );
        let (call, decoded_raw) = decode_binary_call(&wire).unwrap();
        assert_eq!(call.method, "cas.put");
        assert_eq!(call.user, "dev");
        assert_eq!(decoded_raw, raw.as_slice());

        // Empty raw payload round-trips cleanly.
        let empty = encode_binary_call("transfer.read", "", br#"{"root":""}"#, &[]).unwrap();
        let (empty_call, empty_raw) = decode_binary_call(&empty).unwrap();
        assert_eq!(empty_call.method, "transfer.read");
        assert!(empty_raw.is_empty());

        // Truncated meta_len rejected for 0..BIN_META_LEN_BYTES.
        for len in 0..BIN_META_LEN_BYTES {
            assert!(split_binary_envelope(&vec![0u8; len]).is_err());
        }

        // meta_len > payload rejected (including u32::MAX).
        let mut over_meta = vec![0u8; BIN_META_LEN_BYTES + 2];
        over_meta[..4].copy_from_slice(&3u32.to_be_bytes());
        assert!(split_binary_envelope(&over_meta).is_err());

        let mut max_meta = vec![0u8; BIN_META_LEN_BYTES + 16];
        max_meta[..4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(split_binary_envelope(&max_meta).is_err());

        // Oversized payload > MAX_MESSAGE rejected on both encode and split.
        let too_big_meta = vec![b'x'; MAX_MESSAGE];
        assert!(encode_binary_envelope(&too_big_meta, b"a").is_err());
        assert!(encode_binary_envelope(b"{}", &too_big_meta).is_err());
        let mut oversized = vec![0u8; MAX_MESSAGE + 1];
        oversized[..4].copy_from_slice(&0u32.to_be_bytes());
        assert!(split_binary_envelope(&oversized).is_err());

        // Exact MAX_MESSAGE boundary succeeds.
        let exact_raw = vec![b'z'; MAX_MESSAGE - BIN_META_LEN_BYTES - 2];
        let exact = encode_binary_envelope(b"{}", &exact_raw).unwrap();
        assert_eq!(exact.len(), MAX_MESSAGE);
        let (meta, body) = split_binary_envelope(&exact).unwrap();
        assert_eq!(meta, b"{}");
        assert_eq!(body.len(), exact_raw.len());
    }
}
