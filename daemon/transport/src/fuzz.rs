//! The transport's fuzz target: the event stream framer (rust-workspace.md, "Fuzz seeds"), a
//! plain function over raw bytes that panics when a property fails. The cargo-fuzz crate in
//! `fuzz/` explores it on nightly through `make rust-fuzz`; a test replays every seed
//! under `testdata/fuzz/<target>/` on stable, so the seeds are a gate. The seeds are Go's
//! `FuzzPerfSSEFramer` inputs, converted to bytes once.

use serde_json::{Map, Value, json};
use sw_kernel::{
    Body, Cursor, DaemonId, Entry, EntryKind, Epoch, OperationId, ResultRecorded, Seq, TerminalKind,
};

use crate::stream::{comment_frame, entry_frame};

/// An event stream read as an `EventSource` reads it: a carriage return, a line feed or the
/// pair ends a line, a blank line ends an event, and a line starting with a colon is a
/// comment. Each event's fields, the data lines joined by line feeds, and the comments.
pub fn read_events(stream: &[u8]) -> (Vec<Map<String, Value>>, Vec<String>) {
    let text = String::from_utf8_lossy(stream)
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    let mut events = Vec::new();
    let mut comments = Vec::new();
    let mut current = Map::new();
    for line in text.split('\n') {
        if line.is_empty() {
            if !current.is_empty() {
                events.push(std::mem::take(&mut current));
            }
        } else if line.starts_with(':') {
            comments.push(line.to_owned());
        } else {
            let (name, value) = line.split_once(':').unwrap_or((line, ""));
            let value = value.strip_prefix(' ').unwrap_or(value);
            let joined = match current.get(name).and_then(Value::as_str) {
                Some(old) if name == "data" => format!("{old}\n{value}"),
                _ => value.to_owned(),
            };
            current.insert(name.to_owned(), Value::from(joined));
        }
    }
    (events, comments)
}

/// An entry's frame reads back as one event whose id, event and data are as written,
/// whatever its summary holds, and ends an event; a comment frame, which carries a read
/// error's text, stays one comment whatever line breaks the text holds.
///
/// The input is the summary's bytes, then a `0xFF` byte, then the failure's bytes; without
/// the separator the whole input is both.
pub fn frame_reads_back_as_one_event(data: &[u8]) {
    let (summary, failure) = match data.iter().position(|&b| b == 0xFF) {
        Some(at) => (&data[..at], &data[at + 1..]),
        None => (data, data),
    };
    let summary = String::from_utf8_lossy(summary).into_owned();
    let failure = String::from_utf8_lossy(failure).into_owned();
    let at = Cursor {
        authority: DaemonId::from_parts(jiff::Timestamp::UNIX_EPOCH, 61),
        epoch: Epoch::new(61),
        seq: Seq::new(4187),
    };
    let mut output = Map::new();
    output.insert(
        "machine".into(),
        json!({"name": "apple/int-9313", "state": "running", "generation": 15}),
    );
    let entry = Entry {
        seq: at.seq,
        operation: OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, 9),
        at: jiff::Timestamp::UNIX_EPOCH,
        body: Body::Result(ResultRecorded {
            state: TerminalKind::Succeeded,
            summary,
            artifacts: Vec::new(),
            error: None,
            last_entry: None,
            sealed: None,
            output_artifact: None,
            diagnostic_artifact: None,
            output,
        }),
    };
    let frame = entry_frame(&at, &entry).expect("an entry encodes");
    let (events, comments) = read_events(&frame);
    assert!(
        events.len() == 1 && comments.is_empty(),
        "frame {frame:?} read as {} events and {} comments",
        events.len(),
        comments.len()
    );
    let event = &events[0];
    assert_eq!(event["id"], Value::from(at.to_string()), "{frame:?}");
    assert_eq!(event["event"], Value::from(EntryKind::Result.as_str()));
    let data: Value =
        serde_json::from_str(event["data"].as_str().unwrap_or_default()).expect("the data decodes");
    assert_eq!(data, entry.to_json().expect("an entry's JSON"), "{frame:?}");
    assert!(frame.ends_with(b"\n\n"), "{frame:?} does not end an event");
    let comment = comment_frame(&failure);
    let (events, comments) = read_events(&comment);
    assert!(
        events.is_empty() && comments.len() == 1,
        "comment frame {comment:?} read as {} events and {} comments",
        events.len(),
        comments.len()
    );
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    /// A fuzz target: a property over raw bytes.
    type Target = fn(&[u8]);

    /// Every seed under `testdata/fuzz/<target>/` replays on stable.
    #[test]
    fn every_seed_replays() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/fuzz");
        let targets: [(&str, Target); 1] = [(
            "frame_reads_back_as_one_event",
            super::frame_reads_back_as_one_event,
        )];
        for (name, target) in targets {
            let dir = root.join(name);
            let mut seeds = 0;
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                target(&std::fs::read(&path).unwrap());
                seeds += 1;
            }
            assert!(seeds > 0, "{} has no seeds", dir.display());
        }
    }
}
