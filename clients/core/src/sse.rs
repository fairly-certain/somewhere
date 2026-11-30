//! Server-sent event parsing as the WHATWG event-stream rules say, for the framing of
//! fixtures decision 33: `id` is the entry's cursor, `event` its kind and `data` its JSON.
//! A frame's id is the last id the stream named, so a frame without one keeps the cursor.

/// One dispatched event.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Frame {
    /// The stream's last event ID when this frame was dispatched: the cursor to resume after.
    pub id: Option<String>,
    /// The event name; `message` when the frame named none.
    pub event: String,
    /// The data lines joined by newlines.
    pub data: String,
}

/// Feeds lines and returns the frames they complete.
#[derive(Debug, Default)]
pub struct Parser {
    last_id: Option<String>,
    event: Option<String>,
    data: Vec<String>,
    has_data: bool,
}

impl Parser {
    /// The last event ID the stream named.
    pub fn last_id(&self) -> Option<&str> {
        self.last_id.as_deref()
    }

    /// Takes one line without its terminator. A blank line dispatches the pending frame.
    pub fn line(&mut self, line: &str) -> Option<Frame> {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            return self.dispatch();
        }
        if line.starts_with(':') {
            return None;
        }
        let (field, value) = match line.split_once(':') {
            Some((field, value)) => (field, value.strip_prefix(' ').unwrap_or(value)),
            None => (line, ""),
        };
        match field {
            "event" => self.event = Some(value.to_string()),
            "data" => {
                self.data.push(value.to_string());
                self.has_data = true;
            }
            "id" if !value.contains('\0') => {
                self.last_id = if value.is_empty() {
                    None
                } else {
                    Some(value.to_string())
                };
            }
            // retry is the server's suggestion; the core's retry owner decides.
            _ => {}
        }
        None
    }

    fn dispatch(&mut self) -> Option<Frame> {
        let event = self.event.take();
        if !self.has_data {
            self.data.clear();
            return None;
        }
        self.has_data = false;
        let data = std::mem::take(&mut self.data).join("\n");
        Some(Frame {
            id: self.last_id.clone(),
            event: event
                .filter(|e| !e.is_empty())
                .unwrap_or_else(|| "message".into()),
            data,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed(text: &str) -> (Vec<Frame>, Parser) {
        let mut parser = Parser::default();
        let frames = text.split('\n').filter_map(|l| parser.line(l)).collect();
        (frames, parser)
    }

    #[test]
    fn frames_carry_id_event_and_data() {
        let (frames, parser) = feed(
            "id: dmn_1:1:26\nevent: intent\ndata: {\"seq\":26}\n\n: keep-alive\n\nid: dmn_1:1:27\nevent: effect_begun\ndata: {\"seq\":27}\n\n",
        );
        assert_eq!(
            frames,
            vec![
                Frame {
                    id: Some("dmn_1:1:26".into()),
                    event: "intent".into(),
                    data: "{\"seq\":26}".into()
                },
                Frame {
                    id: Some("dmn_1:1:27".into()),
                    event: "effect_begun".into(),
                    data: "{\"seq\":27}".into()
                },
            ]
        );
        assert_eq!(parser.last_id(), Some("dmn_1:1:27"));
    }

    #[test]
    fn data_lines_join_and_crlf_is_stripped() {
        let (frames, _) = feed("data: a\r\ndata:b\r\ndata\r\n\r\n");
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].data, "a\nb\n");
        assert_eq!(frames[0].event, "message");
        assert_eq!(frames[0].id, None);
    }

    #[test]
    fn an_id_persists_and_an_empty_frame_is_not_dispatched() {
        let (frames, parser) = feed("id: c1\nevent: x\n\nevent: y\ndata: 1\n\n");
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].id.as_deref(), Some("c1"));
        assert_eq!(frames[0].event, "y");
        assert_eq!(parser.last_id(), Some("c1"));
    }

    #[test]
    fn a_resnapshot_frame_parses() {
        let (frames, _) = feed(
            "id: dmn_1:2:40\nevent: resnapshot\ndata: {\"cursor\":\"dmn_1:2:40\",\"view\":\"machines\",\"budget\":{\"bytes\":16384}}\n\n",
        );
        assert_eq!(frames[0].event, "resnapshot");
        let data: serde_json::Value = serde_json::from_str(&frames[0].data).unwrap();
        assert_eq!(data["view"], "machines");
    }
}
