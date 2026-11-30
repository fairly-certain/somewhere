//! Pending asks (`decisions` queue) and short-ask elicitation forms for MCP calls.

use jiff::Timestamp;
use serde_json::{Map, Value, json};

use super::DECISIONS_QUEUE;

/// The longest an ask may still run to come back as an input request rather than a task, a
/// hypothesis Go shares.
const SHORT_ASK: jiff::SignedDuration = jiff::SignedDuration::from_hours(1);

/// The ask an Operation waits on, as the decisions queue shows it.
#[derive(Debug, Clone)]
pub(super) struct Ask {
    pub(super) row: Value,
}

impl Ask {
    pub(super) fn answer_key(&self) -> &str {
        self.row["answer_key"].as_str().unwrap_or_default()
    }

    /// Whom it is addressed to: the person it names, else the person a delegated run acts
    /// for, else the run.
    pub(super) fn addressee(&self) -> String {
        self.row["to"]
            .as_str()
            .or_else(|| self.row.pointer("/asked_by/for").and_then(Value::as_str))
            .or_else(|| {
                self.row
                    .pointer("/asked_by/principal")
                    .and_then(Value::as_str)
            })
            .unwrap_or_default()
            .to_owned()
    }

    fn deadline(&self) -> String {
        self.row["deadline"].as_str().unwrap_or_default().to_owned()
    }

    pub(super) fn short(&self) -> bool {
        let at = |name: &str| {
            self.row[name]
                .as_str()
                .and_then(|t| t.parse::<Timestamp>().ok())
        };
        match (at("asked_at"), at("deadline")) {
            (Some(asked), Some(deadline)) => deadline.duration_since(asked) <= SHORT_ASK,
            _ => false,
        }
    }

    /// What it waits for and where it is answered.
    pub(super) fn waiting(&self) -> String {
        let what = self.row["summary"].as_str().unwrap_or_default();
        format!(
            "{} waits on an ask addressed to {} until {}: {what} It is answered in the decisions queue, {}.",
            self.row["operation"].as_str().unwrap_or_default(),
            self.addressee(),
            self.deadline(),
            DECISIONS_QUEUE
        )
    }

    pub(super) fn decision_meta(&self) -> Value {
        json!({
            "queue": DECISIONS_QUEUE,
            "decision": self.row["decision"],
            "answer_key": self.answer_key(),
            "addressed_to": self.addressee(),
            "deadline": self.deadline(),
        })
    }

    /// The ask as an elicitation form: one reply from the replies it offers.
    pub(super) fn input_requests(&self) -> Value {
        let replies = self.row["replies"].clone();
        let message = format!(
            "{} asks to {}: {} Reply by {}.",
            self.row
                .pointer("/asked_by/principal")
                .and_then(Value::as_str)
                .unwrap_or_default(),
            self.row["action"].as_str().unwrap_or_default(),
            self.row["summary"].as_str().unwrap_or_default(),
            self.deadline()
        );
        let mut requests = Map::new();
        requests.insert(
            self.input_id(),
            json!({
                "method": "elicitation/create",
                "params": {
                    "mode": "form",
                    "message": message,
                    "requestedSchema": {
                        "type": "object",
                        "properties": {"reply": {"type": "string", "title": "Reply", "enum": replies}},
                        "required": ["reply"],
                    },
                },
            }),
        );
        Value::Object(requests)
    }

    /// The input request's key: the Operation and the attempt it answers.
    pub(super) fn input_id(&self) -> String {
        format!(
            "{}/{}",
            self.row["operation"].as_str().unwrap_or_default(),
            self.answer_key()
        )
    }
}
