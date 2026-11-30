//! Streaming image tarball import (`load`) endpoint for [`Engine`].

use std::path::Path;

use jiff::Timestamp;
use serde_json::Value;
use sw_compute::Transfer;

use crate::engine::{ANSWER_LIMIT, Call, Engine, EngineError, WRITE_TIMEOUT};

impl Engine {
    /// `POST /images/load?quiet=1` of a tarball `save` wrote, streamed by the client from the
    /// file `from`. The engine reads the tarball whatever content type the client names
    /// (recorded in `image-load`).
    pub async fn load(
        &self,
        from: &Path,
        deadline: Option<Timestamp>,
    ) -> Result<String, EngineError> {
        let answer = self
            .exchange(
                Call {
                    what: "image load",
                    method: "POST",
                    path: self.versioned("/images/load?quiet=1"),
                    body: None,
                    default: WRITE_TIMEOUT,
                    limit: ANSWER_LIMIT,
                    transfer: Transfer::Upload(from.to_path_buf()),
                },
                &[200],
                deadline,
            )
            .await?;
        // One JSON message a line; a failed load answers 200 with an `error` member.
        let text = String::from_utf8_lossy(&answer.body);
        let mut loaded = Vec::new();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let message: Value =
                serde_json::from_str(line).map_err(|e| EngineError::Unreadable {
                    what: "image load",
                    detail: e.to_string(),
                })?;
            if let Some(error) = message.get("error").and_then(Value::as_str) {
                return Err(EngineError::Refused {
                    what: "image load",
                    status: answer.status,
                    message: error.to_owned(),
                });
            }
            if let Some(stream) = message.get("stream").and_then(Value::as_str) {
                loaded.push(stream.trim().to_owned());
            }
        }
        Ok(loaded.join("; "))
    }
}
