//! User-facing CLI errors, exit codes, and structured refusal envelopes.

use std::borrow::Cow;
use std::error::Error as StdError;
use std::fmt;
use std::io::Write;
use std::ops::{Deref, DerefMut};

use serde::Serialize;
use serde_json::Value;

use crate::output::{Format, encode};

/// Successful exit status.
pub const EXIT_OK: i32 = 0;
/// Generic command failure exit status.
pub const EXIT_ERR: i32 = 1;
/// Interaction or approval required in `--non-interactive` mode.
pub const EXIT_INTERACTION_REQUIRED: i32 = 4;
/// Operation cancelled (SIGINT/SIGTERM or explicit cancel).
pub const EXIT_OPERATION_CANCELLED: i32 = 130;

/// Contract version carried on structured JSON/YAML/JSONL error envelopes.
pub const CONTRACT_VERSION: &str = "v9";

/// Heap-allocated fields of [`CliError`], keeping `Result<T, CliError>` pointer-sized.
pub struct CliErrorInner {
    /// Stable error code (e.g. `SW_CONFIG_VALIDATION_FAILED`).
    pub code: Cow<'static, str>,
    /// Primary human-readable message.
    pub message: String,
    /// Optional Somewhere operation ID.
    pub operation: Option<String>,
    /// Optional actionable hint.
    pub hint: Option<String>,
    /// Optional concrete runnable command to resolve or advance this error.
    pub next_command: Option<String>,
    /// Optional list of suggested commands or alternatives.
    pub suggestions: Vec<String>,
    /// Optional structured refusal details for JSON/YAML callers.
    pub details: Option<Value>,
    /// Optional underlying cause.
    pub cause: Option<Box<dyn StdError + Send + Sync>>,
    /// Process exit status (default `1`).
    pub status: i32,
    /// If true, exit with `status` without printing any error text.
    pub quiet: bool,
    /// Whether callers may retry this operation.
    pub retryable: bool,
}

impl fmt::Debug for CliErrorInner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CliError")
            .field("code", &self.code)
            .field("message", &self.message)
            .field("operation", &self.operation)
            .field("hint", &self.hint)
            .field("next_command", &self.next_command)
            .field("suggestions", &self.suggestions)
            .field("details", &self.details)
            .field("status", &self.status)
            .field("quiet", &self.quiet)
            .field("retryable", &self.retryable)
            .finish_non_exhaustive()
    }
}

/// Structured CLI error carrying a stable `SW_*` code, exit status, optional operation ID,
/// actionable hint, next command, suggestions, details, and cause.
pub struct CliError(Box<CliErrorInner>);

impl Deref for CliError {
    type Target = CliErrorInner;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for CliError {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl fmt::Debug for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl CliError {
    /// Constructs a user-facing error with exit status `1`.
    pub fn new(code: impl Into<Cow<'static, str>>, message: impl Into<String>) -> Self {
        Self(Box::new(CliErrorInner {
            code: code.into(),
            message: message.into(),
            operation: None,
            hint: None,
            next_command: None,
            suggestions: Vec::new(),
            details: None,
            cause: None,
            status: EXIT_ERR,
            quiet: false,
            retryable: false,
        }))
    }

    /// Records the associated Somewhere Operation ID.
    pub fn with_operation(mut self, operation: impl Into<String>) -> Self {
        let op = operation.into();
        if !op.is_empty() {
            self.0.operation = Some(op);
        }
        self
    }

    /// Attaches an actionable hint.
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        let h = hint.into();
        if !h.is_empty() {
            self.0.hint = Some(h);
        }
        self
    }

    /// Attaches a concrete runnable next command.
    pub fn with_next_command(mut self, cmd: impl Into<String>) -> Self {
        let c = cmd.into();
        if !c.is_empty() {
            self.0.next_command = Some(c);
        }
        self
    }

    /// Appends suggested alternatives.
    pub fn with_suggestions<I, S>(mut self, suggestions: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.0
            .suggestions
            .extend(suggestions.into_iter().map(Into::into));
        self
    }

    /// Attaches structured JSON refusal details.
    pub fn with_details(mut self, details: Value) -> Self {
        self.0.details = Some(details);
        self
    }

    /// Attaches an underlying cause.
    pub fn with_cause<E: StdError + Send + Sync + 'static>(mut self, cause: E) -> Self {
        self.0.cause = Some(Box::new(cause));
        self
    }

    /// Marks this error as quiet (exits with `status` without printing).
    pub fn with_quiet(mut self) -> Self {
        self.0.quiet = true;
        self
    }

    /// Sets the process exit status when positive.
    pub fn with_exit_code(mut self, status: i32) -> Self {
        if status > 0 {
            self.0.status = status;
        }
        self
    }

    /// Marks whether this error is retryable.
    pub fn with_retryable(mut self, retryable: bool) -> Self {
        self.0.retryable = retryable;
        self
    }

    /// Returns `(code, message_with_cause, hint)` for daemon/journal coding.
    pub fn coded(&self) -> (&str, String, &str) {
        let mut msg = strip_code_prefix(self.0.code.as_ref(), &self.0.message).to_owned();
        if let Some(cause) = &self.0.cause {
            let ct = cause.to_string();
            if ct != self.0.message {
                msg.push_str(": ");
                msg.push_str(&ct);
            }
        }
        (
            self.0.code.as_ref(),
            msg,
            self.0.hint.as_deref().unwrap_or(""),
        )
    }
}

/// Returns `true` when `message` already starts with `{code}:` or `{code} (`.
pub(crate) fn message_has_code_prefix(code: &str, message: &str) -> bool {
    if code.is_empty() {
        return false;
    }
    message
        .strip_prefix(code)
        .is_some_and(|rest| rest.starts_with(':') || rest.starts_with(" ("))
}

/// Strips a redundant leading `{code}:` prefix (and following whitespace) from `message`
/// when a non-empty remainder follows.
pub(crate) fn strip_code_prefix<'a>(code: &str, message: &'a str) -> &'a str {
    if code.is_empty() {
        return message;
    }
    if let Some(after_code) = message.strip_prefix(code)
        && let Some(after_colon) = after_code.strip_prefix(':')
    {
        let trimmed = after_colon.trim_start();
        if !trimmed.is_empty() {
            return trimmed;
        }
    }
    message
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut rendered = String::new();
        if !self.0.code.is_empty()
            && !message_has_code_prefix(self.0.code.as_ref(), &self.0.message)
        {
            rendered.push_str(self.0.code.as_ref());
            rendered.push_str(": ");
        }
        rendered.push_str(&self.0.message);
        if let Some(cause) = &self.0.cause {
            let ct = cause.to_string();
            if ct != self.0.message {
                rendered.push_str(": ");
                rendered.push_str(&ct);
            }
        }
        if let Some(op) = &self.0.operation
            && !rendered.contains(op.as_str())
        {
            rendered.push_str(" (operation ");
            rendered.push_str(op);
            rendered.push(')');
        }
        if let Some(hint) = &self.0.hint {
            rendered.push_str("\n\nHint: ");
            rendered.push_str(hint);
        }
        if !self.0.suggestions.is_empty() {
            rendered.push_str("\n\nTry:");
            for s in &self.0.suggestions {
                rendered.push_str("\n  ");
                rendered.push_str(s);
            }
        }
        f.write_str(&rendered)
    }
}

impl StdError for CliError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        self.0
            .cause
            .as_deref()
            .map(|e| e as &(dyn StdError + 'static))
    }
}

/// Inner error payload inside [`StructuredErrorResponse`].
#[derive(Debug, Clone, Serialize)]
pub struct StructuredErrorDetail<'a> {
    /// Stable error code.
    pub code: &'a str,
    /// Human-readable error message.
    pub message: String,
    /// Optional hint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<&'a str>,
    /// Optional suggested commands.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub suggestions: Vec<&'a str>,
}

/// Machine-readable refusal envelope written to stdout for `json`, `yaml`, and `jsonl` modes
/// when a command fails before writing any output.
#[derive(Debug, Clone, Serialize)]
pub struct StructuredErrorResponse<'a> {
    /// Contract version (`"v9"`).
    pub contract_version: &'static str,
    /// Optional operation ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation: Option<&'a str>,
    /// Whether retrying may succeed.
    pub retryable: bool,
    /// Optional concrete next command.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_command: Option<&'a str>,
    /// Optional structured details.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<&'a Value>,
    /// Error object.
    pub error: StructuredErrorDetail<'a>,
}

/// Emits a structured refusal envelope for `json`, `yaml`, or `jsonl` formats.
/// Returns `Ok(true)` if an envelope was written, `Ok(false)` if `format` is human (`table`/`quiet`)
/// or the error is quiet.
pub fn print_refusal(out: &mut dyn Write, format: Format, err: &CliError) -> std::io::Result<bool> {
    if err.quiet || !matches!(format, Format::Json | Format::Yaml | Format::Jsonl) {
        return Ok(false);
    }
    let (_, message, _) = err.coded();
    let envelope = StructuredErrorResponse {
        contract_version: CONTRACT_VERSION,
        operation: err.operation.as_deref(),
        retryable: err.retryable,
        next_command: err.next_command.as_deref(),
        details: err.details.as_ref(),
        error: StructuredErrorDetail {
            code: if err.code.is_empty() {
                "SW_ERROR"
            } else {
                err.code.as_ref()
            },
            message,
            hint: err.hint.as_deref(),
            suggestions: err.suggestions.iter().map(String::as_str).collect(),
        },
    };
    let encode_fmt = match format {
        Format::Jsonl => Format::Quiet,
        other => other,
    };
    encode(out, encode_fmt, &envelope).map_err(|e| std::io::Error::other(e.to_string()))?;
    Ok(true)
}

/// Wrapper over a `Write` sink that tracks whether any non-empty bytes have been written.
pub struct TrackingWriter<'a> {
    inner: &'a mut dyn Write,
    wrote: bool,
}

impl fmt::Debug for TrackingWriter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrackingWriter")
            .field("wrote", &self.wrote)
            .finish_non_exhaustive()
    }
}

impl<'a> TrackingWriter<'a> {
    /// Wraps `inner` with `wrote == false`.
    pub fn new(inner: &'a mut dyn Write) -> Self {
        Self {
            inner,
            wrote: false,
        }
    }

    /// Returns true if any non-empty write has occurred.
    pub fn has_written(&self) -> bool {
        self.wrote
    }
}

impl Write for TrackingWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        if n > 0 {
            self.wrote = true;
        }
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Convenience result alias for CLI operations.
pub type CliResult<T> = Result<T, CliError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_error_is_pointer_sized_and_formats_properly() {
        assert_eq!(
            std::mem::size_of::<CliError>(),
            std::mem::size_of::<usize>()
        );
        let err = CliError::new("SW_DEMO", "something broke")
            .with_operation("op_123")
            .with_hint("check the socket")
            .with_suggestions(["sw doctor", "sw status"]);
        let rendered = err.to_string();
        assert!(rendered.starts_with("SW_DEMO: something broke (operation op_123)"));
        assert!(rendered.contains("\n\nHint: check the socket"));
        assert!(rendered.contains("\n\nTry:\n  sw doctor\n  sw status"));
    }

    #[test]
    fn print_refusal_emits_v9_json_envelope() {
        let err = CliError::new("SW_UNKNOWN_COMMAND", "unknown command \"bogus\"")
            .with_next_command("sw --help");
        let mut buf = Vec::new();
        assert!(print_refusal(&mut buf, Format::Json, &err).expect("refusal"));
        let val: Value = serde_json::from_slice(&buf).expect("json");
        assert_eq!(val["contract_version"], "v9");
        assert_eq!(val["error"]["code"], "SW_UNKNOWN_COMMAND");
        assert_eq!(val["next_command"], "sw --help");
    }

    #[test]
    fn cli_error_deduplicates_code_prefixes() {
        let colon = CliError::new("SW_PROVIDER_FAILED", "SW_PROVIDER_FAILED: boom");
        assert_eq!(colon.to_string(), "SW_PROVIDER_FAILED: boom");
        assert_eq!(colon.coded().1, "boom");

        let paren = CliError::new(
            "SW_PROVIDER_FAILED",
            "SW_PROVIDER_FAILED (transient): timeout",
        );
        assert_eq!(paren.to_string(), "SW_PROVIDER_FAILED (transient): timeout");

        let plain = CliError::new("SW_PROVIDER_FAILED", "timeout");
        assert_eq!(plain.to_string(), "SW_PROVIDER_FAILED: timeout");

        let extended = CliError::new("SW_PROVIDER_FAILED", "SW_PROVIDER_FAILED_EXTRA: boom");
        assert_eq!(
            extended.to_string(),
            "SW_PROVIDER_FAILED: SW_PROVIDER_FAILED_EXTRA: boom"
        );
    }
}
