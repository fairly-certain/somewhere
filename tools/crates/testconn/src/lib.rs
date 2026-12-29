//! Read-only extension-host test connector (`sw-testconn`).
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

pub mod bundle;
pub mod http;
pub mod protocol;
pub mod serve;

use std::io::{Read, Write};

pub use bundle::{
    ASK_EXPIRY, BUNDLE, CONFIRM_TIMEOUT, EMBEDDED_MANIFEST, EXECUTABLE, MAX_RESULT, Manifest,
    Options, PERMITTED, ProtocolRange, Provided, embedded_manifest, error_schema,
    generated_manifest, manifest_digest,
};
pub use protocol::{
    ASK_ANSWERED, ASK_CANCELLED, ASK_FAILED, AskParams, AskResult, CODE_FAILED,
    CODE_INVALID_PARAMS, CODE_INVALID_REQUEST, CODE_METHOD_NOT_FOUND, CODE_PARSE, CancelParams,
    Detail, FrameReader, HelloParams, HelloResult, InvokeParams, InvokeResult, MAX_FRAME_BYTES,
    METHOD_ASK, METHOD_CANCEL, METHOD_HELLO, METHOD_INVOKE, METHOD_PROBE, METHOD_PROGRESS, Message,
    ProbeResult, ProgressParams, QUEUE_FRAMES, RpcError, VERSION, failed, parse_frame,
};
pub use serve::{
    BODY_LIMIT, Config, HttpRequest, HttpResponse, HttpTransport, Mode, OWNER_HEADER, OWNER_PATH,
    Transport, run,
};

/// Error returned by `sw-testconn`.
#[derive(Debug, thiserror::Error)]
pub enum TestConnError {
    /// Wrapper around core tool errors.
    #[error(transparent)]
    Core(#[from] sw_tools_core::ToolsError),
    /// Protocol or decoding error.
    #[error("{0}")]
    Message(String),
}

/// Runs the `sw-testconn` stdio server using its embedded `manifest.json`.
pub fn run_stdio(
    input: &mut dyn Read,
    output: Box<dyn Write + Send>,
    err: &mut (dyn Write + Send),
) -> Result<(), TestConnError> {
    let (manifest, digest) = embedded_manifest()?;
    run(
        input,
        output,
        err,
        Config {
            manifest,
            digest: digest.to_string(),
            mode: Mode::Serve,
            transport: None,
        },
    )
}
