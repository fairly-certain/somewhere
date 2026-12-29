//! Core connection, Views, raw Unix-socket HTTP, MCP streaming, and output streaming.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde_json::Value;
use sw_client_core::http::{self, CONTEXT_HEADER, HttpError, Response};
use sw_client_core::transport::{StreamConnector, UnixStreamConnector};
use sw_client_core::{
    Core, DaemonInfo, OutputEnd, OutputListener, OutputQuery, SkewDirection, Submission, ViewPage,
    assess_version_skew, default_config,
};

use super::{DaemonClient, core_err_to_cli};
use crate::context::DaemonPaths;
use crate::error::{CliError, CliResult};

/// Default timeout for unary Unix-socket requests to `swd`.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum number of retries when a multi-page View shifts cursors between pages.
const MAX_VIEW_READS: usize = 3;

/// Parsed whole View document combining cursor, coverage, and rows across pages.
#[derive(Debug, Clone)]
pub struct ViewDocument {
    /// View name.
    pub name: String,
    /// Log cursor at which the pages were read.
    pub cursor: Option<String>,
    /// Projection fold digest, when present.
    pub fold: Option<String>,
    /// Parsed JSON rows collected across all pages.
    pub rows: Vec<Value>,
    /// Full first-page JSON body (for single-page callers or metadata inspection).
    pub first_page: Value,
    /// True when served from the local offline cache.
    pub cached: bool,
}

/// Streaming response from `POST /v1/mcp` over the local Unix socket.
pub struct McpStreamResponse {
    /// HTTP status code.
    pub status: u16,
    /// Response headers.
    pub headers: Vec<(String, String)>,
    /// Streaming response body reader.
    pub body: Box<dyn BufRead + Send>,
}

impl std::fmt::Debug for McpStreamResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpStreamResponse")
            .field("status", &self.status)
            .field("headers", &self.headers)
            .finish_non_exhaustive()
    }
}

impl DaemonClient {
    /// Opens a [`DaemonClient`] backed by `sw-client-core`'s SQLite store and Unix-socket
    /// session, applying `paths.effective_context()`.
    pub fn open(paths: &DaemonPaths) -> CliResult<Self> {
        if let Some(parent) = paths.store.parent()
            && !parent.as_os_str().is_empty()
        {
            crate::fs::ensure_dir(parent, 0o700)?;
        }
        let mut cfg = default_config(
            paths.socket.to_string_lossy().into_owned(),
            paths.store.to_string_lossy().into_owned(),
            "sw-cli".to_owned(),
        );
        cfg.request_timeout_ms =
            u64::try_from(DEFAULT_REQUEST_TIMEOUT.as_millis()).unwrap_or(15_000);
        let core = Core::new(cfg).map_err(core_err_to_cli)?;
        let ctx = paths.effective_context();
        core.set_context((ctx != "default").then(|| ctx.to_owned()))
            .map_err(core_err_to_cli)?;
        Ok(Self {
            core,
            paths: paths.clone(),
            timeout: DEFAULT_REQUEST_TIMEOUT,
            skew_warned: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Returns a clone with an overridden unary request timeout.
    pub fn with_timeout(&self, timeout: Duration) -> Self {
        Self {
            core: Arc::clone(&self.core),
            paths: self.paths.clone(),
            timeout,
            skew_warned: Arc::clone(&self.skew_warned),
        }
    }

    /// Returns the underlying [`sw_client_core::Core`].
    pub fn core(&self) -> &Arc<Core> {
        &self.core
    }

    /// Returns the configured [`DaemonPaths`].
    pub fn paths(&self) -> &DaemonPaths {
        &self.paths
    }

    /// Probes `/v1/daemon`, emitting a version-skew warning to stderr at most once.
    pub fn probe(&self) -> CliResult<DaemonInfo> {
        let info = self.core.probe().map_err(core_err_to_cli)?;
        let mut stderr = std::io::stderr();
        self.warn_version_skew_once(&info, &mut stderr);
        Ok(info)
    }

    /// Probes `/v1/daemon`, emitting any version-skew warning to `err_out`.
    pub fn probe_with_err(&self, err_out: &mut dyn Write) -> CliResult<DaemonInfo> {
        let info = self.core.probe().map_err(core_err_to_cli)?;
        self.warn_version_skew_once(&info, err_out);
        Ok(info)
    }

    /// Emits a version-skew warning at most once per client instance when `swd` is ahead or behind.
    pub fn warn_version_skew_once(&self, info: &DaemonInfo, err_out: &mut dyn Write) {
        let skew = assess_version_skew(info);
        if matches!(
            skew.direction,
            SkewDirection::DaemonAhead | SkewDirection::DaemonBehind
        ) && !self.skew_warned.swap(true, Ordering::AcqRel)
        {
            let _ = writeln!(err_out, "sw: {}", skew.detail);
        }
    }

    /// Fetches one page of a View.
    pub fn view(
        &self,
        name: &str,
        cursor: Option<&str>,
        rows: Option<u32>,
        bytes: Option<u32>,
    ) -> CliResult<ViewPage> {
        self.core
            .view(name.to_owned(), cursor.map(str::to_owned), rows, bytes)
            .map_err(core_err_to_cli)
    }

    /// Fetches one page of a subject-scoped View.
    pub fn view_of(
        &self,
        name: &str,
        subject: &str,
        cursor: Option<&str>,
        rows: Option<u32>,
        bytes: Option<u32>,
    ) -> CliResult<ViewPage> {
        self.core
            .view_of(
                name.to_owned(),
                subject.to_owned(),
                cursor.map(str::to_owned),
                rows,
                bytes,
            )
            .map_err(core_err_to_cli)
    }

    /// Fetches one page of a View with arbitrary query arguments.
    pub fn view_with(
        &self,
        name: &str,
        args: HashMap<String, String>,
        cursor: Option<&str>,
        rows: Option<u32>,
        bytes: Option<u32>,
    ) -> CliResult<ViewPage> {
        self.core
            .view_with(
                name.to_owned(),
                args,
                cursor.map(str::to_owned),
                rows,
                bytes,
            )
            .map_err(core_err_to_cli)
    }

    /// Reads every page of a View at a single log cursor and parses all JSON rows.
    pub fn view_all_pages(
        &self,
        name: &str,
        args: &HashMap<String, String>,
    ) -> CliResult<ViewDocument> {
        for _ in 0..MAX_VIEW_READS {
            let mut rows = Vec::new();
            let mut cursor: Option<String> = None;
            let mut fold: Option<String> = None;
            let mut first_page = Value::Null;
            let mut continuation: Option<String> = None;
            let mut cached = false;
            let mut moved = false;

            loop {
                let mut page_args = args.clone();
                if continuation.is_some() {
                    page_args.remove("max_age");
                    page_args.remove("wait");
                    page_args.remove("freshness");
                }
                let page = self.view_with(
                    name,
                    page_args,
                    continuation.as_deref(),
                    Some(1000),
                    Some(1 << 20),
                )?;
                let parsed: Value = serde_json::from_str(&page.body).map_err(|e| {
                    CliError::new("SW_DAEMON_PROTOCOL", format!("view {name}: {e}"))
                })?;

                if continuation.is_none() {
                    cursor.clone_from(&page.cursor);
                    fold.clone_from(&page.fold);
                    cached = page.cached;
                    first_page = parsed.clone();
                } else if name != "evidence" && page.cursor != cursor {
                    moved = true;
                    break;
                }

                let page_rows = parsed
                    .get("rows")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let empty = page_rows.is_empty();
                rows.extend(page_rows);

                match page.continuation.filter(|c| !c.is_empty()) {
                    Some(next) if !empty => continuation = Some(next),
                    _ => break,
                }
            }

            if !moved {
                return Ok(ViewDocument {
                    name: name.to_owned(),
                    cursor,
                    fold,
                    rows,
                    first_page,
                    cached,
                });
            }
        }
        Err(CliError::new(
            "SW_VIEW_MOVING",
            format!("the {name} View changed under every read of its pages; try again"),
        ))
    }

    /// Sends a `GET` over the Unix socket and parses a JSON response body.
    pub fn observe_json(&self, path_and_query: &str) -> CliResult<Value> {
        let resp = self.raw_get(path_and_query, &[])?;
        if resp.status != 200 && resp.status != 202 {
            return Err(http_status_error("GET", path_and_query, &resp));
        }
        serde_json::from_slice(&resp.body).map_err(|e| {
            CliError::new(
                "SW_DAEMON_PROTOCOL",
                format!("swd answered GET {path_and_query} with invalid JSON: {e}"),
            )
        })
    }

    /// Performs a raw `GET` over `swd`'s Unix socket with context headers attached.
    pub fn raw_get(&self, path: &str, extra_headers: &[(&str, &str)]) -> CliResult<Response> {
        self.raw_request("GET", path, None, extra_headers)
    }

    /// Performs a raw `POST` over `swd`'s Unix socket with context headers attached.
    pub fn raw_post(
        &self,
        path: &str,
        body: &[u8],
        extra_headers: &[(&str, &str)],
    ) -> CliResult<Response> {
        self.raw_request("POST", path, Some(body), extra_headers)
    }

    /// Performs a raw HTTP request over `swd`'s Unix socket with `X-Sw-API: 1` and context header.
    pub fn raw_request(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        extra_headers: &[(&str, &str)],
    ) -> CliResult<Response> {
        let headers = self.build_headers(path, extra_headers);
        let header_refs: Vec<(&str, &str)> =
            headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
        http::request_with_headers(
            &self.paths.socket,
            method,
            path,
            body,
            &header_refs,
            self.timeout,
        )
        .map_err(|e| self.http_err_to_cli(e))
    }

    /// Sends a unary `POST /v1/mcp` request over `swd`'s Unix socket.
    pub fn mcp_post(&self, body: &[u8], headers: &[(&str, &str)]) -> CliResult<Response> {
        self.raw_post("/v1/mcp", body, headers)
    }

    /// Sends a streaming `POST /v1/mcp` request over `swd`'s Unix socket.
    pub fn mcp_post_stream(
        &self,
        body: &[u8],
        headers: &[(&str, &str)],
        idle: Duration,
    ) -> CliResult<McpStreamResponse> {
        let connector = UnixStreamConnector::new(&self.paths.socket);
        let mut stream = connector
            .connect(self.timeout)
            .map_err(|e| self.http_err_to_cli(HttpError::Connect(e)))?;
        let _ = stream.set_write_timeout(Some(self.timeout));
        let _ = stream.set_read_timeout(Some(self.timeout));

        let mut head = format!(
            "POST /v1/mcp HTTP/1.1\r\nHost: forged\r\n{}: 1\r\nConnection: close\r\nAccept: text/event-stream, application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
            http::API_HEADER,
            body.len()
        );
        for (name, value) in self.build_headers("/v1/mcp", headers) {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str("\r\n");
        let mut payload = head.into_bytes();
        payload.extend_from_slice(body);
        stream
            .write_all(&payload)
            .and_then(|()| stream.flush())
            .map_err(|e| self.http_err_to_cli(HttpError::Lost(e)))?;

        let mut reader = BufReader::new(stream);
        let (status, resp_headers) =
            http::read_response_head(&mut reader).map_err(|e| self.http_err_to_cli(e))?;
        let _ = reader.get_ref().set_read_timeout(Some(idle));
        let body = Box::new(BufReader::new(http::body_reader(reader, &resp_headers)));
        Ok(McpStreamResponse {
            status,
            headers: resp_headers,
            body,
        })
    }

    /// Streams raw machine output (`GET /v1/output/{machine}`), invoking `on_line` for each
    /// `line`, `cursor`, or `behind` frame until finished or `cancel` is set.
    pub fn stream_output<F>(
        &self,
        machine: &str,
        query: OutputQuery,
        mut on_line: F,
        cancel: &AtomicBool,
    ) -> CliResult<()>
    where
        F: FnMut(&str, &str) -> CliResult<()> + Send + 'static,
    {
        struct ChannelOutputListener {
            tx: std::sync::mpsc::Sender<OutputMsg>,
        }
        enum OutputMsg {
            Frame(String, String),
            End(OutputEnd),
        }
        impl OutputListener for ChannelOutputListener {
            fn on_frame(&self, kind: String, frame: String) {
                let _ = self.tx.send(OutputMsg::Frame(kind, frame));
            }
            fn on_end(&self, end: OutputEnd) {
                let _ = self.tx.send(OutputMsg::End(end));
            }
        }

        let (tx, rx) = std::sync::mpsc::channel();
        let listener = Arc::new(ChannelOutputListener { tx });
        let handle = self
            .core
            .output(machine.to_owned(), query, listener)
            .map_err(core_err_to_cli)?;

        loop {
            if cancel.load(Ordering::Acquire) {
                handle.cancel();
                return Ok(());
            }
            match rx.recv_timeout(Duration::from_millis(50)) {
                Ok(OutputMsg::Frame(kind, frame)) => {
                    if let Err(err) = on_line(&kind, &frame) {
                        handle.cancel();
                        return Err(err);
                    }
                }
                Ok(OutputMsg::End(end)) => {
                    return match end {
                        OutputEnd::Finished | OutputEnd::Cancelled => Ok(()),
                        OutputEnd::Refused { refusal } => {
                            Err(super::refusal_to_cli(&refusal, None))
                        }
                        OutputEnd::Failed { error } => {
                            Err(CliError::new("SW_OUTPUT_FAILED", error))
                        }
                        OutputEnd::Unreachable { detail } => {
                            Err(CliError::new("SW_DAEMON_UNAVAILABLE", detail))
                        }
                        OutputEnd::Malformed { detail } => {
                            Err(CliError::new("SW_DAEMON_PROTOCOL", detail))
                        }
                    };
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
            }
        }
    }

    /// Asks the daemon to give way to the next installed build.
    pub fn give_way(&self) -> CliResult<Submission> {
        self.core.give_way().map_err(core_err_to_cli)
    }

    /// Waits until a daemon with a build different from `previous` answers on the socket.
    pub fn wait_for_daemon(
        &self,
        previous: Option<String>,
        deadline_ms: u64,
    ) -> CliResult<Option<DaemonInfo>> {
        self.core
            .wait_for_daemon(previous, deadline_ms)
            .map_err(core_err_to_cli)
    }

    fn build_headers<'a>(
        &self,
        path: &str,
        extra: &[(&'a str, &'a str)],
    ) -> Vec<(&'a str, String)> {
        let mut out: Vec<(&'a str, String)> =
            extra.iter().map(|(k, v)| (*k, (*v).to_owned())).collect();
        let has_ctx_hdr = extra.iter().any(|(k, _)| {
            k.eq_ignore_ascii_case(CONTEXT_HEADER)
                || k.eq_ignore_ascii_case(http::ALL_CONTEXTS_HEADER)
        });
        let ctx = self.paths.effective_context();
        if !has_ctx_hdr && ctx != "default" && !path_has_context_selector(path) {
            out.push((CONTEXT_HEADER, ctx.to_owned()));
        }
        out
    }

    fn http_err_to_cli(&self, err: HttpError) -> CliError {
        let socket = self.paths.socket.display();
        match err {
            HttpError::Connect(e) => {
                if !self.paths.socket.exists() {
                    CliError::new(
                        "SW_DAEMON_NOT_INSTALLED",
                        format!("swd is not installed: nothing listens on {socket}"),
                    )
                    .with_hint(
                        "Run `sw daemon install`; the init system then starts swd on the first connection.",
                    )
                } else {
                    CliError::new(
                        "SW_DAEMON_UNAVAILABLE",
                        format!("swd is not answering on {socket}: {e}"),
                    )
                    .with_retryable(true)
                    .with_hint(
                        "Run the command again: the next connection starts swd automatically.",
                    )
                }
            }
            HttpError::Lost(e) => CliError::new(
                "SW_DAEMON_UNAVAILABLE",
                format!("connection to swd on {socket} was lost: {e}"),
            )
            .with_retryable(true),
            HttpError::Malformed(detail) => CliError::new("SW_DAEMON_PROTOCOL", detail),
        }
    }
}

fn path_has_context_selector(path: &str) -> bool {
    let Some((_, query)) = path.split_once('?') else {
        return false;
    };
    query.split('&').any(|part| {
        let key = part.split_once('=').map_or(part, |(k, _)| k);
        key == "context" || key == "all_contexts"
    })
}

pub(super) fn http_status_error(method: &str, path: &str, resp: &Response) -> CliError {
    if let Ok(val) = serde_json::from_slice::<Value>(&resp.body)
        && let Some(err_obj) = val.get("error")
        && let Some(msg) = err_obj.get("message").and_then(Value::as_str)
    {
        let refusal = sw_client_core::Refusal {
            status: resp.status,
            code: err_obj
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or("failed")
                .to_owned(),
            reason: err_obj
                .get("reason")
                .and_then(Value::as_str)
                .map(str::to_owned),
            message: msg.to_owned(),
            hint: err_obj
                .get("hint")
                .and_then(Value::as_str)
                .map(str::to_owned),
            body: String::from_utf8_lossy(&resp.body).into_owned(),
        };
        return super::refusal_to_cli(&refusal, None);
    }
    let body_text = String::from_utf8_lossy(&resp.body);
    CliError::new(
        "SW_DAEMON_HTTP",
        format!(
            "swd answered {method} {path} with HTTP {}: {}",
            resp.status,
            body_text.trim()
        ),
    )
}
