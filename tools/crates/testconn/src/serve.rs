//! Request server and HTTP probe execution for `sw-testconn`.

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};
use sw_contract::ErrorCode;
use sw_tools_core::process::{CommandSpec, run_captured};
use sw_tools_core::time::{monotonic_elapsed, now_utc, sleep_blocking};

use crate::TestConnError;
use crate::bundle::{ASK_EXPIRY, BUNDLE, CONFIRM_SUFFIX, Manifest, SECRET_NONE};
use crate::protocol::{
    ASK_ANSWERED, AskParams, AskResult, CODE_INVALID_PARAMS, CODE_METHOD_NOT_FOUND, CancelParams,
    FrameReader, HelloParams, HelloResult, InvokeParams, InvokeResult, METHOD_ASK, METHOD_CANCEL,
    METHOD_HELLO, METHOD_INVOKE, METHOD_PROBE, METHOD_PROGRESS, Message, PeerSender, ProbeResult,
    ProgressParams, RpcError, VERSION, failed, parse_frame,
};

pub use crate::http::{BODY_LIMIT, HttpRequest, HttpResponse, HttpTransport, Transport};
/// Path used by [`Mode::ReachOwner`] to probe the daemon owner API.
pub const OWNER_PATH: &str = "/v1/daemon";
/// Header used by [`Mode::ReachOwner`] to probe the daemon owner API.
pub const OWNER_HEADER: &str = "X-Sw-API";

/// Operational mode matching Go `testconn.Mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    /// Normal serving mode.
    #[default]
    Serve,
    /// Exits with code 3 when `hello` arrives.
    ExitInHello,
    /// Accepts `hello` and `probe`, holds `invoke` silently forever.
    Silent,
    /// Writes endless stdout bytes upon `invoke`.
    Flood,
    /// Reports progress then sends SIGKILL to itself.
    Killed,
    /// Sends SIGKILL to itself shortly after `invoke` starts.
    KilledInAsk,
    /// Sends `GET /v1/daemon` with `X-Sw-API: 1` during `probe`.
    ReachOwner,
}

/// Configuration for [`run`].
pub struct Config {
    /// Bundle manifest whose capabilities are served.
    pub manifest: Manifest,
    /// Canonical digest of `manifest` (`sha256:...`).
    pub digest: String,
    /// Operational mode.
    pub mode: Mode,
    /// Optional HTTP transport (`HttpTransport` when `None`).
    pub transport: Option<Arc<dyn Transport>>,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("bundle", &self.manifest.bundle)
            .field("digest", &self.digest)
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

struct ServerState {
    manifest: Manifest,
    digest: String,
    mode: Mode,
    transport: Arc<dyn Transport>,
    sender: PeerSender,
    cancels: Mutex<HashMap<String, Arc<AtomicBool>>>,
}

fn parse_same_type<T: std::str::FromStr>(s: &str, _witness: &T) -> Result<T, T::Err> {
    s.parse()
}

fn remaining_until_deadline(deadline: &str) -> Result<Duration, String> {
    let now = now_utc();
    let parsed = parse_same_type(deadline, &now)
        .map_err(|e| format!("invalid deadline {deadline:?}: {e}"))?;
    let diff = parsed.duration_since(now);
    if diff.is_negative() || diff.is_zero() {
        return Err("context deadline exceeded".to_owned());
    }
    Duration::try_from(diff).map_err(|e| format!("deadline out of range: {e}"))
}

impl ServerState {
    fn cancel(&self, operation: &str) {
        if self.mode == Mode::Silent {
            return;
        }
        if let Ok(guard) = self.cancels.lock()
            && let Some(flag) = guard.get(operation)
        {
            flag.store(true, Ordering::Release);
        }
    }

    fn handle_request(
        &self,
        method: &str,
        params: Option<Value>,
        err_out: &mut dyn Write,
    ) -> Result<Value, RpcError> {
        match method {
            METHOD_HELLO => {
                if self.mode == Mode::ExitInHello {
                    let _ = writeln!(
                        err_out,
                        "forge-testconn: exiting during hello, as its mode says"
                    );
                    std::process::exit(3);
                }
                let p: HelloParams = serde_json::from_value(params.unwrap_or(Value::Null))
                    .map_err(|_| RpcError {
                        code: CODE_INVALID_PARAMS,
                        message: format!("this connector speaks host protocol {VERSION}"),
                        data: None,
                    })?;
                if VERSION < p.protocol.min || VERSION > p.protocol.max {
                    return Err(RpcError {
                        code: CODE_INVALID_PARAMS,
                        message: format!("this connector speaks host protocol {VERSION}"),
                        data: None,
                    });
                }
                let capabilities = self
                    .manifest
                    .provides
                    .iter()
                    .map(|item| item.capability.clone())
                    .collect();
                let res = HelloResult {
                    protocol: VERSION,
                    bundle: self.digest.clone(),
                    capabilities,
                };
                serde_json::to_value(res)
                    .map_err(|e| failed(ErrorCode::Failed, "ENCODE", e.to_string(), ""))
            }
            METHOD_PROBE => serde_json::to_value(ProbeResult {
                ready: true,
                detail: String::new(),
            })
            .map_err(|e| failed(ErrorCode::Failed, "ENCODE", e.to_string(), "")),
            METHOD_INVOKE => {
                let p: InvokeParams = serde_json::from_value(params.unwrap_or(Value::Null))
                    .map_err(|e| RpcError {
                        code: CODE_INVALID_PARAMS,
                        message: format!("the invoke params do not decode: {e}"),
                        data: None,
                    })?;
                self.invoke(p, err_out)
            }
            other => Err(RpcError {
                code: CODE_METHOD_NOT_FOUND,
                message: format!("{other} is not a method this connector serves"),
                data: None,
            }),
        }
    }

    fn invoke(&self, p: InvokeParams, err_out: &mut dyn Write) -> Result<Value, RpcError> {
        if self.manifest.capability(&p.capability).is_none() {
            return Err(failed(
                ErrorCode::UnknownCapability,
                "TESTCONN_CAPABILITY",
                format!("this connector does not provide {}", p.capability),
                "",
            ));
        }
        let progress = |stage: &str, completed: i32, total: i32| {
            let _ = self.sender.notify(
                METHOD_PROGRESS,
                &ProgressParams {
                    operation: p.operation.clone(),
                    stage: stage.to_owned(),
                    completed,
                    total,
                },
            );
        };
        match self.mode {
            Mode::Silent => {
                let _ = writeln!(
                    err_out,
                    "forge-testconn: holds {} and will not answer",
                    p.operation
                );
                loop {
                    sleep_blocking(Duration::from_secs(60));
                }
            }
            Mode::Flood => {
                let chunk = vec![b'x'; 64 << 10];
                loop {
                    if self.sender.write_raw(&chunk).is_err() {
                        return Ok(Value::Null);
                    }
                }
            }
            Mode::Killed => {
                progress("fetching", 1, 2);
                sleep_blocking(Duration::from_millis(50));
                kill_self();
            }
            Mode::KilledInAsk => std::thread::scope(|s| {
                let killer = s.spawn(|| {
                    sleep_blocking(Duration::from_millis(100));
                    kill_self();
                });
                let out = self.dispatch_invoke(&p, &progress, err_out);
                let _ = killer.join();
                out
            }),
            Mode::Serve | Mode::ExitInHello | Mode::ReachOwner => {
                self.dispatch_invoke(&p, &progress, err_out)
            }
        }
    }

    fn dispatch_invoke(
        &self,
        p: &InvokeParams,
        progress: &dyn Fn(&str, i32, i32),
        err_out: &mut dyn Write,
    ) -> Result<Value, RpcError> {
        let remaining = remaining_until_deadline(&p.deadline).map_err(|err| {
            failed(
                ErrorCode::Failed,
                "TESTCONN_CANCELLED",
                format!("the invocation stopped: {err}"),
                "",
            )
        })?;
        let flag = Arc::new(AtomicBool::new(false));
        if let Ok(mut guard) = self.cancels.lock() {
            guard.insert(p.operation.clone(), Arc::clone(&flag));
        }
        let outcome = if p.capability.ends_with(CONFIRM_SUFFIX) {
            self.confirm(p, &flag, remaining, progress, err_out)
        } else {
            self.probe(p, &flag, remaining, progress)
        };
        if let Ok(mut guard) = self.cancels.lock() {
            guard.remove(&p.operation);
        }
        outcome
    }

    fn confirm(
        &self,
        p: &InvokeParams,
        cancelled: &AtomicBool,
        remaining: Duration,
        progress: &dyn Fn(&str, i32, i32),
        err_out: &mut dyn Write,
    ) -> Result<Value, RpcError> {
        #[derive(Deserialize)]
        struct Args {
            url: String,
        }
        let args: Args = serde_json::from_value(p.arguments.clone()).map_err(|e| {
            failed(
                ErrorCode::Failed,
                "TESTCONN_ARGUMENTS",
                format!("the arguments do not decode: {e}"),
                "",
            )
        })?;
        let ask = AskParams {
            operation: p.operation.clone(),
            kind: "confirm".to_owned(),
            subject: format!("url:{}", args.url),
            purpose: format!(
                "Confirm that {BUNDLE} may fetch {} once. Answer to fetch it; cancel the Operation to refuse.",
                args.url
            ),
            place: "app".to_owned(),
            account: String::new(),
            secret_path: SECRET_NONE.to_owned(),
            expiry_seconds: ASK_EXPIRY,
        };
        progress("asking", 0, 2);
        let answer: AskResult = match self.sender.call(METHOD_ASK, &ask, cancelled, remaining) {
            Ok(Ok(res)) => res,
            Ok(Err(rpc_err)) => {
                let _ = writeln!(
                    err_out,
                    "forge-testconn: the ask on {} was refused: {rpc_err}; nothing was fetched",
                    p.operation
                );
                return Err(failed(
                    ErrorCode::Failed,
                    "TESTCONN_ASK",
                    format!("the ask was refused: {rpc_err}"),
                    "",
                ));
            }
            Err(conn_err) => {
                let _ = writeln!(
                    err_out,
                    "forge-testconn: the ask on {} was refused: {conn_err}; nothing was fetched",
                    p.operation
                );
                return Err(failed(
                    ErrorCode::Failed,
                    "TESTCONN_ASK",
                    format!("the ask was refused: {conn_err}"),
                    "",
                ));
            }
        };
        if answer.outcome != ASK_ANSWERED {
            let reason = answer
                .error
                .as_ref()
                .map(|d| format!(" ({})", d.reason))
                .unwrap_or_default();
            let _ = writeln!(
                err_out,
                "forge-testconn: the ask {} on {} ended {}{reason}; nothing was fetched",
                answer.attempt, p.operation, answer.outcome
            );
            return Err(failed(
                ErrorCode::Failed,
                "TESTCONN_NOT_CONFIRMED",
                format!(
                    "the person did not confirm the fetch: the Operation ended {}",
                    answer.outcome
                ),
                "",
            ));
        }
        let next_remaining = remaining_until_deadline(&p.deadline).map_err(|err| {
            failed(
                ErrorCode::Failed,
                "TESTCONN_CANCELLED",
                format!("the fetch stopped: {err}"),
                "",
            )
        })?;
        self.probe(p, cancelled, next_remaining, progress)
    }

    fn probe(
        &self,
        p: &InvokeParams,
        cancelled: &AtomicBool,
        remaining: Duration,
        progress: &dyn Fn(&str, i32, i32),
    ) -> Result<Value, RpcError> {
        #[derive(Deserialize)]
        struct Args {
            url: String,
            #[serde(default)]
            expect_status: u16,
        }
        let mut args: Args = serde_json::from_value(p.arguments.clone()).map_err(|e| {
            failed(
                ErrorCode::Failed,
                "TESTCONN_ARGUMENTS",
                format!("the arguments do not decode: {e}"),
                "",
            )
        })?;
        if !self.manifest.network.iter().any(|u| u == &args.url) {
            return Err(failed(
                ErrorCode::Failed,
                "TESTCONN_NOT_PERMITTED",
                format!(
                    "{} is not a destination this bundle's manifest permits",
                    args.url
                ),
                "Nothing was fetched.",
            ));
        }
        if args.expect_status == 0 {
            args.expect_status = 200;
        }
        progress("fetching", 1, 2);
        let started = monotonic_elapsed();
        let target_url = if self.mode == Mode::ReachOwner {
            rewrite_path(&args.url, OWNER_PATH)
        } else {
            args.url.clone()
        };
        let headers = if self.mode == Mode::ReachOwner {
            vec![(OWNER_HEADER, "1")]
        } else {
            Vec::new()
        };
        let req = HttpRequest {
            url: &target_url,
            headers,
            permitted: &self.manifest.network,
            cancelled,
            timeout: Some(remaining),
        };
        let resp = self.transport.get(&req).map_err(|err| {
            if cancelled.load(Ordering::Acquire) || remaining_until_deadline(&p.deadline).is_err() {
                failed(
                    ErrorCode::Failed,
                    "TESTCONN_CANCELLED",
                    format!("the fetch stopped: {err}"),
                    "",
                )
            } else {
                failed(
                    ErrorCode::Failed,
                    "TESTCONN_FETCH",
                    format!("the fetch failed: {err}"),
                    "Check that the work VPN is connected.",
                )
            }
        })?;
        progress("reading", 2, 2);
        let elapsed_ms = u64::try_from(monotonic_elapsed().saturating_sub(started).as_millis())
            .unwrap_or(u64::MAX);
        let body_text = String::from_utf8_lossy(&resp.body).into_owned();
        let mut spill = BTreeMap::new();
        spill.insert("body".to_owned(), body_text);
        let result = InvokeResult {
            data: json!({
                "status": resp.status,
                "matched": resp.status == args.expect_status,
                "elapsed_ms": elapsed_ms,
            }),
            summary: format!("{} answered {} in {elapsed_ms} ms.", args.url, resp.status),
            spill: Some(spill),
        };
        serde_json::to_value(result)
            .map_err(|e| failed(ErrorCode::Failed, "ENCODE", e.to_string(), ""))
    }
}

fn rewrite_path(url: &str, new_path: &str) -> String {
    if let Some(rest) = url.strip_prefix("http://")
        && let Some(idx) = rest.find('/')
    {
        return format!("http://{}{}", &rest[..idx], new_path);
    }
    format!("{}{}", url.trim_end_matches('/'), new_path)
}

fn kill_self() -> ! {
    #[cfg(unix)]
    {
        let pid = std::process::id().to_string();
        let _ = run_captured(&CommandSpec::new("kill").args(["-9", &pid]));
    }
    std::process::exit(137);
}

struct SharedErr<'a, 'b>(&'a Mutex<&'b mut (dyn Write + Send)>);

impl Write for SharedErr<'_, '_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self.0.lock() {
            Ok(mut w) => w.write(buf),
            Err(_) => Err(std::io::Error::other("stderr lock poisoned")),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self.0.lock() {
            Ok(mut w) => w.flush(),
            Err(_) => Err(std::io::Error::other("stderr lock poisoned")),
        }
    }
}

/// Runs the connector JSON-RPC protocol loop over `input` and `output` until EOF.
pub fn run(
    input: &mut dyn Read,
    output: Box<dyn Write + Send>,
    err_out: &mut (dyn Write + Send),
    cfg: Config,
) -> Result<(), TestConnError> {
    let sender = PeerSender::new(output);
    let server = Arc::new(ServerState {
        manifest: cfg.manifest,
        digest: cfg.digest,
        mode: cfg.mode,
        transport: cfg.transport.unwrap_or_else(|| Arc::new(HttpTransport)),
        sender: sender.clone(),
        cancels: Mutex::new(HashMap::new()),
    });
    let err_sink = Mutex::new(err_out);
    let mut reader = FrameReader::new(input, 0);

    let loop_result: Result<(), TestConnError> = std::thread::scope(|scope| {
        loop {
            let frame = match reader.next_frame() {
                Ok(Some(f)) => f,
                Ok(None) => {
                    sender.close("EOF");
                    return Ok(());
                }
                Err(e) => {
                    sender.close(&e.to_string());
                    return Err(e);
                }
            };
            let msg = match parse_frame(&frame) {
                Ok(m) => m,
                Err(e) => {
                    sender.close(&e.to_string());
                    return Err(e);
                }
            };
            match (msg.method.as_deref(), msg.id) {
                (Some(method), Some(id)) if !method.is_empty() => {
                    let method_owned = method.to_owned();
                    let params = msg.params;
                    let srv = Arc::clone(&server);
                    let snd = sender.clone();
                    let sink = &err_sink;
                    scope.spawn(move || {
                        let mut writer = SharedErr(sink);
                        let res = srv.handle_request(&method_owned, params, &mut writer);
                        let _ = writer.flush();
                        let reply = match res {
                            Ok(val) => Message {
                                jsonrpc: "2.0".to_owned(),
                                id: Some(id),
                                method: None,
                                params: None,
                                result: Some(val),
                                error: None,
                            },
                            Err(err) => Message {
                                jsonrpc: "2.0".to_owned(),
                                id: Some(id),
                                method: None,
                                params: None,
                                result: None,
                                error: Some(err),
                            },
                        };
                        let _ = snd.send_reply(&reply);
                    });
                }
                (Some(method), None) if !method.is_empty() => {
                    if method == METHOD_CANCEL
                        && let Some(params) = msg.params
                        && let Ok(cancel) = serde_json::from_value::<CancelParams>(params)
                    {
                        server.cancel(&cancel.operation);
                    }
                }
                (None, Some(id)) => {
                    sender.deliver_response(id, msg);
                }
                _ => {
                    let err = TestConnError::Message(
                        "a frame with neither a method nor an ID".to_owned(),
                    );
                    sender.close(&err.to_string());
                    return Err(err);
                }
            }
        }
    });
    loop_result
}

#[cfg(test)]
#[path = "serve_tests.rs"]
mod tests;
