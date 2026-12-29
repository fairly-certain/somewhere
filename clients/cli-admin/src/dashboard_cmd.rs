//! `sw dashboard` Axum HTTP server serving embedded HTML/CSS/JS assets and daemon JSON APIs.
//! The `tokio` runtime is started ONLY when `dashboard` is invoked.

use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::daemon::DaemonClient;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::output::{Format, encode};
use sw_client_core::{HostClock as _, SystemClock};

use crate::helpers::{flag_bool, opt_str, parse_duration_str, write_line};

const DEFAULT_LISTEN: &str = "127.0.0.1:7070";

const FLEET_HTML: &[u8] =
    include_bytes!("../../cli/internal/dashboard/features/fleet/assets/templates/fleet.html");
const LAYOUT_HTML: &[u8] =
    include_bytes!("../../cli/internal/dashboard/features/fleet/assets/templates/layout.html");
const FLEET_JS: &[u8] =
    include_bytes!("../../cli/internal/dashboard/features/fleet/assets/static/app.js");
const APP_CSS: &[u8] = include_bytes!("../../cli/internal/dashboard/httpui/assets/app.css");
const MACHINES_HTML: &[u8] =
    include_bytes!("../../cli/internal/dashboard/features/machines/assets/page.html");
const WORKBENCH_CSS: &[u8] =
    include_bytes!("../../cli/internal/dashboard/features/machines/assets/workbench.css");
const MACHINES_JS: &[u8] =
    include_bytes!("../../cli/internal/dashboard/features/machines/assets/main.js");
const LOGS_JS: &[u8] =
    include_bytes!("../../cli/internal/dashboard/features/logs/assets/client.js");
const SETUP_HTML: &[u8] = include_bytes!("../../cli/internal/dashboard/features/setup/page.html");

#[derive(Clone)]
struct DashboardState {
    demo: bool,
    version: String,
    daemon_paths: sw_client_cli_core::context::DaemonPaths,
}

/// Builds the `dashboard` command.
pub(crate) fn command() -> Command {
    Command::new("dashboard")
        .about("Serve a web page of every machine across the fleet, with wake and sleep actions")
        .arg(
            Arg::new("listen")
                .long("listen")
                .help("host:port to bind (default 127.0.0.1:7070)"),
        )
        .arg(
            Arg::new("refresh")
                .long("refresh")
                .help("Snapshot refresh interval (default 10s)"),
        )
        .arg(Arg::new("local").long("local").action(ArgAction::SetTrue))
        .arg(Arg::new("check").long("check").action(ArgAction::SetTrue))
        .arg(Arg::new("open").long("open").action(ArgAction::SetTrue))
        .arg(
            Arg::new("no-open")
                .long("no-open")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("tailnet")
                .long("tailnet")
                .action(ArgAction::SetTrue),
        )
        .arg(Arg::new("tailnet-hostname").long("tailnet-hostname"))
        .arg(Arg::new("demo").long("demo").action(ArgAction::SetTrue))
}

/// Builds the Axum [`Router`] for the dashboard (public to crate tests).
pub(crate) fn build_router(
    demo: bool,
    version: String,
    daemon_paths: sw_client_cli_core::context::DaemonPaths,
) -> Router {
    let state = Arc::new(DashboardState {
        demo,
        version,
        daemon_paths,
    });
    Router::new()
        .route("/", get(index_handler))
        .route("/machines", get(machines_handler))
        .route("/setup", get(setup_handler))
        .route("/static/app.css", get(app_css_handler))
        .route("/static/app.js", get(fleet_js_handler))
        .route("/static/workbench.css", get(workbench_css_handler))
        .route("/static/machines.js", get(machines_js_handler))
        .route("/static/logs.js", get(logs_js_handler))
        .route("/healthz", get(health_handler))
        .route("/api/fleet", get(api_fleet_handler))
        .with_state(state)
}

fn emit_startup_line(
    out: &mut dyn Write,
    format: Format,
    bound_addr: std::net::SocketAddr,
    refresh_secs: u64,
    demo: bool,
) -> CliResult<()> {
    let start = json!({
        "url": format!("http://{bound_addr}/"),
        "listen": bound_addr.to_string(),
        "refresh": format!("{refresh_secs}s"),
        "demo": demo,
    });
    if format.is_structured() {
        encode(out, format, &start)?;
    } else {
        write_line(
            out,
            &format!(
                "sw dashboard listening on http://{bound_addr}/ (refresh {refresh_secs}s{})",
                if demo {
                    ", demo mode — read-only"
                } else {
                    ""
                }
            ),
        )?;
    }
    out.flush()
        .map_err(|e| CliError::new("SW_IO", e.to_string()))
}

fn spawn_cancel_watcher<'scope>(
    scope: &'scope std::thread::Scope<'scope, '_>,
    cancel: Arc<AtomicBool>,
    done: Arc<AtomicBool>,
    notify: Arc<tokio::sync::Notify>,
) {
    scope.spawn(move || {
        while !done.load(Ordering::Acquire) {
            if cancel.load(Ordering::Acquire) {
                notify.notify_waiters();
                break;
            }
            SystemClock.sleep_ms(50);
        }
    });
}

/// Dispatches `dashboard`.
pub(crate) fn dispatch(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let open = flag_bool(matches, "open");
    let no_open = flag_bool(matches, "no-open");
    if open && no_open {
        return Err(CliError::new(
            "SW_DASHBOARD_OPEN_CONFLICT",
            "--open and --no-open are mutually exclusive",
        ));
    }
    let demo = flag_bool(matches, "demo");
    let local = flag_bool(matches, "local");
    if demo && local {
        return Err(CliError::new(
            "SW_DASHBOARD_DEMO_CONFLICT",
            "--demo and --local are mutually exclusive",
        ));
    }
    let listen_addr = opt_str(matches, "listen").unwrap_or(DEFAULT_LISTEN);
    if !listen_addr.contains(':') {
        return Err(CliError::new(
            "SW_DASHBOARD_LISTEN_INVALID",
            "--listen must be host:port such as 127.0.0.1:7070",
        ));
    }
    let refresh_raw = opt_str(matches, "refresh").unwrap_or("10s");
    let refresh = parse_duration_str(refresh_raw).map_err(|_| {
        CliError::new(
            "SW_DASHBOARD_REFRESH_INVALID",
            "--refresh must be a positive duration such as 10s",
        )
    })?;
    let check_only = flag_bool(matches, "check");
    let version = sw_client_cli_core::version::current().version;
    let router = build_router(demo, version, ctx.daemon.clone());
    let cancel = Arc::clone(&ctx.cancel);
    let format = ctx.opts.format;
    let out = &mut *ctx.io.stdout;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| CliError::new("SW_DASHBOARD_INTERNAL", format!("tokio runtime: {e}")))?;

    let listener = rt.block_on(async {
        tokio::net::TcpListener::bind(listen_addr)
            .await
            .map_err(|e| {
                CliError::new(
                    "SW_DASHBOARD_LISTEN_FAILED",
                    format!("cannot listen on {listen_addr}: {e}"),
                )
            })
    })?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| CliError::new("SW_DASHBOARD_LISTEN_FAILED", e.to_string()))?;

    // Emit and flush the listening URL immediately BEFORE awaiting shutdown.
    emit_startup_line(out, format, local_addr, refresh.as_secs(), demo)?;
    if check_only {
        return Ok(());
    }

    let notify = Arc::new(tokio::sync::Notify::new());
    let done = Arc::new(AtomicBool::new(false));
    std::thread::scope(|scope| {
        spawn_cancel_watcher(scope, cancel, Arc::clone(&done), Arc::clone(&notify));
        let res = rt.block_on(async move {
            let mut tasks = tokio::task::JoinSet::new();
            tasks.spawn(async move {
                axum::serve(listener, router)
                    .await
                    .map_err(|e| CliError::new("SW_DASHBOARD_SERVE_FAILED", e.to_string()))
            });

            let result = tokio::select! {
                _ = tokio::signal::ctrl_c() => Ok(()),
                _ = notify.notified() => Ok(()),
                joined = tasks.join_next() => {
                    match joined {
                        Some(Ok(Ok(()))) | None => Ok(()),
                        Some(Ok(Err(e))) => Err(e),
                        Some(Err(e)) => Err(CliError::new(
                            "SW_DASHBOARD_SERVE_FAILED",
                            format!("server task failed: {e}"),
                        )),
                    }
                }
            };
            tasks.abort_all();
            result
        });
        done.store(true, Ordering::Release);
        res
    })
}

async fn index_handler() -> Html<String> {
    let layout = String::from_utf8_lossy(LAYOUT_HTML);
    let body = String::from_utf8_lossy(FLEET_HTML);
    Html(format!("{layout}\n{body}"))
}

async fn machines_handler() -> Html<&'static str> {
    Html(std::str::from_utf8(MACHINES_HTML).unwrap_or(""))
}

async fn setup_handler() -> Html<&'static str> {
    Html(std::str::from_utf8(SETUP_HTML).unwrap_or(""))
}

fn static_resp(content_type: &'static str, body: &'static [u8]) -> Response {
    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    resp
}

async fn app_css_handler() -> Response {
    static_resp("text/css; charset=utf-8", APP_CSS)
}

async fn fleet_js_handler() -> Response {
    static_resp("application/javascript; charset=utf-8", FLEET_JS)
}

async fn workbench_css_handler() -> Response {
    static_resp("text/css; charset=utf-8", WORKBENCH_CSS)
}

async fn machines_js_handler() -> Response {
    static_resp("application/javascript; charset=utf-8", MACHINES_JS)
}

async fn logs_js_handler() -> Response {
    static_resp("application/javascript; charset=utf-8", LOGS_JS)
}

async fn health_handler(State(state): State<Arc<DashboardState>>) -> Json<Value> {
    Json(json!({
        "status": "ok",
        "demo": state.demo,
        "version": state.version,
    }))
}

async fn api_fleet_handler(State(state): State<Arc<DashboardState>>) -> Json<Value> {
    if state.demo {
        return Json(json!({
            "source": "demo",
            "status": "ok",
            "version": state.version,
            "hosts": [],
            "machines": [],
        }));
    }
    let paths = state.daemon_paths.clone();
    match DaemonClient::open(&paths).and_then(|c| c.view("machines", None, Some(200), None)) {
        Ok(page) => {
            let parsed: Value = serde_json::from_str(&page.body).unwrap_or(Value::Null);
            Json(json!({ "source": "live", "status": "ok", "machines": parsed }))
        }
        Err(err) => Json(json!({
            "source": "live",
            "status": "unreachable",
            "error": err.to_string(),
        })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    struct SharedWriter(Arc<Mutex<Vec<u8>>>);

    impl Write for SharedWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("lock").extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn dashboard_flushes_listening_url_before_shutdown() {
        let shared = Arc::new(Mutex::new(Vec::new()));
        let mut writer = SharedWriter(Arc::clone(&shared));
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_trigger = Arc::clone(&cancel);
        let shared_check = Arc::clone(&shared);

        let notify = Arc::new(tokio::sync::Notify::new());
        let done = Arc::new(AtomicBool::new(false));
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("rt");
        let listener = rt.block_on(async {
            tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind")
        });
        let addr = listener.local_addr().expect("addr");
        emit_startup_line(&mut writer, Format::Json, addr, 10, true).expect("emit");

        std::thread::scope(|scope| {
            spawn_cancel_watcher(scope, cancel, Arc::clone(&done), Arc::clone(&notify));
            rt.block_on(async move {
                let router = build_router(
                    true,
                    "0.2.0-test".to_owned(),
                    sw_client_cli_core::context::DaemonPaths::from_env(),
                );
                let mut tasks = tokio::task::JoinSet::new();
                tasks.spawn(async move {
                    let _ = axum::serve(listener, router).await;
                });

                // Before shutdown, the listening URL must already be flushed to stdout.
                let captured =
                    String::from_utf8(shared_check.lock().expect("lock").clone()).expect("utf8");
                assert!(
                    captured.contains(&format!("http://{addr}/")),
                    "startup URL missing before shutdown: {captured}"
                );

                cancel_trigger.store(true, Ordering::Release);
                notify.notified().await;
                tasks.abort_all();
            });
            done.store(true, Ordering::Release);
        });
    }
}
