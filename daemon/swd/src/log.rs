//! `swd.log` (rust-r2.md, "forged"): levelled and timestamped through
//! `tracing-subscriber`, readable by the user alone, capped at 8 MiB and kept once as
//! `swd.log.1`, alongside a pre-redacted in-memory flight recorder and process panic hook
//! (Phase 1 observability).

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use jiff::Timestamp;
use sw_compute::{Clock, SystemClock};
use sw_kernel::{FlightEvent, FlightRecorder, OperationId, redact_sensitive};
use tracing::field::{Field, Visit};
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::{Context, SubscriberExt as _};
use tracing_subscriber::util::SubscriberInitExt as _;

use crate::SwdError;

/// The size at which the log is kept once and started again.
pub const CAP: u64 = 8 << 20;

/// Fallback crash report filename written beside `swd.log` by the process panic hook.
pub const PANIC_LOG: &str = "swd.panic.log";

static FLIGHT_RECORDER: OnceLock<Arc<FlightRecorder>> = OnceLock::new();

/// Process-wide pre-redacted flight recorder ring shared between the tracing layer, the
/// kernel's failure-evidence capture, and the panic hook.
pub fn flight_recorder() -> Arc<FlightRecorder> {
    FLIGHT_RECORDER
        .get_or_init(|| Arc::new(FlightRecorder::default()))
        .clone()
}

/// Path to the panic crash log beside `swd.log`.
pub fn panic_log_path(state_dir: &Path) -> PathBuf {
    state_dir.join(PANIC_LOG)
}

/// The log file, rotated once past its cap.
#[derive(Debug)]
pub struct LogFile {
    path: PathBuf,
    cap: u64,
    state: Mutex<(File, u64)>,
}

fn open(path: &Path) -> std::io::Result<(File, u64)> {
    #[expect(
        clippy::disallowed_methods,
        reason = "debt(files): forged's own log file, appended"
    )]
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)?;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    let size = file.metadata()?.len();
    Ok((file, size))
}

impl LogFile {
    pub fn open(path: &Path, cap: u64) -> Result<LogFile, SwdError> {
        let state = open(path).map_err(|e| SwdError::Log(format!("{}: {e}", path.display())))?;
        Ok(LogFile {
            path: path.to_path_buf(),
            cap,
            state: Mutex::new(state),
        })
    }

    fn write_line(&self, bytes: &[u8]) -> std::io::Result<()> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.1 + bytes.len() as u64 > self.cap {
            let kept = PathBuf::from(format!("{}.1", self.path.display()));
            #[expect(clippy::disallowed_methods, reason = "debt(files): the log's rotation")]
            std::fs::rename(&self.path, kept)?;
            *state = open(&self.path)?;
        }
        state.0.write_all(bytes)?;
        state.1 += bytes.len() as u64;
        Ok(())
    }
}

/// One write to the log.
#[derive(Debug)]
pub struct LogWriter<'a> {
    file: &'a LogFile,
}

impl Write for LogWriter<'_> {
    /// A line the file cannot take, on a full volume for one, goes to standard error, which
    /// the service manager keeps, rather than nowhere (F51).
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.file.write_line(buf).is_err() {
            let mut stderr = std::io::stderr().lock();
            let _ = stderr.write_all(b"swd.log could not be written: ");
            let _ = stderr.write_all(buf);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for LogFile {
    type Writer = LogWriter<'a>;

    fn make_writer(&'a self) -> Self::Writer {
        LogWriter { file: self }
    }
}

/// Tracing layer capturing `forge_*` / `forged` events into a pre-redacted [`FlightRecorder`].
#[derive(Debug, Clone)]
pub struct FlightLayer {
    recorder: Arc<FlightRecorder>,
    clock: Arc<dyn Clock>,
}

impl FlightLayer {
    pub fn new(recorder: Arc<FlightRecorder>) -> Self {
        Self::with_clock(recorder, Arc::new(SystemClock))
    }

    pub fn with_clock(recorder: Arc<FlightRecorder>, clock: Arc<dyn Clock>) -> Self {
        Self { recorder, clock }
    }
}

#[derive(Default)]
struct FieldCapture {
    operation: Option<OperationId>,
    message: String,
    fields: Vec<String>,
}

impl Visit for FieldCapture {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let formatted = format!("{value:?}");
        self.record_value(field.name(), &formatted);
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.record_value(field.name(), value);
    }
}

impl FieldCapture {
    fn record_value(&mut self, name: &str, value: &str) {
        if name == "message" {
            self.message = value.to_owned();
            return;
        }
        if matches!(name, "operation_id" | "operation" | "op")
            && self.operation.is_none()
            && let Ok(parsed) = value.trim_matches('"').parse::<OperationId>()
        {
            self.operation = Some(parsed);
        }
        self.fields.push(format!("{name}={value}"));
    }

    fn into_message(self) -> (Option<OperationId>, String) {
        let text = if self.fields.is_empty() {
            self.message
        } else if self.message.is_empty() {
            self.fields.join(" ")
        } else {
            format!("{} ({})", self.message, self.fields.join(" "))
        };
        (self.operation, text)
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for FlightLayer {
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        let meta = event.metadata();
        let target = meta.target();
        if !(target.starts_with("sw_") || target.starts_with("swd")) {
            return;
        }
        let mut capture = FieldCapture::default();
        event.record(&mut capture);
        let (operation, message) = capture.into_message();
        let at = Some(self.clock.now());
        self.recorder.record(FlightEvent {
            at,
            level: meta.level().to_string(),
            target: target.to_owned(),
            operation,
            message,
        });
    }
}

/// Formats a crash report containing timestamp, thread name, active Operation ID, redacted
/// panic message/location, and recent redacted flight-recorder events.
pub fn format_panic_report(
    at: Timestamp,
    thread: &str,
    active_operation: Option<OperationId>,
    message: &str,
    location: Option<&str>,
    events: &[FlightEvent],
) -> String {
    let mut out = String::new();
    let op_str = active_operation
        .map(|o| o.to_string())
        .unwrap_or_else(|| "none".into());
    let loc_str = location.unwrap_or("unknown");
    let redacted_msg = redact_sensitive(message);
    out.push_str(&format!(
        "=== forged panic at {at} ===\nthread: {thread}\nactive_operation: {op_str}\nlocation: {loc_str}\nmessage: {redacted_msg}\nflight_recorder_events: {}\n",
        events.len()
    ));
    for ev in events {
        let ts = ev.at.map(|t| t.to_string()).unwrap_or_else(|| "-".into());
        let ev_op = ev
            .operation
            .map(|o| o.to_string())
            .unwrap_or_else(|| "-".into());
        out.push_str(&format!(
            "  [{ts}] {} {} op={ev_op}: {}\n",
            ev.level,
            ev.target,
            redact_sensitive(&ev.message)
        ));
    }
    out
}

/// Writes `report` to `path` with mode `0600` (creating/appending), falling back to stderr
/// if writing to disk fails.
pub fn write_panic_report(path: &Path, report: &str) -> std::io::Result<()> {
    let result = (|| -> std::io::Result<()> {
        let (mut file, _) = open(path)?;
        file.write_all(report.as_bytes())?;
        file.flush()
    })();
    if let Err(err) = result {
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(
            stderr,
            "forged panic log ({}) could not be written ({err}):\n{report}",
            path.display()
        );
        return Err(err);
    }
    Ok(())
}

/// Installs the process panic hook writing timestamp, thread, active Operation ID, redacted
/// panic message, and redacted flight-recorder ring to `<state_dir>/swd.panic.log`
/// (falling back to stderr).
pub fn install_panic_hook(state_dir: &Path, recorder: Arc<FlightRecorder>) {
    install_panic_hook_with_clock(state_dir, recorder, Arc::new(SystemClock));
}

/// [`install_panic_hook`] using an explicit [`Clock`].
pub fn install_panic_hook_with_clock(
    state_dir: &Path,
    recorder: Arc<FlightRecorder>,
    clock: Arc<dyn Clock>,
) {
    let path = panic_log_path(state_dir);
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let at = clock.now();
        let thread = std::thread::current()
            .name()
            .unwrap_or("unnamed")
            .to_owned();
        let location = info
            .location()
            .map(|loc| format!("{}:{}:{}", loc.file(), loc.line(), loc.column()));
        let message = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_owned()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "non-string panic payload".to_owned()
        };
        let active_op = recorder.active_operation();
        let events = recorder.recent(sw_kernel::MAX_FLIGHT_EVIDENCE_BYTES);
        let report = format_panic_report(
            at,
            &thread,
            active_op,
            &message,
            location.as_deref(),
            &events,
        );
        let _ = write_panic_report(&path, &report);
        previous(info);
    }));
}

/// Installs the subscriber writing to `swd.log` in `state_dir`, at info and above, and
/// every error to standard error too: the log sits beside the store, so a failure of the
/// store's volume is one the log may not be able to keep (F51). Also attaches the pre-redacted
/// flight-recorder layer and installs the process panic hook.
pub fn install(state_dir: &Path) -> Result<PathBuf, SwdError> {
    use tracing_subscriber::Layer as _;
    use tracing_subscriber::filter::LevelFilter;
    use tracing_subscriber::fmt::writer::MakeWriterExt as _;
    let path = state_dir.join("swd.log");
    let file = LogFile::open(&path, CAP)?;
    let recorder = flight_recorder();
    install_panic_hook(state_dir, recorder.clone());
    let fmt_layer = tracing_subscriber::fmt::layer()
        .with_writer(file.and(std::io::stderr.with_max_level(tracing::Level::ERROR)))
        .with_ansi(false)
        .with_filter(LevelFilter::INFO);
    let flight_layer = FlightLayer::new(recorder).with_filter(LevelFilter::DEBUG);
    tracing_subscriber::registry()
        .with(fmt_layer)
        .with(flight_layer)
        .try_init()
        .map_err(|e| SwdError::Log(e.to_string()))?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_log_is_private_and_kept_once_past_its_cap() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("swd.log");
        let log = LogFile::open(&path, 32).unwrap();
        let mut writer = log.make_writer();
        writer.write_all(b"first line of twenty bytes\n").unwrap();
        writer.write_all(b"second line rotates it\n").unwrap();
        let kept = std::fs::read_to_string(dir.path().join("swd.log.1")).unwrap();
        assert!(kept.starts_with("first"));
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .starts_with("second")
        );
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn flight_layer_captures_forge_events_with_pre_write_redaction() {
        let recorder = Arc::new(FlightRecorder::new(32, 16 * 1024));
        let subscriber = tracing_subscriber::registry().with(FlightLayer::new(recorder.clone()));
        let op: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S0".parse().unwrap();
        let bearer_val = ["super-secret", "jwt"].join("-");
        let pat_val = ["glpat", "123456"].join("-");
        let msg =
            format!("request failed Authorization: Bearer {bearer_val} Private-Token: {pat_val}");
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(target: "sw_test", operation_id = %op, "{msg}");
        });
        let snap = recorder.recent(8 * 1024);
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].operation, Some(op));
        assert!(snap[0].message.contains("[REDACTED]"));
        assert!(!snap[0].message.contains(&bearer_val));
        assert!(!snap[0].message.contains(&pat_val));
    }

    #[test]
    fn panic_report_includes_context_and_redacts_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let path = panic_log_path(dir.path());
        let recorder = Arc::new(FlightRecorder::new(16, 8 * 1024));
        let op: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S0".parse().unwrap();
        let api_val = ["sk", "secret-value-999"].join("-");
        let bearer_val = ["leaked", "token"].join("-");
        recorder.set_active_operation(Some(op));
        recorder.record(FlightEvent {
            at: Some(Timestamp::UNIX_EPOCH),
            level: "WARN".into(),
            target: "sw_kernel".into(),
            operation: Some(op),
            message: format!("X-Api-Key: {api_val}"),
        });
        let panic_msg = format!("boom with Authorization: Bearer {bearer_val}");
        let report = format_panic_report(
            Timestamp::UNIX_EPOCH,
            "forge-driver",
            recorder.active_operation(),
            &panic_msg,
            Some("core/kernel/src/kernel.rs:42:5"),
            &recorder.recent(4096),
        );
        write_panic_report(&path, &report).unwrap();
        let on_disk = std::fs::read_to_string(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert!(on_disk.contains("thread: forge-driver"));
        assert!(on_disk.contains(&op.to_string()));
        assert!(on_disk.contains("[REDACTED]"));
        assert!(!on_disk.contains(&bearer_val));
        assert!(!on_disk.contains(&api_val));
    }
}
