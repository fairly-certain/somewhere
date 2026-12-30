//! Views, the View cache and the event streams.
//!
//! A View page read from the daemon is cached by name and page; when the daemon is
//! unreachable the cached page is returned, marked cached with its age, as read-only
//! evidence. A page whose fold digest differs from the cached one replaces every cached
//! page of that View, since pages of two projection Generations do not mix.
//!
//! A subscription reads the View, then follows `/v1/events` after its cursor; an Operation
//! subscription follows that Operation's journal until its settled entry. A stream that
//! drops reconnects through the core's one retry owner and resumes after the last frame's
//! id. A resnapshot frame (fixtures decision 33) re-reads the View at the cursor it names,
//! or the Operation record, through the listener, and the stream continues from that
//! cursor. A stream silent for `liveness` is checked with a fresh request; it reconnects
//! only when that request fails.

use std::io::{BufRead, ErrorKind};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use sw_contract::View;

use crate::core::{
    Inner, StreamListener, StreamShared, StreamState, Subscription, ViewPage, decode,
};
use crate::error::{CoreError, Result};
use crate::http::{self, escape};
use crate::session::refusal;
use crate::sse;

pub const REGISTRY: &str = "registry";

/// How many times a whole-View read starts again because the log moved between pages.
const MAX_VIEW_READS: usize = 3;

/// Every row of a View along with cache provenance, allowing callers to gracefully degrade
/// to cached read-only evidence when `swd` is unreachable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewRows {
    pub rows: Vec<serde_json::Map<String, Value>>,
    pub cursor: Option<String>,
    pub fold: Option<String>,
    /// True when `swd` was unreachable and these rows came from the local View cache.
    pub cached: bool,
    /// Age in milliseconds of the oldest cached page used (0 when live).
    pub age_ms: u64,
    /// True when cached pagination stopped early because a continuation page was unavailable
    /// or belonged to a different cached projection.
    pub partial: bool,
}

/// What a subscription follows.
#[derive(Debug, Clone)]
pub enum Target {
    View(String),
    Operation(String),
}

enum End {
    /// The connection dropped or went silent with the daemon unreachable: reconnect.
    Dropped,
    /// The Operation settled, or the subscription was cancelled: stop.
    Done(String),
}

impl Inner {
    /// One View page, from the daemon or, when it is unreachable, from the cache.
    pub fn view(
        &self,
        name: &str,
        cursor: Option<&str>,
        rows: Option<u32>,
        bytes: Option<u32>,
    ) -> Result<ViewPage> {
        self.view_of(name, None, cursor, rows, bytes)
    }

    /// One page of a View that takes a subject, such as `readiness` for `vpn`: the contract's
    /// `subject` query argument. Its pages are cached apart from the View's other subjects.
    pub fn view_of(
        &self,
        name: &str,
        subject: Option<&str>,
        cursor: Option<&str>,
        rows: Option<u32>,
        bytes: Option<u32>,
    ) -> Result<ViewPage> {
        let arguments: Vec<(String, String)> = subject
            .map(|s| vec![("subject".to_string(), s.to_string())])
            .unwrap_or_default();
        self.view_with(name, &arguments, cursor, rows, bytes)
    }

    /// One page of a View that takes arguments, such as `qa-plan` with its `namespace`,
    /// `apps` and `branch`: each a query argument, sent in the order given. Its pages are
    /// cached apart from the View's other arguments. The paging arguments are the call's
    /// own, never an argument's.
    pub fn view_with(
        &self,
        name: &str,
        arguments: &[(String, String)],
        cursor: Option<&str>,
        rows: Option<u32>,
        bytes: Option<u32>,
    ) -> Result<ViewPage> {
        if name.is_empty() {
            return Err(CoreError::Invalid {
                detail: "a View has a name".into(),
            });
        }
        if let Some((key, _)) = arguments
            .iter()
            .find(|(k, _)| k.is_empty() || ["cursor", "rows", "bytes"].contains(&k.as_str()))
        {
            return Err(CoreError::Invalid {
                detail: format!("{key:?} is not a View argument"),
            });
        }
        let mut query = Vec::new();
        for (key, value) in arguments {
            query.push(format!("{}={}", escape(key), escape(value)));
        }
        if let Some(c) = cursor {
            query.push(format!("cursor={}", escape(c)));
        }
        if let Some(r) = rows {
            query.push(format!("rows={r}"));
        }
        if let Some(b) = bytes {
            query.push(format!("bytes={b}"));
        }
        let mut target = format!("/v1/views/{}", escape(name));
        if !query.is_empty() {
            target = format!("{target}?{}", query.join("&"));
        }
        let page_key = cursor.unwrap_or_default();
        let mut cache = if arguments.is_empty() {
            name.to_string()
        } else {
            let pairs: Vec<String> = arguments.iter().map(|(k, v)| format!("{k}={v}")).collect();
            format!("{name}?{}", pairs.join("&"))
        };
        if let Some(suffix) = self.view_cache_suffix(name, arguments) {
            cache.push_str(&suffix);
        }
        let extra_owned = self.view_headers(name, arguments);
        let extra_refs: Vec<(&str, &str)> =
            extra_owned.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let now = self.now();
        match self
            .session
            .json_with_headers("GET", &target, None, &extra_refs)
        {
            Ok((response, _)) => {
                self.answered();
                let page = page_of(
                    name,
                    String::from_utf8_lossy(&response.body).into_owned(),
                    false,
                    0,
                )?;
                let mut store = self.store();
                if page.fold.is_some()
                    && store.cached_fold(&cache)? != page.fold
                    && page_key.is_empty()
                {
                    store.forget_view(&cache)?;
                }
                store.cache_view(
                    &cache,
                    page_key,
                    page.cursor.as_deref(),
                    page.fold.as_deref(),
                    &page.body,
                    now,
                )?;
                Ok(page)
            }
            Err(e @ CoreError::Unreachable { .. }) => {
                self.retry.failed();
                let Some(cached) = self.store().cached_view(&cache, page_key)? else {
                    return Err(e);
                };
                let age = now.saturating_sub(cached.fetched_ms).max(0) as u64;
                tracing::info!(
                    view = name,
                    age_ms = age,
                    "swd unreachable; serving the cached View"
                );
                // A cached page this core cannot read is no page: the daemon is unreachable.
                page_of(name, cached.body, true, age).or(Err(e))
            }
            Err(e) => Err(e),
        }
    }

    /// Every row of a View from the daemon, page after page at one log position.
    ///
    /// Refuses cached pages with [`CoreError::Unreachable`] because callers such as
    /// registry schema negotiation require live authority state; use
    /// [`Inner::view_rows_or_cached`] when read-only offline cache fallback is desired.
    pub fn view_rows(&self, name: &str) -> Result<Vec<serde_json::Map<String, Value>>> {
        Ok(self.read_view_rows(name, false)?.rows)
    }

    /// Every row of a View, falling back to cached pages when `swd` is unreachable.
    ///
    /// When `swd` is unreachable and at least page 0 is cached, returns the cached rows
    /// with `cached = true` and `age_ms` set to the oldest cached page's age. If a
    /// continuation page is missing from the cache (or has a different cursor/fold), returns
    /// the consistent prefix with `partial = true` instead of failing.
    pub fn view_rows_or_cached(&self, name: &str) -> Result<ViewRows> {
        self.read_view_rows(name, true)
    }

    fn read_view_rows(&self, name: &str, allow_cached: bool) -> Result<ViewRows> {
        'read: for _ in 0..MAX_VIEW_READS {
            let mut rows = Vec::new();
            let mut cursor: Option<String> = None;
            let mut fold: Option<String> = None;
            let mut continuation: Option<String> = None;
            let mut cached = false;
            let mut age_ms = 0u64;
            loop {
                let page = match self.view(name, continuation.as_deref(), Some(1000), Some(1 << 20))
                {
                    Ok(page) => page,
                    Err(CoreError::Unreachable { .. }) if allow_cached && cached => {
                        return Ok(ViewRows {
                            rows,
                            cursor,
                            fold,
                            cached: true,
                            age_ms,
                            partial: true,
                        });
                    }
                    Err(e) => return Err(e),
                };
                if page.cached && !allow_cached {
                    return Err(CoreError::Unreachable {
                        socket: self.cfg.socket_path.clone(),
                        detail: format!("only a cached {name} View is available"),
                    });
                }
                if continuation.is_none() {
                    cursor = page.cursor.clone();
                    fold = page.fold.clone();
                    cached = page.cached;
                    age_ms = page.age_ms;
                } else if cached {
                    if !page.cached {
                        // Daemon became reachable mid-read; restart for a fresh live snapshot.
                        continue 'read;
                    }
                    if page.cursor != cursor || page.fold != fold {
                        return Ok(ViewRows {
                            rows,
                            cursor,
                            fold,
                            cached: true,
                            age_ms,
                            partial: true,
                        });
                    }
                    age_ms = age_ms.max(page.age_ms);
                } else if page.cached || page.cursor != cursor {
                    continue 'read;
                }
                let got = decode::<View>("View", page.body.as_bytes())?.rows;
                let empty = got.is_empty();
                rows.extend(got);
                match page.continuation {
                    Some(next) if !empty => continuation = Some(next),
                    _ => {
                        return Ok(ViewRows {
                            rows,
                            cursor,
                            fold,
                            cached,
                            age_ms,
                            partial: false,
                        });
                    }
                }
            }
        }
        Err(CoreError::Protocol {
            detail: format!("the {name} View moved under every read of its pages"),
        })
    }
}

/// Parsed whole View document combining cursor, fold, first-page metadata, and rows across pages.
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

/// Reads every page of a View at a single log cursor directly over `session`, without opening
/// or writing `client.sqlite`.
pub fn read_all_pages(
    session: &crate::session::Session,
    name: &str,
    args: &[(String, String)],
    extra_headers: &[(&str, &str)],
) -> Result<ViewDocument> {
    if name.is_empty() {
        return Err(CoreError::Invalid {
            detail: "a View has a name".into(),
        });
    }
    let mut base_args: Vec<(&str, &str)> =
        args.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    base_args.sort_unstable();
    if let Some((key, _)) = base_args
        .iter()
        .find(|(k, _)| k.is_empty() || matches!(*k, "cursor" | "rows" | "bytes"))
    {
        return Err(CoreError::Invalid {
            detail: format!("{key:?} is not a View argument"),
        });
    }

    for _ in 0..MAX_VIEW_READS {
        let mut rows = Vec::new();
        let mut cursor: Option<String> = None;
        let mut fold: Option<String> = None;
        let mut first_page = Value::Null;
        let mut continuation: Option<String> = None;
        let mut moved = false;

        loop {
            let mut query = Vec::new();
            for (key, value) in &base_args {
                if continuation.is_some() && matches!(*key, "max_age" | "wait" | "freshness") {
                    continue;
                }
                query.push(format!("{}={}", escape(key), escape(value)));
            }
            if let Some(c) = continuation.as_deref() {
                query.push(format!("cursor={}", escape(c)));
            }
            query.push("rows=1000".to_owned());
            query.push(format!("bytes={}", 1u32 << 20));
            let target = format!("/v1/views/{}?{}", escape(name), query.join("&"));
            let (response, _) = session.json_with_headers("GET", &target, None, extra_headers)?;
            let page = page_of(
                name,
                String::from_utf8_lossy(&response.body).into_owned(),
                false,
                0,
            )?;
            let parsed: Value =
                serde_json::from_str(&page.body).map_err(|e| CoreError::Protocol {
                    detail: format!("view {name}: {e}"),
                })?;

            if continuation.is_none() {
                cursor.clone_from(&page.cursor);
                fold.clone_from(&page.fold);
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
                cached: false,
            });
        }
    }
    Err(CoreError::Protocol {
        detail: format!("the {name} View moved under every read of its pages"),
    })
}

fn page_of(name: &str, body: String, cached: bool, age_ms: u64) -> Result<ViewPage> {
    let view: View = decode("View", body.as_bytes())?;
    Ok(ViewPage {
        name: if view.view.is_empty() {
            name.to_string()
        } else {
            view.view
        },
        cursor: Some(view.cursor.into()),
        fold: Some(view.fold.into()),
        continuation: view
            .omissions
            .continuation
            .map(String::from)
            .filter(|c| !c.is_empty()),
        cached,
        age_ms,
        body,
    })
}

/// Starts a subscription on its own thread.
pub fn spawn(
    inner: Arc<Inner>,
    target: Target,
    from: Option<String>,
    listener: Arc<dyn StreamListener>,
) -> Arc<Subscription> {
    let shared = Arc::new(StreamShared::default());
    *shared.cursor.lock().unwrap_or_else(|e| e.into_inner()) = from.clone();
    inner
        .streams
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(Arc::downgrade(&shared));
    let thread_shared = shared.clone();
    #[expect(
        clippy::disallowed_methods,
        reason = "debt(spawn): the View stream's thread, held by its handle"
    )]
    let thread = std::thread::Builder::new()
        .name("forge-stream".into())
        .spawn(move || {
            let reason = follow(&inner, &thread_shared, &target, from, listener.as_ref());
            listener.on_state(StreamState::Ended { reason });
        })
        .ok();
    Arc::new(Subscription {
        shared,
        thread: Mutex::new(thread),
    })
}

/// Waits through the retry owner, waking immediately when the subscription is cancelled.
fn wait(inner: &Inner, shared: &StreamShared, delay: Duration) {
    inner.retry.wait_cancelable(delay, shared);
}

fn reconnecting(inner: &Inner, shared: &StreamShared, listener: &dyn StreamListener) {
    let delay = inner.retry.failed();
    listener.on_state(StreamState::Reconnecting {
        delay_ms: delay.as_millis() as u64,
        attempt: inner.retry.attempt(),
    });
    wait(inner, shared, delay);
}

fn set_cursor(shared: &StreamShared, cursor: &Option<String>) {
    *shared.cursor.lock().unwrap_or_else(|e| e.into_inner()) = cursor.clone();
}

fn follow(
    inner: &Inner,
    shared: &StreamShared,
    target: &Target,
    from: Option<String>,
    listener: &dyn StreamListener,
) -> String {
    let mut cursor = from;
    if let (Target::View(name), None) = (target, &cursor) {
        // A View is read first, then followed after its cursor.
        loop {
            if shared.is_cancelled() {
                return "cancelled".into();
            }
            match inner.view(name, None, None, None) {
                Ok(page) if !page.cached => {
                    cursor = page.cursor.clone();
                    set_cursor(shared, &cursor);
                    listener.on_snapshot(page);
                    break;
                }
                Ok(page) => listener.on_snapshot(page),
                Err(CoreError::Unreachable { .. }) => {}
                Err(e) => return e.to_string(),
            }
            reconnecting(inner, shared, listener);
        }
    }
    // An Operation's stream is resumed only at its authority.
    let authority = match target {
        Target::Operation(_) => inner.session.daemon(inner.now()).ok().map(|d| d.id),
        Target::View(_) => None,
    };
    loop {
        if shared.is_cancelled() {
            return "cancelled".into();
        }
        let after = cursor.as_deref().map(escape);
        let path = match (target, &after) {
            (Target::View(name), Some(a)) => format!("/v1/events?view={}&after={a}", escape(name)),
            (Target::View(name), None) => format!("/v1/events?view={}", escape(name)),
            (Target::Operation(id), Some(a)) => {
                format!("/v1/operations/{}/events?after={a}", escape(id))
            }
            (Target::Operation(id), None) => format!("/v1/operations/{}/events", escape(id)),
        };
        let idle = Duration::from_millis(inner.cfg.liveness_ms.max(1));
        let extra_owned = inner.stream_headers(target);
        let extra_refs: Vec<(&str, &str)> =
            extra_owned.iter().map(|(k, v)| (*k, v.as_str())).collect();
        match inner.session.stream_with_headers(&path, &extra_refs, idle) {
            Ok(mut s) if s.status == 200 => {
                *shared.interrupt.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(s.interrupt.clone());
                if shared.is_cancelled() {
                    return "cancelled".into();
                }
                inner.answered();
                listener.on_state(StreamState::Connected {
                    after: cursor.clone(),
                });
                let end = frames(
                    inner,
                    shared,
                    target,
                    &mut cursor,
                    s.body.as_mut(),
                    listener,
                );
                *shared.interrupt.lock().unwrap_or_else(|e| e.into_inner()) = None;
                if let End::Done(reason) = end {
                    return reason;
                }
            }
            Ok(mut s) => {
                let mut body = Vec::new();
                let _ = std::io::Read::read_to_end(
                    &mut std::io::Read::take(&mut s.body, 1 << 16),
                    &mut body,
                );
                let response = http::Response {
                    status: s.status,
                    headers: s.headers,
                    body,
                };
                let refused = refusal(&response);
                if s.status < 500 {
                    return refused.to_string();
                }
                tracing::warn!(error = %refused, "the event stream was refused; retrying");
            }
            Err(e) => tracing::debug!(error = %e, "the event stream did not connect"),
        }
        if shared.is_cancelled() {
            return "cancelled".into();
        }
        reconnecting(inner, shared, listener);
        if let Some(authority) = &authority
            && let Ok(now) = inner.session.negotiate(inner.now())
            && &now.id != authority
        {
            return format!(
                "reconciliation_required: the Operation belongs to {authority}, and {} answers on the socket",
                now.id
            );
        }
    }
}

fn frames(
    inner: &Inner,
    shared: &StreamShared,
    target: &Target,
    cursor: &mut Option<String>,
    body: &mut dyn BufRead,
    listener: &dyn StreamListener,
) -> End {
    let mut parser = sse::Parser::default();
    let mut line = Vec::new();
    loop {
        if shared.is_cancelled() {
            return End::Done("cancelled".into());
        }
        match body.read_until(b'\n', &mut line) {
            Ok(0) => return End::Dropped,
            Ok(_) if !line.ends_with(b"\n") => continue,
            Ok(_) => {
                let text = String::from_utf8_lossy(&line[..line.len() - 1]).into_owned();
                line.clear();
                let Some(frame) = parser.line(&text) else {
                    continue;
                };
                inner.retry.succeeded();
                if frame.event == "resnapshot" {
                    let data: Value = serde_json::from_str(&frame.data).unwrap_or(Value::Null);
                    let at = data
                        .get("cursor")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    match target {
                        Target::View(name) => {
                            let view = data.get("view").and_then(Value::as_str).unwrap_or(name);
                            match inner.view(view, at.as_deref(), None, None) {
                                Ok(page) if !page.cached => listener.on_snapshot(page),
                                _ => return End::Dropped,
                            }
                        }
                        Target::Operation(id) => match inner.operation(id) {
                            Ok(op) => {
                                let done = op.terminal;
                                listener.on_operation(op);
                                if done {
                                    return End::Done("settled".into());
                                }
                            }
                            Err(_) => return End::Dropped,
                        },
                    }
                    if at.is_some() {
                        *cursor = at;
                    }
                    set_cursor(shared, cursor);
                    continue;
                }
                if frame.id.is_some() {
                    cursor.clone_from(&frame.id);
                    set_cursor(shared, cursor);
                }
                let settled = matches!(target, Target::Operation(_)) && frame.event == "settled";
                listener.on_frame(frame);
                if settled {
                    if let Target::Operation(id) = target
                        && let Ok(op) = inner.operation(id)
                    {
                        listener.on_operation(op);
                    }
                    return End::Done("settled".into());
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                // A silent stream: a fresh request says whether the daemon is still there.
                if inner.session.negotiate(inner.now()).is_err() {
                    return End::Dropped;
                }
            }
            Err(_) => return End::Dropped,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{OperationRecord, default_config};
    use crate::runtime::{HostClock, SystemClock};
    use crate::session::RetryPolicy;
    use crate::sse::Frame;
    use std::sync::Condvar;
    use std::sync::atomic::{AtomicI64, Ordering};

    struct FixedClock(AtomicI64);

    impl HostClock for FixedClock {
        fn now_ms(&self) -> i64 {
            self.0.load(Ordering::SeqCst)
        }

        fn sleep_ms(&self, ms: u64) {
            self.0.fetch_add(ms as i64, Ordering::SeqCst);
        }
    }

    struct ReconnectSignal {
        reconnecting: Mutex<bool>,
        cv: Condvar,
    }

    impl ReconnectSignal {
        fn new() -> Self {
            Self {
                reconnecting: Mutex::new(false),
                cv: Condvar::new(),
            }
        }

        fn wait_reconnecting(&self) {
            let guard = self.reconnecting.lock().unwrap();
            let (guard, timeout) = self
                .cv
                .wait_timeout_while(guard, Duration::from_secs(5), |seen| !*seen)
                .unwrap();
            assert!(!timeout.timed_out(), "timed out waiting for Reconnecting");
            assert!(*guard);
        }
    }

    impl StreamListener for ReconnectSignal {
        fn on_frame(&self, _frame: Frame) {}
        fn on_snapshot(&self, _page: ViewPage) {}
        fn on_operation(&self, _operation: OperationRecord) {}
        fn on_state(&self, state: StreamState) {
            if matches!(state, StreamState::Reconnecting { .. }) {
                *self.reconnecting.lock().unwrap() = true;
                self.cv.notify_all();
            }
        }
    }

    #[test]
    fn stream_shared_cancel_wakes_wait_timeout_immediately() {
        let shared = Arc::new(StreamShared::default());
        let entered = Arc::new((Mutex::new(false), Condvar::new()));

        let s = shared.clone();
        let e = entered.clone();
        let worker = std::thread::spawn(move || {
            {
                let mut started = e.0.lock().unwrap();
                *started = true;
                e.1.notify_all();
            }
            s.wait_timeout(Duration::from_secs(10))
        });

        {
            let guard = entered.0.lock().unwrap();
            let _ = entered
                .1
                .wait_timeout_while(guard, Duration::from_secs(2), |started| !*started)
                .unwrap();
        }

        let start = SystemClock.now_ms();
        shared.cancel();
        let cancelled = worker.join().unwrap();
        let elapsed_ms = SystemClock.now_ms().saturating_sub(start);

        assert!(cancelled);
        assert!(
            elapsed_ms < 200,
            "StreamShared::cancel took {elapsed_ms}ms to wake waiter (expected <200ms)"
        );
    }

    #[test]
    fn subscription_cancel_wakes_reconnecting_thread_without_polling_stall() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = default_config(
            dir.path().join("missing-swd.sock").display().to_string(),
            dir.path().join("store.sqlite").display().to_string(),
            "cancel-test".into(),
        );
        cfg.retry = RetryPolicy {
            base_ms: 5_000,
            cap_ms: 5_000,
            stable_ms: 30_000,
        };
        let core = crate::Core::new(cfg).unwrap();
        let listener = Arc::new(ReconnectSignal::new());
        let sub = core.subscribe("machines".into(), None, listener.clone());

        listener.wait_reconnecting();

        let start = SystemClock.now_ms();
        sub.cancel();
        let elapsed_ms = SystemClock.now_ms().saturating_sub(start);

        assert!(!sub.is_active());
        assert!(
            elapsed_ms < 200,
            "Subscription::cancel stalled {elapsed_ms}ms during 5000ms backoff (expected <200ms)"
        );
    }

    fn view_json(
        name: &str,
        cursor: &str,
        fold: &str,
        rows: Value,
        continuation: Option<&str>,
    ) -> String {
        let mut omissions = serde_json::json!({
            "rows": if continuation.is_some() { 1 } else { 0 },
        });
        if let Some(next) = continuation {
            omissions["continuation"] = Value::String(next.to_string());
        }
        serde_json::json!({
            "contract_version": crate::session::CONTRACT_VERSION,
            "view": name,
            "cursor": cursor,
            "fold": fold,
            "arguments": {},
            "budget": { "bytes": 16384 },
            "contradictions": [],
            "coverage": [],
            "rows": rows,
            "omissions": omissions,
        })
        .to_string()
    }

    #[test]
    fn view_rows_or_cached_degrades_gracefully_while_view_rows_requires_live() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = default_config(
            dir.path().join("missing-swd.sock").display().to_string(),
            dir.path().join("store.sqlite").display().to_string(),
            "cache-test".into(),
        );
        let clock = Arc::new(FixedClock(AtomicI64::new(10_500)));
        let inner = Inner::open(cfg, clock).unwrap();

        let cursor = "dmn_00000000000000000000000001:1:12";
        let fold = "sha256:0000000000000000000000000000000000000000000000000000000000000001";
        let body = view_json(
            "machines",
            cursor,
            fold,
            serde_json::json!([{"machine": "firecracker/dev-1"}]),
            None,
        );
        inner
            .store()
            .cache_view("machines", "", Some(cursor), Some(fold), &body, 10_000)
            .unwrap();

        // Strict view_rows refuses cached-only views for callers requiring live authority state.
        let strict = inner.view_rows("machines");
        assert!(matches!(strict, Err(CoreError::Unreachable { .. })));

        // Cached-aware helper degrades gracefully and surfaces cache provenance.
        let degraded = inner.view_rows_or_cached("machines").unwrap();
        assert!(degraded.cached);
        assert!(!degraded.partial);
        assert_eq!(degraded.age_ms, 500);
        assert_eq!(degraded.cursor.as_deref(), Some(cursor));
        assert_eq!(degraded.fold.as_deref(), Some(fold));
        assert_eq!(degraded.rows.len(), 1);
        assert_eq!(
            degraded.rows[0].get("machine").and_then(Value::as_str),
            Some("firecracker/dev-1")
        );

        // When a continuation page is absent from cache, return consistent prefix with partial = true.
        let paged_body = view_json(
            "decisions",
            cursor,
            fold,
            serde_json::json!([{"decision": "dec_1"}]),
            Some("page-2"),
        );
        inner
            .store()
            .cache_view(
                "decisions",
                "",
                Some(cursor),
                Some(fold),
                &paged_body,
                9_000,
            )
            .unwrap();
        let partial = inner.view_rows_or_cached("decisions").unwrap();
        assert!(partial.cached);
        assert!(partial.partial);
        assert_eq!(partial.age_ms, 1_500);
        assert_eq!(partial.rows.len(), 1);
    }
}
