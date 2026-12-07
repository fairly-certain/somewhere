//! The raw output channel (rust-r2.md, "forge-transport"): `GET /v1/output/{machine}` streams
//! a machine's stack and build logs as newline-delimited `OutputFrame`s, never as event
//! frames and never as View rows.
//!
//! - The stream is pulled by its connection: the next batch is read only once the
//!   connection has taken the last, so a slow client is never read ahead of and nothing
//!   waits in a buffer to be dropped. A client reads again from the cursor frame that
//!   follows each batch. The `behind` frame is left to a relay, whose owner's stream can
//!   fall behind (R2 commit 18).
//! - A follow reads a batch every poll interval; a read without follow ends after its first
//!   cursor frame. A read that fails, or takes longer than its bound, ends the stream with
//!   an error frame.
//! - At most [`StreamConfig::output_streams`] streams run at once; another is refused as an
//!   empty bucket (429), never queued behind them.
//! - The filter and `since` apply here, and a line that starts with a date and time carries
//!   it as its timestamp.

use std::collections::{BTreeMap, VecDeque};
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use jiff::Timestamp;
use serde_json::{Map, Value};
use sw_contract as wire;
use sw_core::{Daemon, OutputBatch, OutputCursor, OutputRequest, OutputSource};
use sw_kernel::{Code, Reason, Refusal};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::errors;
use crate::routes::StreamOutputQuery;
use crate::stream::StreamConfig;

const QUERY: Reason = Reason::new("SW_REQUEST_QUERY");

/// The components a read names when it names none.
const DEFAULT_COMPONENTS: &[&str] = &["api", "web"];

/// A raw output request as its query states it, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Query {
    pub(crate) request: OutputRequest,
    filter: Option<String>,
    since: Option<Timestamp>,
    follow: bool,
}

fn bad(message: impl Into<String>) -> Refusal {
    Refusal::new(Code::Failed, QUERY, message)
}

impl Query {
    pub(crate) fn of(query: &StreamOutputQuery) -> Result<Self, Refusal> {
        let components: Vec<String> = match query.components.as_deref() {
            None | Some("") => DEFAULT_COMPONENTS.iter().map(|c| (*c).to_owned()).collect(),
            Some(text) => text.split(',').map(str::to_owned).collect(),
        };
        if components.len() > 12 {
            return Err(bad("components names 1 to 12 logs"));
        }
        if let Some(name) = components.iter().find(|c| !component_name(c)) {
            return Err(bad(format!(
                "{name:?} is not a log name: letters, digits, '.', '_' and '-', such as api or build-web"
            )));
        }
        let cursors = match query.cursor.as_deref() {
            None | Some("") => BTreeMap::new(),
            Some(text) if text.len() > 4096 => return Err(bad("cursor is at most 4096 bytes")),
            Some(text) => {
                let wire: BTreeMap<String, wire::OutputCursor> = serde_json::from_str(text)
                    .map_err(|e| {
                        bad(format!(
                            "cursor is a JSON object of cursors by component: {e}"
                        ))
                    })?;
                wire.into_iter()
                    .map(|(name, c)| {
                        let offset = u64::try_from(c.offset).map_err(|_| {
                            bad(format!("the cursor of {name} has a negative offset"))
                        })?;
                        Ok((name, OutputCursor { id: c.id, offset }))
                    })
                    .collect::<Result<_, Refusal>>()?
            }
        };
        let filter = query.filter.as_deref().filter(|f| !f.is_empty());
        if filter.is_some_and(|f| f.len() > 512) {
            return Err(bad("filter is at most 512 bytes"));
        }
        Ok(Self {
            request: OutputRequest {
                components,
                cursors,
            },
            filter: filter.map(str::to_lowercase),
            since: query.since,
            follow: query.follow.unwrap_or(false),
        })
    }
}

/// A log name: a service log such as `api`, or `build-<name>`.
fn component_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && !name.starts_with('.')
}

/// The time a log line starts with, when it starts with a full date and time such as
/// `2026-09-03T01:54:12.304Z` or `2026-09-03 01:54:12,304`, optionally in a bracket. A line
/// with no zone is read as UTC, the guests' clock zone. A time of day alone is no timestamp,
/// since its date is unknown.
pub fn leading_timestamp(message: &str) -> Option<Timestamp> {
    let text = message.strip_prefix('[').unwrap_or(message).as_bytes();
    let digits = |range: std::ops::Range<usize>| {
        text.get(range)
            .is_some_and(|s| s.iter().all(u8::is_ascii_digit))
    };
    let at = |i: usize| text.get(i).copied();
    if !(digits(0..4)
        && at(4) == Some(b'-')
        && digits(5..7)
        && at(7) == Some(b'-')
        && digits(8..10)
        && matches!(at(10), Some(b'T' | b' '))
        && digits(11..13)
        && at(13) == Some(b':')
        && digits(14..16)
        && at(16) == Some(b':')
        && digits(17..19))
    {
        return None;
    }
    let mut normal = String::with_capacity(40);
    normal.push_str(std::str::from_utf8(text.get(0..10)?).ok()?);
    normal.push('T');
    normal.push_str(std::str::from_utf8(text.get(11..19)?).ok()?);
    let mut i = 19;
    if matches!(at(i), Some(b'.' | b',')) {
        let start = i + 1;
        let mut end = start;
        while end < start + 9 && at(end).is_some_and(|b| b.is_ascii_digit()) {
            end += 1;
        }
        if end > start {
            normal.push('.');
            normal.push_str(std::str::from_utf8(text.get(start..end)?).ok()?);
            i = end;
        }
    }
    if at(i) == Some(b' ') && matches!(at(i + 1), Some(b'Z' | b'+' | b'-')) {
        i += 1;
    }
    match at(i) {
        Some(b'Z') => normal.push('Z'),
        Some(sign @ (b'+' | b'-')) if digits(i + 1..i + 3) => {
            normal.push(char::from(sign));
            normal.push_str(std::str::from_utf8(text.get(i + 1..i + 3)?).ok()?);
            normal.push(':');
            let minutes = if at(i + 3) == Some(b':') {
                i + 4
            } else {
                i + 3
            };
            if !digits(minutes..minutes + 2) {
                return None;
            }
            normal.push_str(std::str::from_utf8(text.get(minutes..minutes + 2)?).ok()?);
        }
        _ => normal.push('Z'),
    }
    normal.parse().ok()
}

/// Leaves out lines timestamped before `since` and the untimestamped lines that follow one,
/// per component; lines before any timestamp are kept.
#[derive(Debug, Default)]
struct Since {
    since: Option<Timestamp>,
    dropping: BTreeMap<String, bool>,
}

impl Since {
    fn keep(&mut self, component: &str, at: Option<Timestamp>) -> bool {
        let Some(since) = self.since else {
            return true;
        };
        if let Some(at) = at {
            self.dropping.insert(component.to_owned(), at < since);
        }
        !self.dropping.get(component).copied().unwrap_or(false)
    }
}

fn wire_cursors(cursors: &BTreeMap<String, OutputCursor>) -> Map<String, Value> {
    cursors
        .iter()
        .map(|(name, c)| {
            (
                name.clone(),
                serde_json::json!({"id": c.id, "offset": c.offset}),
            )
        })
        .collect()
}

/// One frame as a line of the body.
fn line(frame: &Value) -> Bytes {
    let mut text = serde_json::to_vec(frame).unwrap_or_default();
    text.push(b'\n');
    Bytes::from(text)
}

/// The frames of one batch: its lines that pass the filter and `since`, then its cursor frame.
fn batch_frames(
    batch: &OutputBatch,
    filter: Option<&str>,
    since: &mut Since,
    owner: &str,
) -> Vec<Bytes> {
    let mut frames = Vec::with_capacity(batch.lines.len() + 1);
    for l in &batch.lines {
        if filter.is_some_and(|f| !l.message.to_lowercase().contains(f)) {
            continue;
        }
        let at = leading_timestamp(&l.message);
        if !since.keep(&l.component, at) {
            continue;
        }
        let mut frame = Map::new();
        frame.insert("kind".into(), Value::from("line"));
        frame.insert("component".into(), Value::from(l.component.clone()));
        frame.insert("message".into(), Value::from(l.message.clone()));
        if let Some(at) = at {
            frame.insert("timestamp".into(), Value::from(at.to_string()));
        }
        frames.push(line(&Value::Object(frame)));
    }
    frames.push(cursor_frame(&batch.cursors, owner));
    frames
}

fn cursor_frame(cursors: &BTreeMap<String, OutputCursor>, owner: &str) -> Bytes {
    let mut frame = Map::new();
    frame.insert("kind".into(), Value::from("cursor"));
    frame.insert("cursors".into(), Value::Object(wire_cursors(cursors)));
    frame.insert("owner".into(), Value::from(owner));
    line(&Value::Object(frame))
}

fn error_frame(refusal: &Refusal) -> Bytes {
    let detail = errors::error_response(refusal, Map::new())
        .ok()
        .and_then(|r| serde_json::to_value(r.error).ok())
        .unwrap_or(Value::Null);
    line(&serde_json::json!({"kind": "error", "error": detail}))
}

/// Active follow poll interval while non-empty log batches are arriving.
const ACTIVE_POLL: Duration = Duration::from_millis(150);

/// Computes the next follow poll interval: resets to `ACTIVE_POLL` (capped by `max`) when a
/// batch delivered new lines, and doubles smoothly up to `max` when idle.
fn next_poll_delay(current: Duration, max: Duration, had_lines: bool) -> Duration {
    let floor = ACTIVE_POLL.min(max);
    if had_lines {
        floor
    } else {
        current.max(floor).saturating_mul(2).min(max)
    }
}

/// One stream: the source, where it has read to, and the frames ready for its connection.
struct Reading {
    source: OutputSource,
    daemon: Daemon,
    changes: tokio::sync::watch::Receiver<Option<sw_kernel::Cursor>>,
    query: Query,
    since: Since,
    config: StreamConfig,
    poll_delay: Duration,
    ready: VecDeque<Bytes>,
    read: bool,
    done: bool,
    _slot: OwnedSemaphorePermit,
}

impl Reading {
    async fn next(&mut self) -> Option<Bytes> {
        loop {
            if let Some(frame) = self.ready.pop_front() {
                return Some(frame);
            }
            if self.done || self.daemon.feed().is_closed() {
                return None;
            }
            if self.read {
                if !self.query.follow {
                    return None;
                }
                let closed = async { while self.changes.changed().await.is_ok() {} };
                if tokio::time::timeout(self.poll_delay, closed).await.is_ok() {
                    return None;
                }
            }
            self.read = true;
            let read = tokio::time::timeout(
                self.config.output_read,
                self.source.read(&self.query.request),
            )
            .await;
            match read {
                Ok(Ok(batch)) => {
                    let had_lines = !batch.lines.is_empty();
                    self.poll_delay =
                        next_poll_delay(self.poll_delay, self.config.output_poll, had_lines);
                    let owner = self.source.owner.to_string();
                    self.ready.extend(batch_frames(
                        &batch,
                        self.query.filter.as_deref(),
                        &mut self.since,
                        &owner,
                    ));
                    self.query.request.cursors = batch.cursors;
                }
                Ok(Err(refusal)) => {
                    self.done = true;
                    self.ready.push_back(error_frame(&refusal));
                }
                Err(_) => {
                    self.done = true;
                    self.ready.push_back(error_frame(&Refusal::new(
                        Code::Timeout,
                        Reason::new("SW_OUTPUT_READ_TIMEOUT"),
                        format!(
                            "a read of {}'s output took longer than {} s",
                            self.source.machine,
                            self.config.output_read.as_secs()
                        ),
                    )));
                }
            }
        }
    }
}

/// The raw output streams one transport serves at once.
#[derive(Debug)]
pub(crate) struct Slots(Arc<Semaphore>);

impl Slots {
    pub(crate) fn new(n: usize) -> Self {
        Self(Arc::new(Semaphore::new(n.max(1))))
    }

    /// One slot, or the refusal of an empty bucket.
    fn take(&self, n: usize) -> Result<OwnedSemaphorePermit, Refusal> {
        self.0.clone().try_acquire_owned().map_err(|_| {
            Refusal::new(
                Code::BudgetExceeded,
                Reason::new("SW_BUDGET_EMPTY"),
                format!("every raw output stream of this daemon is in use ({n})"),
            )
            .with_hint("End a sw logs that is still following, or try again shortly.")
        })
    }
}

/// Verifies that `machine` is visible in `context`'s `machines` View so a scoped remote
/// client cannot stream raw logs from a machine owned by another Context.
async fn ensure_machine_in_context(
    daemon: &Daemon,
    machine: &str,
    context: &sw_kernel::ContextId,
) -> Result<(), Refusal> {
    let page = daemon
        .catalogue_view(sw_kernel::ViewRequest {
            view: "machines".into(),
            operation: None,
            budget: sw_kernel::Budget {
                rows: None,
                bytes: None,
            },
            offset: 0,
            principal: None,
            delegation: None,
            arguments: BTreeMap::new(),
            context: context.clone(),
        })
        .await
        .map_err(|e| errors::refusal_of(&e))?;
    let suffix = format!("/{machine}");
    let visible = page.rows.iter().any(|row| {
        row.get("key")
            .and_then(Value::as_str)
            .is_some_and(|k| k == machine || k.ends_with(&suffix))
            || row
                .get("name")
                .and_then(Value::as_str)
                .is_some_and(|n| n == machine)
    });
    if visible {
        Ok(())
    } else {
        Err(Refusal::new(
            Code::DecisionDenied,
            crate::client_devices::SW_CLIENT_DEVICE_CONTEXT_FORBIDDEN,
            format!(
                "machine {machine:?} is not visible in context {:?}",
                context.as_str()
            ),
        ))
    }
}

/// The body of `machine`'s raw output, or the refusal to answer before any frame.
pub(crate) async fn body(
    daemon: &Daemon,
    slots: &Slots,
    config: StreamConfig,
    caller: &crate::guard::Caller,
    machine: &str,
    query: &StreamOutputQuery,
) -> Result<Body, Refusal> {
    let query = Query::of(query)?;
    if caller.is_remote_client() {
        ensure_machine_in_context(daemon, machine, &caller.context).await?;
    }
    let slot = slots.take(config.output_streams)?;
    let source = daemon
        .output(machine)
        .await
        .map_err(|e| errors::refusal_of(&e))?;
    let mut changes = daemon.feed().changes();
    changes.borrow_and_update();
    let poll_delay = ACTIVE_POLL.min(config.output_poll);
    let reading = Reading {
        source,
        daemon: daemon.clone(),
        changes,
        since: Since {
            since: query.since,
            dropping: BTreeMap::new(),
        },
        query,
        config,
        poll_delay,
        ready: VecDeque::new(),
        read: false,
        done: false,
        _slot: slot,
    };
    Ok(Body::from_stream(futures_util::stream::unfold(
        reading,
        |mut reading| async move {
            let frame = reading.next().await?;
            Some((Ok::<_, Infallible>(frame), reading))
        },
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_leading_date_and_time_is_the_lines_timestamp() {
        let at = |s: &str| leading_timestamp(s).map(|t| t.to_string());
        assert_eq!(
            at("2026-09-03T01:54:12.304Z INFO started").as_deref(),
            Some("2026-09-03T01:54:12.304Z")
        );
        assert_eq!(
            at("2026-09-03 01:54:12,304 INFO started").as_deref(),
            Some("2026-09-03T01:54:12.304Z")
        );
        assert_eq!(
            at("[2026-09-03 01:54:12 +0100] GET /").as_deref(),
            Some("2026-09-03T00:54:12Z")
        );
        assert_eq!(
            at("2026-09-03T01:54:12-02:30 x").as_deref(),
            Some("2026-09-03T04:24:12Z")
        );
        assert_eq!(at("01:54:12 a time of day alone"), None);
        assert_eq!(at("2026-09-03 no time"), None);
        assert_eq!(at(""), None);
    }

    #[test]
    fn since_drops_old_lines_and_the_untimestamped_lines_after_them() {
        let since: Timestamp = "2026-09-03T01:00:00Z".parse().unwrap();
        let mut s = Since {
            since: Some(since),
            dropping: BTreeMap::new(),
        };
        assert!(s.keep("mis", None), "before any timestamp a line is kept");
        assert!(!s.keep("mis", "2026-09-03T00:59:59Z".parse().ok()));
        assert!(!s.keep("mis", None), "a continuation of an old line");
        assert!(s.keep("fe", None), "per component");
        assert!(s.keep("mis", "2026-09-03T01:00:00Z".parse().ok()));
        assert!(s.keep("mis", None));
    }

    #[test]
    fn a_query_names_its_components_and_cursors() {
        let q = Query::of(&StreamOutputQuery {
            components: Some("mis,build-fe".into()),
            cursor: Some(r#"{"mis":{"id":"a","offset":7}}"#.into()),
            filter: Some("ERROR".into()),
            since: None,
            follow: Some(true),
        })
        .unwrap();
        assert_eq!(q.request.components, ["mis", "build-fe"]);
        assert_eq!(q.request.cursors["mis"].offset, 7);
        assert_eq!(q.filter.as_deref(), Some("error"));
        assert!(q.follow);
        let defaults = Query::of(&StreamOutputQuery::default()).unwrap();
        assert_eq!(defaults.request.components, ["api", "web"]);
        for bad in [
            StreamOutputQuery {
                components: Some("../etc".into()),
                ..StreamOutputQuery::default()
            },
            StreamOutputQuery {
                cursor: Some("[]".into()),
                ..StreamOutputQuery::default()
            },
            StreamOutputQuery {
                components: Some(vec!["a"; 13].join(",")),
                ..StreamOutputQuery::default()
            },
        ] {
            assert!(Query::of(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn adaptive_follow_poll_is_fast_while_active_and_backs_off_to_cap_when_idle() {
        let cap = Duration::from_secs(1);
        let mut delay = ACTIVE_POLL.min(cap);
        assert_eq!(delay, Duration::from_millis(150));

        // Active batches stay at 150ms.
        delay = next_poll_delay(delay, cap, true);
        assert_eq!(delay, Duration::from_millis(150));

        // Idle batches back off smoothly: 150 -> 300 -> 600 -> 1000 -> 1000.
        delay = next_poll_delay(delay, cap, false);
        assert_eq!(delay, Duration::from_millis(300));
        delay = next_poll_delay(delay, cap, false);
        assert_eq!(delay, Duration::from_millis(600));
        delay = next_poll_delay(delay, cap, false);
        assert_eq!(delay, Duration::from_secs(1));
        delay = next_poll_delay(delay, cap, false);
        assert_eq!(delay, Duration::from_secs(1));

        // Activity immediately snaps back to 150ms.
        delay = next_poll_delay(delay, cap, true);
        assert_eq!(delay, Duration::from_millis(150));

        // Never exceeds a configured output_poll smaller than ACTIVE_POLL.
        let small_cap = Duration::from_millis(25);
        assert_eq!(
            next_poll_delay(small_cap, small_cap, true),
            Duration::from_millis(25)
        );
        assert_eq!(
            next_poll_delay(small_cap, small_cap, false),
            Duration::from_millis(25)
        );
    }
}
