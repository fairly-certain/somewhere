//! Guest busy-probe execution and bounded concurrent measurement for [`crate::idle`].

use std::collections::BTreeMap;
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::Poll;

use jiff::{SignedDuration, Timestamp};
use sw_compose::FamilyDaemonSlot as DaemonSlot;
use sw_compute::{Executor, InventoryPage, MachineState, OperationContext, Resource, RunRequest};

use crate::guest::{Reach, Reply};

/// The guest's generic busy probe, run as `sh -c BUSY_PROBE sw-idle-probe <load threshold>`.
/// It prints one line: `busy <reason>` when someone or something uses the machine (an
/// attached tmux client, a login session, an established non-SSH TCP connection from
/// outside the guest, or a one-minute load at or above the threshold), else
/// `idle <uptime seconds>`. The panes of a tmux session are login records too,
/// `tmux(<pid>).%<n>`, and are not a person: an attached client is what the first check counts.
pub const BUSY_PROBE: &str = r#"
if command -v tmux >/dev/null 2>&1 && [ "$(tmux list-clients 2>/dev/null | wc -l)" -gt 0 ]; then echo "busy tmux-client"; exit 0; fi
if [ "$(who 2>/dev/null | grep -v '(tmux(' | wc -l)" -gt 0 ]; then echo "busy login-session"; exit 0; fi
if command -v ss >/dev/null 2>&1; then
  peers=$(ss -Htn state established 'sport != :22' 2>/dev/null | awk '{print $4}' | grep -v -E '^(127\.|\[::1\]|::1)' | wc -l)
  if [ "$peers" -gt 0 ]; then echo "busy http-client"; exit 0; fi
fi
load=$(cut -d' ' -f1 /proc/loadavg 2>/dev/null || echo 0)
if awk -v l="$load" -v t="$1" 'BEGIN{exit !(l+0 >= t+0)}'; then echo "busy load-$load"; exit 0; fi
uptime=$(cut -d' ' -f1 /proc/uptime 2>/dev/null || echo 0)
echo "idle ${uptime%.*}"
"#;

/// How long one guest's busy probe may take during an inventory read.
pub const PROBE_TIMEOUT: SignedDuration = SignedDuration::from_secs(15);

/// Maximum number of guest busy-probes executed concurrently during one inventory read.
pub(crate) const MAX_CONCURRENT_PROBES: usize = 8;

/// The busy probe for `machine` as a command in the guest user's home: generic active
/// non-SSH HTTP/TCP listener connections and a load threshold of 2.0.
pub fn busy_probe(machine: &str, timeout: SignedDuration) -> RunRequest {
    RunRequest::home(
        machine,
        ["sh", "-c", BUSY_PROBE, "sw-idle-probe", "2.0"],
        timeout,
    )
}

/// Load-only busy probe (no HTTP port `ss` check) for contexts with `idle_probe_ports: []`.
const LOAD_ONLY_BUSY_PROBE: &str = r#"
if command -v tmux >/dev/null 2>&1 && [ "$(tmux list-clients 2>/dev/null | wc -l)" -gt 0 ]; then echo "busy tmux-client"; exit 0; fi
if [ "$(who 2>/dev/null | grep -v '(tmux(' | wc -l)" -gt 0 ]; then echo "busy login-session"; exit 0; fi
load=$(cut -d' ' -f1 /proc/loadavg 2>/dev/null || echo 0)
if awk -v l="$load" -v t="$1" 'BEGIN{exit !(l+0 >= t+0)}'; then echo "busy load-$load"; exit 0; fi
uptime=$(cut -d' ' -f1 /proc/uptime 2>/dev/null || echo 0)
echo "idle ${uptime%.*}"
"#;

/// Parameterized busy probe for `machine`: `None` runs the generic non-SSH listener probe,
/// `Some(&[])` emits a load-only probe with zero port arguments, and `Some(ports)` probes
/// those exact configured ports.
pub fn busy_probe_with_ports(
    machine: &str,
    timeout: SignedDuration,
    ports: Option<&[u16]>,
) -> RunRequest {
    let Some(ports) = ports else {
        return busy_probe(machine, timeout);
    };
    if ports.is_empty() {
        return RunRequest::home(
            machine,
            ["sh", "-c", LOAD_ONLY_BUSY_PROBE, "sw-idle-probe", "2.0"],
            timeout,
        );
    }
    let expr = (1..=ports.len())
        .map(|i| format!("sport = :${i}"))
        .collect::<Vec<_>>()
        .join(" or ");
    let threshold_arg = ports.len() + 1;
    let script = format!(
        r#"
if command -v tmux >/dev/null 2>&1 && [ "$(tmux list-clients 2>/dev/null | wc -l)" -gt 0 ]; then echo "busy tmux-client"; exit 0; fi
if [ "$(who 2>/dev/null | grep -v '(tmux(' | wc -l)" -gt 0 ]; then echo "busy login-session"; exit 0; fi
if command -v ss >/dev/null 2>&1; then
  peers=$(ss -Htn state established "( {expr} )" 2>/dev/null | awk '{{print $4}}' | grep -v -E '^(127\.|\[::1\]|::1)' | wc -l)
  if [ "$peers" -gt 0 ]; then echo "busy http-client"; exit 0; fi
fi
load=$(cut -d' ' -f1 /proc/loadavg 2>/dev/null || echo 0)
if awk -v l="$load" -v t="${threshold_arg}" 'BEGIN{{exit !(l+0 >= t+0)}}'; then echo "busy load-$load"; exit 0; fi
uptime=$(cut -d' ' -f1 /proc/uptime 2>/dev/null || echo 0)
echo "idle ${{uptime%.*}}"
"#
    );
    let mut argv = vec!["sh".to_owned(), "-c".into(), script, "sw-idle-probe".into()];
    argv.extend(ports.iter().map(u16::to_string));
    argv.push("2.0".into());
    RunRequest::home(machine, argv, timeout)
}

/// What one run of the busy probe established about a guest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Activity {
    /// Someone or something uses the machine now, for the reason named.
    Busy(String),
    /// No activity now, and the guest has been up this long.
    Idle { uptime: SignedDuration },
    /// The probe did not answer in its documented form, so nothing is known: never idle.
    Unknown(String),
}

impl Activity {
    /// The activity a probe's answer states.
    pub fn read(reply: &Reply) -> Self {
        let output = match reply {
            Reply::NotRunning(state) => {
                return Activity::Unknown(format!("the machine is {state}"));
            }
            Reply::Ran(output) if !output.succeeded() => {
                return Activity::Unknown(format!(
                    "the probe exited {}: {}",
                    output.status,
                    output.last_error_line()
                ));
            }
            Reply::Ran(output) => output,
        };
        let text = String::from_utf8_lossy(&output.stdout);
        let mut fields = text.split_whitespace();
        match (fields.next(), fields.next(), fields.next()) {
            (Some("busy"), reason, None) => Activity::Busy(reason.unwrap_or("busy").to_owned()),
            (Some("idle"), Some(seconds), None) => match seconds.parse::<i64>() {
                Ok(s) if s >= 0 => Activity::Idle {
                    uptime: SignedDuration::from_secs(s),
                },
                _ => Activity::Unknown(format!(
                    "the probe's uptime {seconds:?} is not a count of seconds"
                )),
            },
            _ => Activity::Unknown(format!("the probe answered {:?}", text.trim())),
        }
    }

    /// When the machine has been idle from at `now`: since it booted, or since `last_busy`,
    /// the last time it was seen in use, when that is later. None unless idle.
    pub fn idle_since(&self, now: Timestamp, last_busy: Option<Timestamp>) -> Option<Timestamp> {
        let Activity::Idle { uptime } = self else {
            return None;
        };
        let booted = now.checked_sub(*uptime).unwrap_or(now);
        Some(last_busy.map_or(booted, |busy| busy.max(booted)).min(now))
    }
}

/// The memory of when each machine was last seen in use, by its runtime identity: the
/// resource's external ID, else its resource ID. It lives in the daemon's memory for the
/// instance's whole life, so after a restart a machine's idleness runs from its boot until
/// it is seen in use again. Before K1's phase 4 the Firecracker kind kept the same memory,
/// by the runtime's machine ID, for the same life.
#[derive(Debug, Default)]
pub struct LastBusy(BTreeMap<String, Timestamp>);

impl LastBusy {
    /// Takes one reading of `machine`'s activity at `now`: a machine seen busy is in use
    /// now. Answers when it has been idle since, none unless idle.
    pub fn observe(
        &mut self,
        machine: &str,
        activity: &Activity,
        now: Timestamp,
    ) -> Option<Timestamp> {
        if let Activity::Busy(_) = activity {
            self.0.insert(machine.to_owned(), now);
        }
        activity.idle_since(now, self.0.get(machine).copied())
    }
}

/// The clock the measure reads, the daemon's own.
pub(crate) type Now = Arc<dyn Fn() -> Option<Timestamp> + Send + Sync>;

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
type ProbeResult = (usize, Activity, Option<Timestamp>);

/// Polls at most `limit` futures concurrently and returns their results in input order.
pub(crate) async fn join_bounded<T>(futures: Vec<BoxFuture<'_, T>>, limit: usize) -> Vec<T> {
    let limit = limit.max(1);
    let total = futures.len();
    let mut pending = futures.into_iter().enumerate();
    let mut active: Vec<(usize, BoxFuture<'_, T>)> = Vec::with_capacity(limit.min(total));
    let mut outputs: Vec<Option<T>> = (0..total).map(|_| None).collect();
    poll_fn(|cx| {
        loop {
            while active.len() < limit {
                let Some(next) = pending.next() else {
                    break;
                };
                active.push(next);
            }
            if active.is_empty() {
                return Poll::Ready(());
            }
            let mut made_progress = false;
            let mut i = 0;
            while i < active.len() {
                match active[i].1.as_mut().poll(cx) {
                    Poll::Ready(val) => {
                        let (idx, _) = active.swap_remove(i);
                        outputs[idx] = Some(val);
                        made_progress = true;
                    }
                    Poll::Pending => {
                        i += 1;
                    }
                }
            }
            if !made_progress {
                return Poll::Pending;
            }
        }
    })
    .await;
    outputs.into_iter().flatten().collect()
}

/// The family's measure of one instance's idleness: the busy probe through the instance's
/// executor, and the memory of when each machine was last seen in use.
pub(crate) struct Probe {
    executor: Arc<dyn Executor>,
    now: Now,
    ports: Option<Vec<u16>>,
    busy: Mutex<LastBusy>,
}

impl Probe {
    pub(crate) fn new(executor: Arc<dyn Executor>, now: Now, ports: Option<Vec<u16>>) -> Self {
        Self {
            executor,
            now,
            ports,
            busy: Mutex::new(LastBusy::default()),
        }
    }

    /// The daemon's clock, from the composer's slot: none until the daemon is open, when
    /// nothing is measured.
    pub(crate) fn daemon_clock(daemon: DaemonSlot) -> Now {
        Arc::new(move || daemon.get().map(sw_compose::FamilyDaemon::now))
    }

    /// Measures each running machine `page` lists concurrently (up to [`MAX_CONCURRENT_PROBES`]),
    /// under the attempt of the read that listed it, and writes its `idle_since` back preserving
    /// resource order: none unless the probe answers idle.
    pub(crate) async fn measure(&self, op: &OperationContext, page: &mut InventoryPage) {
        let targets: Vec<(usize, String)> = page
            .resources
            .iter()
            .enumerate()
            .filter(|(_, r)| r.state == MachineState::Running)
            .map(|(idx, r)| (idx, r.name.clone()))
            .collect();
        if targets.is_empty() {
            return;
        }
        let reach = Reach::new(self.executor.clone(), op.clone());
        let ports = self.ports.as_deref();
        let futures: Vec<BoxFuture<'_, ProbeResult>> = targets
            .into_iter()
            .map(|(idx, name)| {
                let reach = &reach;
                Box::pin(async move {
                    let req = busy_probe_with_ports(&name, PROBE_TIMEOUT, ports);
                    let activity = match reach.run(req).await {
                        Ok(reply) => Activity::read(&reply),
                        Err(e) => Activity::Unknown(e.to_string()),
                    };
                    let now = (self.now)();
                    (idx, activity, now)
                }) as BoxFuture<'_, ProbeResult>
            })
            .collect();
        let measured = join_bounded(futures, MAX_CONCURRENT_PROBES).await;
        let mut busy = self.busy.lock().unwrap_or_else(PoisonError::into_inner);
        for (idx, activity, now) in measured {
            let resource = &mut page.resources[idx];
            resource.idle_since =
                now.and_then(|at| busy.observe(&identity(resource), &activity, at));
        }
    }
}

/// A machine's identity in the idle memory: its runtime's ID, else its resource ID.
fn identity(resource: &Resource) -> String {
    resource
        .external_id
        .clone()
        .unwrap_or_else(|| resource.id.0.clone())
}
