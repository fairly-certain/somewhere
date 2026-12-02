//! Live raw-output reader for provider instances with a guest [`Executor`].
//!
//! Reads component log files from the guest (`~/stack/logs/<c>.log`,
//! `~/.local/state/somewhere/logs/<c>.log`, or `/tmp/sw-services/<c>.log`, with
//! `api -> mis` and `web -> fe` fallback aliases when the exact log file is absent)
//! using inode + byte-offset cursors, bounded to 64 KiB and 2,000 lines per batch.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use jiff::SignedDuration;
use serde_json::json;
use sw_compute::{Executor, OperationContext, RunReply, RunRequest};
use sw_core::{
    DaemonSlot, OutputBatch, OutputCursor, OutputFuture, OutputLine, OutputReader, OutputRequest,
};
use sw_kernel::{
    Attempt, CapabilityName, Code, DaemonId, DaemonIdentity, Fence, OperationId, Reason, Refusal,
    RestartCount,
};

const MAX_BATCH_BYTES: usize = 64 << 10;
const MAX_BATCH_LINES: usize = 2000;
const READ_TIMEOUT: SignedDuration = SignedDuration::from_secs(10);
const META_PREFIX: &str = "@@LOG_META@@ ";

/// POSIX sh helper reading bounded slices from each requested component log file.
///
/// Arguments are pairs `<component> <cursor_id>:<cursor_offset>` (empty when no cursor).
const GUEST_LOG_SCRIPT: &str = r#"set -u
find_log() {
  c="$1"
  for base in "$HOME/stack/logs" "$HOME/.local/state/somewhere/logs" "/tmp/sw-services"; do
    f="$base/$c.log"
    if [ -f "$f" ] && [ -r "$f" ]; then
      printf '%s' "$f"
      return 0
    fi
  done
  case "$c" in
    api) alias_name="mis" ;;
    web) alias_name="fe" ;;
    *) return 1 ;;
  esac
  for base in "$HOME/stack/logs" "$HOME/.local/state/somewhere/logs" "/tmp/sw-services"; do
    f="$base/$alias_name.log"
    if [ -f "$f" ] && [ -r "$f" ]; then
      printf '%s' "$f"
      return 0
    fi
  done
  return 1
}

while [ "$#" -ge 2 ]; do
  comp="$1"
  cur="$2"
  shift 2
  f=$(find_log "$comp") || continue
  ino=$(ls -i -- "$f" 2>/dev/null | awk '{print $1}')
  [ -n "$ino" ] || continue
  sz=$(wc -c < "$f" 2>/dev/null | tr -d '[:space:]')
  [ -n "$sz" ] || sz=0
  id="file:${ino}"
  cur_id=""
  cur_off=""
  case "$cur" in
    *:*)
      cur_id="${cur%:*}"
      cur_off="${cur##*:}"
      ;;
  esac
  start_off=0
  if [ "$cur_id" = "$id" ] && [ -n "$cur_off" ] && [ "$cur_off" -le "$sz" ] 2>/dev/null; then
    start_off="$cur_off"
  elif [ "$sz" -gt 65536 ]; then
    start_off=$((sz - 65536))
  fi
  avail=$((sz - start_off))
  if [ "$avail" -gt 65536 ]; then
    avail=65536
  fi
  next_off=$((start_off + avail))
  printf '@@LOG_META@@ %s %s %s %s\n' "$comp" "$id" "$next_off" "$avail"
  if [ "$avail" -gt 0 ]; then
    tail -c "+$((start_off + 1))" "$f" 2>/dev/null | head -c "$avail"
    printf '\n'
  fi
done
"#;

/// Reads component logs from running guests on one provider instance via its [`Executor`].
pub struct GuestOutputReader {
    executor: Arc<dyn Executor>,
    kind: String,
    daemon: DaemonSlot,
    seq: AtomicU64,
}

impl fmt::Debug for GuestOutputReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuestOutputReader")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl GuestOutputReader {
    pub fn new(executor: Arc<dyn Executor>, kind: String, daemon: DaemonSlot) -> Self {
        Self {
            executor,
            kind,
            daemon,
            seq: AtomicU64::new(1),
        }
    }

    /// Registers a live [`GuestOutputReader`] for every non-fake instance that exposes a guest
    /// [`Executor`]. The test harness (`kind == "fake"` or fault-injected fake instances where
    /// `faults.is_some()`) registers its own deterministic reader.
    pub fn register(composer: &mut sw_core::Composer, instances: &[sw_compute::Instance]) {
        let slot = composer.daemon();
        for instance in instances {
            if instance.kind.as_str() == "fake" || instance.faults.is_some() {
                continue;
            }
            if let Some(executor) = instance.executor.clone() {
                composer.output(
                    instance.id.clone(),
                    Arc::new(Self::new(
                        executor,
                        instance.kind.as_str().to_owned(),
                        slot.clone(),
                    )),
                );
            }
        }
    }

    fn bare_name<'a>(&self, machine: &'a str) -> &'a str {
        if let Some(rest) = machine
            .strip_prefix(&self.kind)
            .and_then(|s| s.strip_prefix('/'))
        {
            return rest;
        }
        machine.rsplit_once('/').map_or(machine, |(_, bare)| bare)
    }

    fn operation_context(&self) -> OperationContext {
        let n = self.seq.fetch_add(1, Ordering::Relaxed);
        let (now, identity, epoch_fence) = match self.daemon.get() {
            Some(d) => (
                d.now(),
                DaemonIdentity::alone(d.info().id),
                d.info().epoch.get().max(1),
            ),
            None => (
                jiff::Timestamp::UNIX_EPOCH,
                DaemonIdentity::alone(DaemonId::from_parts(jiff::Timestamp::UNIX_EPOCH, 0)),
                1,
            ),
        };
        let op_id = OperationId::from_parts(now, u128::from(n));
        let fence: Fence = serde_json::from_value(json!(epoch_fence))
            .unwrap_or_else(|_| unreachable!("non-zero epoch is a valid Fence"));
        let attempt = Attempt {
            operation: op_id,
            restart: RestartCount::ZERO,
            fence,
        };
        let capability = CapabilityName::new(sw_names::WORKSPACE_RUN_V1)
            .unwrap_or_else(|_| unreachable!("WORKSPACE_RUN_V1 is a valid capability name"));
        OperationContext::new(attempt, identity, capability, Some(now + READ_TIMEOUT))
    }
}

impl OutputReader for GuestOutputReader {
    fn read<'a>(&'a self, machine: &'a str, request: &'a OutputRequest) -> OutputFuture<'a> {
        Box::pin(async move {
            let bare = self.bare_name(machine);
            let mut argv = Vec::with_capacity(3 + request.components.len() * 2);
            argv.push("sh".into());
            argv.push("-c".into());
            argv.push(GUEST_LOG_SCRIPT.into());
            argv.push("sw-log-read".into());
            for component in &request.components {
                argv.push(component.clone());
                let cur = request
                    .cursors
                    .get(component)
                    .map(|c| format!("{}:{}", c.id, c.offset))
                    .unwrap_or_default();
                argv.push(cur);
            }
            let op = self.operation_context();
            let run_req = RunRequest::home(bare, argv, READ_TIMEOUT);
            let output = match self.executor.run(&op, run_req).await {
                Ok(RunReply::Ran(session)) => session.output().await.map_err(|e| {
                    Refusal::new(
                        Code::Failed,
                        Reason::new("SW_OUTPUT_UNREAD"),
                        format!("reading logs from {machine} failed: {e}"),
                    )
                })?,
                Ok(RunReply::NotRunning { state }) => {
                    return Err(Refusal::new(
                        Code::Failed,
                        Reason::new("SW_OUTPUT_UNREAD"),
                        format!("{machine} is {state:?}; start it before reading logs"),
                    ));
                }
                Err(e) => {
                    return Err(Refusal::new(
                        Code::Failed,
                        Reason::new("SW_OUTPUT_UNREAD"),
                        format!("cannot read logs from {machine}: {e}"),
                    ));
                }
            };
            Ok(parse_batch(&output.stdout))
        })
    }
}

fn parse_batch(raw: &[u8]) -> OutputBatch {
    let mut batch = OutputBatch {
        lines: Vec::new(),
        cursors: BTreeMap::new(),
    };
    let mut pos = 0usize;
    let mut total_bytes = 0usize;
    while pos < raw.len() {
        let Some(nl_rel) = raw[pos..].iter().position(|&b| b == b'\n') else {
            break;
        };
        let header = String::from_utf8_lossy(&raw[pos..pos + nl_rel]);
        pos += nl_rel + 1;
        let Some(rest) = header.strip_prefix(META_PREFIX) else {
            continue;
        };
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() != 4 {
            continue;
        }
        let component = parts[0].to_owned();
        let id = parts[1].to_owned();
        let Ok(offset) = parts[2].parse::<u64>() else {
            continue;
        };
        let Ok(len) = parts[3].parse::<usize>() else {
            continue;
        };
        let end = pos.saturating_add(len).min(raw.len());
        let chunk = &raw[pos..end];
        pos = end;
        if len > 0 && raw.get(pos) == Some(&b'\n') {
            pos += 1;
        }
        batch
            .cursors
            .insert(component.clone(), OutputCursor { id, offset });
        if chunk.is_empty() {
            continue;
        }
        let text = String::from_utf8_lossy(chunk);
        let trimmed = text.strip_suffix('\n').unwrap_or(&text);
        for line in trimmed.split('\n') {
            let clean = line.strip_suffix('\r').unwrap_or(line);
            if batch.lines.len() >= MAX_BATCH_LINES || total_bytes + clean.len() > MAX_BATCH_BYTES {
                break;
            }
            total_bytes += clean.len() + 1;
            batch.lines.push(OutputLine {
                component: component.clone(),
                message: clean.to_owned(),
            });
        }
    }
    batch
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_framed_log_chunks_and_cursors() {
        let payload =
            b"@@LOG_META@@ mis file:42 12 12\nline1\nline2\n\n@@LOG_META@@ fe file:99 5 5\nready\n";
        let batch = parse_batch(payload);
        assert_eq!(
            batch.cursors.get("mis"),
            Some(&OutputCursor {
                id: "file:42".into(),
                offset: 12
            })
        );
        assert_eq!(
            batch.cursors.get("fe"),
            Some(&OutputCursor {
                id: "file:99".into(),
                offset: 5
            })
        );
        let msgs: Vec<(&str, &str)> = batch
            .lines
            .iter()
            .map(|l| (l.component.as_str(), l.message.as_str()))
            .collect();
        assert_eq!(
            msgs,
            vec![("mis", "line1"), ("mis", "line2"), ("fe", "ready")]
        );
    }
}
