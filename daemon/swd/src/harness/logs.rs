//! In-memory machine logs for `forged-harness`, appended via the control socket.

use std::collections::BTreeMap;

use sw_core::{OutputBatch, OutputCursor, OutputFuture, OutputLine, OutputReader, OutputRequest};

/// The fake machines' logs: each machine's components and their lines, appended through the
/// control socket. A cursor's offset is the number of lines read, and its ID names the log.
#[derive(Debug, Default)]
pub struct Logs {
    lines: std::sync::Mutex<BTreeMap<(String, String), Vec<String>>>,
}

/// The most a batch carries when a read names no cursor: the component's last 64 KiB.
const TAIL_BYTES: usize = 64 << 10;

impl Logs {
    pub(super) fn append(&self, machine: &str, component: &str, lines: Vec<String>) -> usize {
        let mut logs = self
            .lines
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let log = logs
            .entry((machine.to_owned(), component.to_owned()))
            .or_default();
        log.extend(lines);
        log.len()
    }
}

impl OutputReader for Logs {
    fn read<'a>(&'a self, machine: &'a str, request: &'a OutputRequest) -> OutputFuture<'a> {
        Box::pin(async move {
            let logs = self
                .lines
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut batch = OutputBatch::default();
            for component in &request.components {
                let empty = Vec::new();
                let log = logs
                    .get(&(machine.to_owned(), component.clone()))
                    .unwrap_or(&empty);
                let id = format!("harness:{machine}:{component}");
                let from = match request.cursors.get(component) {
                    Some(c) if c.id == id => usize::try_from(c.offset).unwrap_or(usize::MAX),
                    _ => {
                        // The last 64 KiB: whole lines from the end.
                        let mut bytes = 0;
                        let kept = log
                            .iter()
                            .rev()
                            .take_while(|l| {
                                bytes += l.len() + 1;
                                bytes <= TAIL_BYTES
                            })
                            .count();
                        log.len() - kept
                    }
                };
                for message in log.iter().skip(from) {
                    batch.lines.push(OutputLine {
                        component: component.clone(),
                        message: message.clone(),
                    });
                }
                batch.cursors.insert(
                    component.clone(),
                    OutputCursor {
                        id,
                        offset: log.len() as u64,
                    },
                );
            }
            Ok(batch)
        })
    }
}
