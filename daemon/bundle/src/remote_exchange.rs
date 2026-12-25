//! Helper steps for compute [`crate::remote::Session`] RPC exchanges: bounded instance
//! configuration, bounded stdin streaming, and bounded reply awaiting under [`CallBudget`].

use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Map, Value, json};
use sha2::Digest as _;
use sw_compute::{Action, Clock, InstanceId, ProviderError, ProviderRefusal, reason};

use crate::availability::CallBudget;
use crate::frame::CallError;
use crate::remote::{
    CONFIGURE_TIMEOUT, Class, Direction, Link, Shared, Written, lock, not_running,
};
use crate::wire::{self, Bytes, PART, Part, WireStdin, WireTransfer, method};

/// Resolves a bundle's [`WireTransfer`] against the call's scoped transfer-handle map,
/// refusing unknown handles, wrong directions, and malformed SHA-256 digests.
pub(crate) fn resolve_wire_transfer(
    wire: &WireTransfer,
    transfers: &HashMap<String, (PathBuf, Direction)>,
) -> Result<sw_compute::Transfer, String> {
    let lookup = |h: &str, want: Direction| -> Result<PathBuf, String> {
        match transfers.get(h) {
            Some((path, d)) if *d == want => Ok(path.clone()),
            _ => Err(format!("{h:?} is not a live transfer handle of this call")),
        }
    };
    match wire {
        WireTransfer::InMemory => Ok(sw_compute::Transfer::InMemory),
        WireTransfer::Upload(h) => Ok(sw_compute::Transfer::Upload(lookup(h, Direction::Upload)?)),
        WireTransfer::Download(h) => Ok(sw_compute::Transfer::Download(lookup(
            h,
            Direction::Download,
        )?)),
        WireTransfer::UploadRange {
            handle: h,
            offset,
            len,
        } => Ok(sw_compute::Transfer::UploadRange {
            path: lookup(h, Direction::Upload)?,
            offset: *offset,
            len: *len,
        }),
        WireTransfer::DownloadBounded {
            handle: h,
            max_bytes,
            expected_sha256,
        } => {
            if let Some(digest) = expected_sha256
                && (digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return Err(format!(
                    "expected_sha256 must be 64 hex characters, got {digest:?}"
                ));
            }
            Ok(sw_compute::Transfer::DownloadBounded {
                path: lookup(h, Direction::Download)?,
                max_bytes: *max_bytes,
                expected_sha256: expected_sha256.clone(),
            })
        }
    }
}

/// Maximum concurrent partial upload streams retained by a subprocess before oldest-key
/// eviction prevents abandoned uploads from accumulating unboundedly.
const MAX_STAGED_STREAMS: usize = 16;

/// Maximum aggregate bytes retained across all staged partial upload streams (128 MiB).
const MAX_STAGED_STREAM_BYTES: usize = 128 << 20;

/// Inserts a streamed upload chunk into `staged`, enforcing both stream-count and total-byte
/// ceilings by evicting other streams when full so timed-out uploads never leak memory.
pub(crate) fn stage_stream_part(
    staged: &mut HashMap<String, Vec<Part>>,
    stream: String,
    part: Part,
) {
    let incoming_len = part.bytes.0.len();
    if !staged.contains_key(&stream) {
        while staged.len() >= MAX_STAGED_STREAMS {
            let Some(victim) = staged.keys().min().cloned() else {
                break;
            };
            staged.remove(&victim);
        }
    }
    let total_bytes = |map: &HashMap<String, Vec<Part>>| -> usize {
        map.values()
            .flat_map(|parts| parts.iter())
            .map(|p| p.bytes.0.len())
            .sum()
    };
    while total_bytes(staged).saturating_add(incoming_len) > MAX_STAGED_STREAM_BYTES {
        let Some(victim) = staged.keys().filter(|k| **k != stream).min().cloned() else {
            break;
        };
        staged.remove(&victim);
    }
    if total_bytes(staged).saturating_add(incoming_len) <= MAX_STAGED_STREAM_BYTES {
        staged.entry(stream).or_default().push(part);
    }
}

impl Shared {
    /// Atomically publishes `link` together with `availability = Serving` and clears `woken`
    /// under `link_guard`, refusing any out-of-order publication whose epoch is older than the
    /// currently serving link.
    pub(crate) fn publish_link(&self, link: Link) -> Result<Option<Link>, String> {
        let _guard = lock(&self.link_guard);
        if self
            .link
            .borrow()
            .as_ref()
            .is_some_and(|cur| cur.epoch > link.epoch)
        {
            return Err(format!(
                "link epoch {} superseded by newer active link",
                link.epoch
            ));
        }
        let epoch = link.epoch;
        let gen_label = link.generation.clone();
        let previous = self.link.send_replace(Some(link));
        *lock(&self.woken) = None;
        self.availability.mark_serving(epoch, gen_label);
        Ok(previous)
    }

    /// Configures `instance` on the process `link` reaches, unless it is already.
    pub(crate) async fn configure(
        &self,
        link: &Link,
        instance: &InstanceId,
    ) -> Result<(), ProviderError> {
        self.configure_within(link, instance, CONFIGURE_TIMEOUT)
            .await
    }

    /// Configures `instance` on `link` within `timeout`, charging against the caller's budget.
    pub(crate) async fn configure_within(
        &self,
        link: &Link,
        instance: &InstanceId,
        timeout: Duration,
    ) -> Result<(), ProviderError> {
        if lock(&link.configured).contains(instance) {
            return Ok(());
        }
        let Some(configured) = self.configured(instance) else {
            return Err(ProviderRefusal::new(
                reason::SW_PROVIDER_CONFIGURATION,
                format!("the {instance} instance is not configured in this daemon"),
            )
            .into());
        };
        if timeout.is_zero() {
            return Err(not_running(
                &Action::named("configure"),
                format!(
                    "the {} process did not configure {instance} in time",
                    self.provider.bundle
                ),
            ));
        }
        let call = link.conn.call(
            method::CONFIGURE,
            json!({"instance": instance, "configuration": configured.configuration}),
        );
        match tokio::time::timeout(timeout, call).await {
            Ok(Ok(reply)) => {
                if let Some(raw_caps) = reply.get("file_transfer")
                    && let Ok(caps) = serde_json::from_value(raw_caps.clone())
                {
                    lock(&self.transfer_caps).insert(instance.clone(), caps);
                }
                if reply.get("force_stop").and_then(Value::as_bool) == Some(true) {
                    lock(&self.force_stop_instances).insert(instance.clone());
                } else {
                    lock(&self.force_stop_instances).remove(instance);
                }
                lock(&link.configured).insert(instance.clone());
                Ok(())
            }
            Ok(Err(CallError::Answered(error))) => {
                Err(wire::read_failure(&error, None, &Action::CREATE))
            }
            Ok(Err(error)) => Err(not_running(
                &Action::named("configure"),
                format!(
                    "the {} process did not configure {instance}: {error}",
                    self.provider.bundle
                ),
            )),
            Err(_) => Err(not_running(
                &Action::named("configure"),
                format!(
                    "the {} process did not configure {instance} in time",
                    self.provider.bundle
                ),
            )),
        }
    }

    pub(crate) fn wait_stage(
        &self,
        method_name: &str,
        stage: &str,
        clock: &dyn Clock,
    ) -> sw_kernel_types::WaitGuard {
        sw_kernel_types::enter_wait_if_active(
            self.provider.bundle.as_str(),
            "compute",
            method_name,
            stage,
            || clock.now(),
        )
    }

    pub(crate) async fn send_stdin_parts(
        &self,
        link: &Link,
        id: i64,
        stdin: &[u8],
        params: &mut Map<String, Value>,
        timing: (&dyn Clock, &CallBudget),
        action: &Action,
    ) -> Result<(), ProviderError> {
        let (clock, budget) = timing;
        let token = format!("stdin-{}-{id}", link.epoch);
        let digest: String = sha2::Sha256::digest(stdin)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let mut sent_any = false;
        for (seq, part) in stdin.chunks(PART).enumerate() {
            let part = Part {
                call: None,
                stream: Some(token.clone()),
                seq: seq as u64,
                out: None,
                bytes: Bytes(part.to_vec()),
            };
            let send_left = budget.remaining_wait(clock);
            if send_left.is_zero() {
                if sent_any {
                    let _ = link.conn.notify(method::CANCEL, json!({"stream": token}));
                }
                return Err(not_running(
                    action,
                    format!("its input was not sent within {} ms", budget.reported_ms()),
                ));
            }
            match tokio::time::timeout(
                send_left,
                link.conn.notify_waiting(method::STDIN, json!(part)),
            )
            .await
            {
                Ok(Ok(())) => {
                    sent_any = true;
                }
                Ok(Err(error)) => {
                    if sent_any {
                        let _ = link.conn.notify(method::CANCEL, json!({"stream": token}));
                    }
                    return Err(not_running(
                        action,
                        format!("its input was not sent: {error}"),
                    ));
                }
                Err(_) => {
                    if sent_any {
                        let _ = link.conn.notify(method::CANCEL, json!({"stream": token}));
                    }
                    return Err(not_running(
                        action,
                        format!("its input was not sent within {} ms", budget.reported_ms()),
                    ));
                }
            }
        }
        params.insert(
            "stdin".into(),
            json!(WireStdin::Streamed {
                stream: token,
                bytes: stdin.len() as u64,
                sha256: digest,
            }),
        );
        Ok(())
    }

    pub(crate) async fn await_reply<F: Future<Output = Result<Value, CallError>>>(
        self: &Arc<Self>,
        pending: F,
        written: Written,
        class: &Class,
        method_name: &str,
        timing: (&dyn Clock, &CallBudget),
    ) -> Result<Result<Value, CallError>, ProviderError> {
        let (clock, budget) = timing;
        let _w = self.wait_stage(method_name, "reply", clock);
        let answer = if let Some(reply_left) = budget.remaining_session_reply(clock) {
            match tokio::time::timeout(reply_left, pending).await {
                Ok(answer) => answer,
                Err(_) => {
                    drop(written);
                    let action = class.action();
                    return Err(match class {
                        Class::Write { operation, .. } => ProviderError::OutcomeUnknown {
                            action,
                            operation: *operation,
                            cause: format!(
                                "the {} process did not answer {method_name} within {} ms",
                                self.provider.bundle,
                                budget.reported_ms()
                            ),
                        },
                        Class::Read | Class::Lookup => ProviderError::Failed {
                            reason: reason::SW_PROVIDER_READ_FAILED,
                            message: format!(
                                "the {} process did not answer {method_name} within {} ms",
                                self.provider.bundle,
                                budget.reported_ms()
                            ),
                        },
                    });
                }
            }
        } else {
            pending.await
        };
        written.done();
        Ok(answer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stage_stream_part_evicts_oldest_streams_when_over_cap() {
        let mut staged = HashMap::new();
        for i in 0..(MAX_STAGED_STREAMS + 4) {
            let key = format!("stream-{i:04}");
            stage_stream_part(
                &mut staged,
                key.clone(),
                Part {
                    call: None,
                    stream: Some(key),
                    seq: 0,
                    out: None,
                    bytes: Bytes(vec![1, 2, 3]),
                },
            );
        }
        assert_eq!(staged.len(), MAX_STAGED_STREAMS);
        assert!(!staged.contains_key("stream-0000"));
        assert!(staged.contains_key(&format!("stream-{:04}", MAX_STAGED_STREAMS + 3)));
    }

    #[test]
    fn resolve_wire_transfer_enforces_scoped_handles_direction_and_digest() {
        let mut handles = HashMap::new();
        handles.insert(
            "up-1".to_owned(),
            (PathBuf::from("/tmp/source.bin"), Direction::Upload),
        );
        handles.insert(
            "dn-1".to_owned(),
            (PathBuf::from("/tmp/dest.bin"), Direction::Download),
        );

        let range = resolve_wire_transfer(
            &WireTransfer::UploadRange {
                handle: "up-1".into(),
                offset: 512,
                len: 1024,
            },
            &handles,
        )
        .expect("valid upload range");
        assert_eq!(
            range,
            sw_compute::Transfer::UploadRange {
                path: PathBuf::from("/tmp/source.bin"),
                offset: 512,
                len: 1024,
            }
        );

        let wrong_dir = resolve_wire_transfer(
            &WireTransfer::UploadRange {
                handle: "dn-1".into(),
                offset: 0,
                len: 16,
            },
            &handles,
        );
        assert!(wrong_dir.is_err());

        let unknown = resolve_wire_transfer(
            &WireTransfer::DownloadBounded {
                handle: "/etc/passwd".into(),
                max_bytes: Some(1024),
                expected_sha256: None,
            },
            &handles,
        );
        assert!(unknown.is_err());

        let bad_sha = resolve_wire_transfer(
            &WireTransfer::DownloadBounded {
                handle: "dn-1".into(),
                max_bytes: Some(1024),
                expected_sha256: Some("not-a-sha256".into()),
            },
            &handles,
        );
        assert!(bad_sha.is_err());

        let good_sha = "a".repeat(64);
        let bounded = resolve_wire_transfer(
            &WireTransfer::DownloadBounded {
                handle: "dn-1".into(),
                max_bytes: Some(4096),
                expected_sha256: Some(good_sha.clone()),
            },
            &handles,
        )
        .expect("valid bounded download");
        assert_eq!(
            bounded,
            sw_compute::Transfer::DownloadBounded {
                path: PathBuf::from("/tmp/dest.bin"),
                max_bytes: Some(4096),
                expected_sha256: Some(good_sha),
            }
        );
    }
}
