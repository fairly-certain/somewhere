//! Helper steps for compute [`crate::remote::Session`] RPC exchanges: bounded instance
//! configuration, streaming chunks over `stream.chunk`, and bounded reply awaiting under
//! [`CallBudget`].

use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use sw_compute::{Action, Clock, InstanceId, ProviderError, ProviderRefusal, reason};

use crate::availability::{CallBudget, map_link_failure};
use crate::frame::{CallError, Conn};
use crate::remote::{
    CONFIGURE_TIMEOUT, Class, Configured, Direction, LOOKUP_WAIT, Link, Shared, Written, lock,
    not_running,
};
use crate::wire::{self, Bytes, Method, PART, Part, WireTransfer, method};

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
        WireTransfer::UploadMultipart {
            handle: h,
            field,
            filename,
        } => {
            if field.is_empty()
                || field
                    .chars()
                    .any(|c| c.is_control() || matches!(c, '"' | '\\' | ';'))
            {
                return Err(format!("invalid multipart field name {field:?}"));
            }
            if filename.is_empty() || filename.chars().any(char::is_control) {
                return Err(format!("invalid multipart filename {filename:?}"));
            }
            let safe_filename: String = filename
                .chars()
                .filter(|c| !matches!(c, '"' | '\\'))
                .collect();
            if safe_filename.is_empty() {
                return Err(format!("invalid multipart filename {filename:?}"));
            }
            Ok(sw_compute::Transfer::UploadMultipart {
                path: lookup(h, Direction::Upload)?,
                field: field.clone(),
                filename: safe_filename,
            })
        }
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

/// Streams `bytes` on `stream.chunk` under `token`, ending with an `eof: true` frame.
pub(crate) async fn send_stream_chunks(
    conn: &Conn,
    token: &str,
    bytes: &[u8],
    timing: (&dyn Clock, &CallBudget),
    action: &Action,
) -> Result<(), ProviderError> {
    let (clock, budget) = timing;
    let mut seq = 0u64;
    for chunk in bytes.chunks(PART) {
        let part = Part {
            call: None,
            stream: Some(token.to_owned()),
            seq,
            out: None,
            bytes: Bytes(chunk.to_vec()),
            eof: false,
        };
        seq += 1;
        let send_left = budget.remaining_wait(clock);
        if send_left.is_zero() {
            let _ = conn.notify(method::CANCEL, json!({"stream": token}));
            return Err(not_running(
                action,
                format!("its input was not sent within {} ms", budget.reported_ms()),
            ));
        }
        match tokio::time::timeout(
            send_left,
            conn.notify_waiting(Method::StreamChunk.name(), json!(part)),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                let _ = conn.notify(method::CANCEL, json!({"stream": token}));
                return Err(not_running(
                    action,
                    format!("its input was not sent: {error}"),
                ));
            }
            Err(_) => {
                let _ = conn.notify(method::CANCEL, json!({"stream": token}));
                return Err(not_running(
                    action,
                    format!("its input was not sent within {} ms", budget.reported_ms()),
                ));
            }
        }
    }
    let eof = Part {
        call: None,
        stream: Some(token.to_owned()),
        seq,
        out: None,
        bytes: Bytes::default(),
        eof: true,
    };
    let send_left = budget.remaining_wait(clock);
    if send_left.is_zero() {
        let _ = conn.notify(method::CANCEL, json!({"stream": token}));
        return Err(not_running(
            action,
            format!(
                "its input EOF was not sent within {} ms",
                budget.reported_ms()
            ),
        ));
    }
    match tokio::time::timeout(
        send_left,
        conn.notify_waiting(Method::StreamChunk.name(), json!(eof)),
    )
    .await
    {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => {
            let _ = conn.notify(method::CANCEL, json!({"stream": token}));
            Err(not_running(
                action,
                format!("its input EOF was not sent: {error}"),
            ))
        }
        Err(_) => {
            let _ = conn.notify(method::CANCEL, json!({"stream": token}));
            Err(not_running(
                action,
                format!(
                    "its input EOF was not sent within {} ms",
                    budget.reported_ms()
                ),
            ))
        }
    }
}

/// One successful `instance.configure` reply. A candidate process has its own replies
/// until publication. Rebuilding an instance invalidates replies even on a prepared link.
#[derive(Clone)]
pub(crate) struct InstanceReply {
    config: std::sync::Weak<Configured>,
    pub(crate) transfer: Option<sw_compute::TransferCapabilities>,
    pub(crate) force_stop: bool,
}

impl Shared {
    pub(crate) fn advertised(&self, instance: &InstanceId) -> Option<InstanceReply> {
        let link = self.link.borrow();
        let reply = lock(&link.as_ref()?.configured).get(instance)?.clone();
        let current = self.configured(instance)?;
        (reply.config.as_ptr() == Arc::as_ptr(&current)).then_some(reply)
    }

    pub(crate) fn configured(&self, instance: &InstanceId) -> Option<Arc<Configured>> {
        lock(&self.instances).get(instance).cloned()
    }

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

    /// Configure a serving link without sending an inventory or execution request.
    /// Planning needs the same provider reply and wait budget as the transfer itself.
    pub(crate) async fn configured_link(
        &self,
        instance: &InstanceId,
        method: &str,
        class: &Class,
        after: Option<u64>,
        timing: (&dyn Clock, &CallBudget),
    ) -> Result<Link, ProviderError> {
        let (clock, budget) = timing;
        let left = budget.remaining_wait(clock);
        let link = {
            let _w = self.wait_stage(method, "link", clock);
            self.link_checked(left, after).await
        }
        .map_err(|failure| {
            map_link_failure(
                failure,
                &self.provider.bundle,
                &class.action(),
                matches!(class, Class::Lookup) && after.is_some(),
                LOOKUP_WAIT,
                left,
                &self.availability,
            )
        })?;
        let cfg_wait = CONFIGURE_TIMEOUT.min(budget.remaining_wait(clock));
        {
            let _w = self.wait_stage(method, "configure", clock);
            self.configure_within(&link, instance, cfg_wait).await?;
        }
        Ok(link)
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
        let Some(configured) = self.configured(instance) else {
            return Err(ProviderRefusal::new(
                reason::SW_PROVIDER_CONFIGURATION,
                format!("the {instance} instance is not configured in this daemon"),
            )
            .into());
        };
        if lock(&link.configured)
            .get(instance)
            .is_some_and(|reply| reply.config.as_ptr() == Arc::as_ptr(&configured))
        {
            return Ok(());
        }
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
                let transfer = reply
                    .get("file_transfer")
                    .map(crate::remote_transfer::parse_configure_caps)
                    .transpose()
                    .map_err(|why| {
                        ProviderError::from(ProviderRefusal::new(
                            reason::SW_PROVIDER_CONFIGURATION,
                            format!("invalid file transfer capabilities for {instance}: {why}"),
                        ))
                    })?;
                let mut replies = lock(&link.configured);
                if !self
                    .configured(instance)
                    .is_some_and(|current| Arc::ptr_eq(&current, &configured))
                {
                    return Err(ProviderRefusal::new(
                        reason::SW_PROVIDER_CONFIGURATION,
                        format!("the {instance} instance changed during configuration"),
                    )
                    .into());
                }
                replies.insert(
                    instance.clone(),
                    InstanceReply {
                        config: Arc::downgrade(&configured),
                        transfer,
                        force_stop: reply.get("force_stop").and_then(Value::as_bool) == Some(true),
                    },
                );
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

        let multipart = resolve_wire_transfer(
            &WireTransfer::UploadMultipart {
                handle: "up-1".into(),
                field: "file".into(),
                filename: "a\"b\\c.tar.gz".into(),
            },
            &handles,
        )
        .expect("valid multipart upload");
        assert_eq!(
            multipart,
            sw_compute::Transfer::UploadMultipart {
                path: PathBuf::from("/tmp/source.bin"),
                field: "file".into(),
                filename: "abc.tar.gz".into(),
            }
        );

        for bad in [
            WireTransfer::UploadMultipart {
                handle: "/etc/passwd".into(),
                field: "file".into(),
                filename: "a.bin".into(),
            },
            WireTransfer::UploadMultipart {
                handle: "dn-1".into(),
                field: "file".into(),
                filename: "a.bin".into(),
            },
            WireTransfer::UploadMultipart {
                handle: "up-1".into(),
                field: "file\r\nX-Evil: 1".into(),
                filename: "a.bin".into(),
            },
            WireTransfer::UploadMultipart {
                handle: "up-1".into(),
                field: "".into(),
                filename: "a.bin".into(),
            },
            WireTransfer::UploadMultipart {
                handle: "up-1".into(),
                field: "file".into(),
                filename: "a\nb.bin".into(),
            },
            WireTransfer::UploadMultipart {
                handle: "up-1".into(),
                field: "file".into(),
                filename: "a\0b.bin".into(),
            },
            WireTransfer::UploadMultipart {
                handle: "up-1".into(),
                field: "file".into(),
                filename: "\"\\".into(),
            },
        ] {
            assert!(resolve_wire_transfer(&bad, &handles).is_err(), "{bad:?}");
        }
    }
}
