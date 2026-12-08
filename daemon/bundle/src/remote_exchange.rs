//! Helper steps for compute [`crate::remote::Session`] RPC exchanges: bounded instance
//! configuration, bounded stdin streaming, and bounded reply awaiting under [`CallBudget`].

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Map, Value, json};
use sha2::Digest as _;
use sw_compute::{Action, Clock, InstanceId, ProviderError, ProviderRefusal, reason};

use crate::availability::CallBudget;
use crate::frame::CallError;
use crate::remote::{CONFIGURE_TIMEOUT, Class, Link, Shared, Written, lock, not_running};
use crate::wire::{self, Bytes, PART, Part, WireStdin, method};

impl Shared {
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
            Ok(Ok(_)) => {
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
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    return Err(not_running(
                        action,
                        format!("its input was not sent: {error}"),
                    ));
                }
                Err(_) => {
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
        let answer = if budget.has_reply_bound() {
            let reply_left = budget.remaining_wait(clock);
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
