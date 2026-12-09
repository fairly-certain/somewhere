//! Startup and recurring schedule submission on [`Daemon`].

use std::collections::{BTreeMap, BTreeSet};

use sw_kernel::{
    CapabilityName, ContextId, Intent, IntentKey, OperationIntent, Principal, Scope, Submitted,
    reason as kernel_reason,
};

use crate::daemon::Daemon;
use crate::error::CoreError;

impl Daemon {
    /// Submits the composition's start reads as this daemon, each keyed by this epoch, and
    /// answers what each was answered. A read refused or already accepted under its key is
    /// reported, never retried here: the log holds what it holds.
    pub async fn submit_start_reads(
        &self,
        reads: &[crate::compose::StartRead],
    ) -> Vec<(String, Result<Submitted, CoreError>)> {
        let epoch = self.shared.info.epoch.get();
        self.submit_reads(reads, |name| format!("start-{epoch}-{name}"))
            .await
    }

    /// Submits the recurring reads the daemon follows as itself, each under the key
    /// `schedule-<name>`, which a restarted daemon finds the same Operation by. If an
    /// earlier schedule Operation has already settled (for example `faulted` before a
    /// daemon upgrade), or if its payload/capability changed across a daemon upgrade
    /// (`SW_INTENT_PAYLOAD_MISMATCH`), the superseded live Operation is cancelled and a
    /// live successor is started under `schedule-<name>-r<N>`.
    pub async fn submit_schedules(
        &self,
        reads: &[crate::compose::StartRead],
    ) -> Vec<(String, Result<Submitted, CoreError>)> {
        self.submit_schedules_with_contexts(reads, &BTreeMap::new())
            .await
    }

    /// Submits recurring reads, scoping each schedule whose name appears in `contexts` to its
    /// configured [`ContextId`] (defaulting to [`ContextId::default()`] when omitted).
    pub async fn submit_schedules_with_contexts(
        &self,
        reads: &[crate::compose::StartRead],
        contexts: &BTreeMap<String, ContextId>,
    ) -> Vec<(String, Result<Submitted, CoreError>)> {
        let mut answers = Vec::with_capacity(reads.len());
        for read in reads {
            let context = contexts.get(&read.name).cloned().unwrap_or_default();
            let answer = self.submit_live_schedule(read, context).await;
            answers.push((read.name.clone(), answer));
        }
        answers
    }

    /// Cancels any live daemon-owned recurring schedules for `capability` whose `ContextId` is
    /// no longer present in `active_contexts` (lifecycle cleanup on Context removal).
    /// Returns an error if live schedule enumeration or any non-settled cancellation delivery fails.
    pub async fn cancel_orphaned_context_schedules(
        &self,
        capability: &CapabilityName,
        active_contexts: &BTreeSet<ContextId>,
    ) -> Result<usize, String> {
        let principal = Principal::Daemon(self.shared.info.id);
        let cap = capability.clone();
        let owner = principal.clone();
        let live = self
            .call(move |kernel, _| kernel.live_schedules_for(&cap, &owner))
            .await
            .map_err(|e| format!("list live schedules for {capability}: {e}"))?;
        let mut cancelled = 0usize;
        let mut errors = Vec::new();
        for (op_id, ctx) in live {
            if active_contexts.contains(&ctx) {
                continue;
            }
            let cancel_key = IntentKey::new(format!("remove-ctx-{op_id}"))
                .map_err(|e| format!("cancel key for {op_id}: {e}"))?;
            match self
                .deliver(
                    op_id,
                    OperationIntent::Cancel { key: cancel_key },
                    principal.clone(),
                )
                .await
            {
                Ok(_) => cancelled += 1,
                Err(err) => {
                    let already_settled = self
                        .operation(op_id)
                        .await
                        .ok()
                        .flatten()
                        .is_some_and(|op| op.record.settled());
                    if !already_settled {
                        errors.push(format!("{op_id} ({ctx}): {err}"));
                    }
                }
            }
        }
        if !errors.is_empty() {
            return Err(format!(
                "cancel orphaned {capability} schedules failed: {}",
                errors.join("; ")
            ));
        }
        Ok(cancelled)
    }

    async fn submit_live_schedule(
        &self,
        read: &crate::compose::StartRead,
        context: ContextId,
    ) -> Result<Submitted, CoreError> {
        const MAX_REPLACEMENTS: u32 = 1024;
        let principal = Principal::Daemon(self.shared.info.id);
        for rev in 0..=MAX_REPLACEMENTS {
            let raw_key = if rev == 0 {
                format!("schedule-{}", read.name)
            } else {
                format!("schedule-{}-r{rev}", read.name)
            };
            let key = IntentKey::new(raw_key.clone()).map_err(|e| CoreError::Failed {
                reason: kernel_reason::SW_INTENT_KEY.to_string(),
                message: e.to_string(),
            })?;
            let answer = match self
                .submit(Intent {
                    principal: principal.clone(),
                    delegation: None,
                    parent: None,
                    key: key.clone(),
                    capability: read.capability.clone(),
                    arguments: read.arguments.clone(),
                    expires: None,
                    preconditions: Vec::new(),
                    context: context.clone(),
                })
                .await
            {
                Ok(answer) => answer,
                Err(CoreError::Refused(refusal))
                    if refusal.reason == kernel_reason::SW_INTENT_PAYLOAD_MISMATCH =>
                {
                    self.cancel_superseded_schedule(&principal, &context, &key, &raw_key)
                        .await;
                    continue;
                }
                Err(err) => return Err(err),
            };
            let Submitted::Existing { operation } = answer else {
                return Ok(answer);
            };
            let settled = self
                .operation(operation)
                .await
                .ok()
                .flatten()
                .is_some_and(|op| op.record.settled());
            if !settled {
                return Ok(answer);
            }
        }
        Err(CoreError::Failed {
            reason: kernel_reason::SW_INTENT_KEY.to_string(),
            message: format!(
                "schedule {} exceeded {MAX_REPLACEMENTS} settled replacements",
                read.name
            ),
        })
    }

    /// Best-effort cancellation of a live recurring schedule whose key now collides with an
    /// upgraded daemon's changed payload/capability, so the superseded schedule stops running
    /// once its replacement `-r<N>` takes over.
    async fn cancel_superseded_schedule(
        &self,
        principal: &Principal,
        context: &ContextId,
        key: &IntentKey,
        raw_key: &str,
    ) {
        let Ok(Some(old_id)) = self
            .by_key(
                Scope::root_in(context.clone(), principal.clone()),
                key.clone(),
            )
            .await
        else {
            return;
        };
        let is_live = self
            .operation(old_id)
            .await
            .ok()
            .flatten()
            .is_some_and(|op| !op.record.settled());
        if !is_live {
            return;
        }
        let Ok(cancel_key) = IntentKey::new(format!("supersede-{raw_key}")) else {
            return;
        };
        if let Err(error) = self
            .deliver(
                old_id,
                OperationIntent::Cancel { key: cancel_key },
                principal.clone(),
            )
            .await
        {
            tracing::debug!(
                operation = %old_id,
                key = raw_key,
                %error,
                "could not cancel superseded schedule before advancing revision"
            );
        }
    }

    async fn submit_reads(
        &self,
        reads: &[crate::compose::StartRead],
        key_of: impl Fn(&str) -> String,
    ) -> Vec<(String, Result<Submitted, CoreError>)> {
        let mut answers = Vec::with_capacity(reads.len());
        for read in reads {
            let key = key_of(&read.name);
            let answer = match IntentKey::new(key) {
                Ok(key) => {
                    self.submit(Intent {
                        principal: Principal::Daemon(self.shared.info.id),
                        delegation: None,
                        parent: None,
                        key,
                        capability: read.capability.clone(),
                        arguments: read.arguments.clone(),
                        expires: None,
                        preconditions: Vec::new(),
                        context: Default::default(),
                    })
                    .await
                }
                Err(e) => Err(CoreError::Failed {
                    reason: kernel_reason::SW_INTENT_KEY.to_string(),
                    message: e.to_string(),
                }),
            };
            answers.push((read.name.clone(), answer));
        }
        answers
    }
}
