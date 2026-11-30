//! Startup and recurring schedule submission on [`Daemon`].

use sw_kernel::{Intent, IntentKey, Principal, Submitted, reason as kernel_reason};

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
    /// daemon upgrade), a live successor is started under `schedule-<name>-r<N>`.
    pub async fn submit_schedules(
        &self,
        reads: &[crate::compose::StartRead],
    ) -> Vec<(String, Result<Submitted, CoreError>)> {
        let mut answers = Vec::with_capacity(reads.len());
        for read in reads {
            let answer = self.submit_live_schedule(read).await;
            answers.push((read.name.clone(), answer));
        }
        answers
    }

    async fn submit_live_schedule(
        &self,
        read: &crate::compose::StartRead,
    ) -> Result<Submitted, CoreError> {
        const MAX_REPLACEMENTS: u32 = 1024;
        for rev in 0..=MAX_REPLACEMENTS {
            let raw_key = if rev == 0 {
                format!("schedule-{}", read.name)
            } else {
                format!("schedule-{}-r{rev}", read.name)
            };
            let key = IntentKey::new(raw_key).map_err(|e| CoreError::Failed {
                reason: kernel_reason::SW_INTENT_KEY.to_string(),
                message: e.to_string(),
            })?;
            let answer = self
                .submit(Intent {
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
                .await?;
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
