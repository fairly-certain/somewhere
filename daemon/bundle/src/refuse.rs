//! [`Refuser`]: tells a provider [`Session`](crate::Session)'s waiting calls that no process
//! will serve again, as when the daemon gives way and its module host starts no bundle.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Weak};

use crate::remote::Shared;

/// Tells a [`Session`]'s waiting calls that no process will serve again, without holding
/// the session: the session's own wake callback holds one.
#[derive(Clone)]
pub struct Refuser(Weak<Shared>);

impl Refuser {
    pub(crate) fn of(shared: &Arc<Shared>) -> Self {
        Refuser(Arc::downgrade(shared))
    }
}

impl std::fmt::Debug for Refuser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Refuser").finish_non_exhaustive()
    }
}

impl Refuser {
    /// Every call waiting for a process, and every later one that finds none, answers
    /// "not running" now; a process that attaches again serves as before.
    pub fn refuse_waiting(&self) {
        if let Some(shared) = self.0.upgrade() {
            shared.refusing.store(true, Ordering::SeqCst);
            // Wakes every call waiting in `link` to read the flag.
            shared.link.send_modify(|_| {});
        }
    }
}

/// Why a call found no process of `shared`'s bundle to serve it within `left`.
pub(crate) fn no_process(shared: &Shared, left: std::time::Duration) -> String {
    let bundle = &shared.provider.bundle;
    if shared.refusing.load(Ordering::SeqCst) {
        format!("the daemon is giving way and starts no process of the {bundle} bundle again")
    } else {
        format!(
            "no process of the {bundle} bundle serves within {} s",
            left.as_secs()
        )
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use crate::remote::tests::{asks, dead, session, waits};

    /// A call waiting for a process when the daemon gives way answers at once: the module
    /// host starts no process again, and a call left waiting held give-way until its own
    /// deadline, up to 600 s, so systemd killed the daemon at its stop timeout (28 November
    /// 2026). A process that attaches afterwards serves again.
    #[tokio::test]
    async fn a_call_waiting_for_a_process_answers_once_the_waiting_is_refused() {
        let session = session();
        let _asked = asks(&session);
        let mut call = Box::pin(session.shared.link(Duration::from_secs(600), None));
        assert!(waits(&mut call).await, "a call found a process");
        session.refuser().refuse_waiting();
        // One poll answers: the refusal wakes the waiting call, which then finds none.
        let answered = tokio::select! {
            biased;
            found = &mut call => Some(found),
            () = std::future::ready(()) => None,
        };
        assert!(
            matches!(answered, Some(None)),
            "the waiting call did not answer at once"
        );
        let mut later = Box::pin(session.shared.link(Duration::from_secs(600), None));
        let later = tokio::select! {
            biased;
            found = &mut later => Some(found),
            () = std::future::ready(()) => None,
        };
        assert!(matches!(later, Some(None)), "a later call waited");
        let epoch = dead(&session).await;
        assert!(
            session
                .shared
                .link(Duration::ZERO, None)
                .await
                .is_some_and(|l| l.epoch == epoch),
            "a process that attached again does not serve"
        );
    }
}
