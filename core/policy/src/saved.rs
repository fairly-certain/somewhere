//! Saved-approval verdict helper: refuses any ask raised by a final statement, a higher
//! layer, or a statement that omits `Reply::Always`. A lent approval is judged the same way.

use sw_kernel_types::Reply;

use crate::{LayerName, PerResource, SavedPattern, ask_origin, uncovered};

/// What a saved pattern does to one resource's ask.
pub(crate) enum Verdict {
    Uncovered(&'static str),
    Final,
    OnceOnly,
    Below(LayerName),
    Satisfies,
}

pub(crate) fn judge(pattern: &SavedPattern, state: &PerResource<'_>) -> Verdict {
    if let Some(key) = uncovered(pattern, &state.question) {
        return Verdict::Uncovered(key);
    }
    judge_asks(pattern.scope, state)
}

/// What an approval of `scope` that covers the question does to one resource's ask: a saved
/// pattern's scope, or the layer of a lend (`crate::lend`).
pub(crate) fn judge_asks(scope: LayerName, state: &PerResource<'_>) -> Verdict {
    match ask_origin(&state.asks) {
        Some((_, true)) => Verdict::Final,
        Some((from, false)) if from.layer.rank() > scope.rank() => Verdict::Below(from.layer),
        _ if state.asks.iter().any(|a| {
            !a.statement
                .ask
                .as_ref()
                .is_some_and(|rule| rule.replies.contains(&Reply::Always))
        }) =>
        {
            Verdict::OnceOnly
        }
        _ => Verdict::Satisfies,
    }
}
