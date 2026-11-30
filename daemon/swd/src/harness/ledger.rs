//! The control socket's ledger read with `until`: the effects of a fake's truth ledger, once
//! those of the named actions reach a count.

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::json;
use sw_compute::{Action, Faults};
use sw_family_machines::stages::Stage;

use super::{Answer, Control, refused};

/// How long a ledger read with `until` waits for its count before it answers the ledger as
/// it stands: a failure deadline below a client's request timeout, not a delay.
const LEDGER_BOUND: std::time::Duration = std::time::Duration::from_secs(20);

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LedgerQuery {
    instance: String,
    /// Waits until the effects of `of` add up to at least this many, up to [`LEDGER_BOUND`].
    until: Option<usize>,
    /// The actions `until` adds up, comma-separated; every action the ledger answers when
    /// none.
    of: Option<String>,
}

/// The fake's truth ledger: the effects of each action and lifecycle stage. With `until`, the
/// read waits for the effects of `of` to reach that count ([`reached`]) and answers
/// whether they did in `reached`.
pub(super) async fn read(
    State(control): State<Control>,
    Query(query): Query<LedgerQuery>,
) -> Answer {
    let Some(faults) = control
        .fakes
        .get(&query.instance)
        .and_then(|i| i.faults.clone())
    else {
        return refused(
            StatusCode::NOT_FOUND,
            format!("no fake instance {}", query.instance),
        );
    };
    let reached = reached(&query, faults.as_ref(), &control.effected).await;
    let effects = counts(faults.as_ref());
    (
        StatusCode::OK,
        Json(json!({"instance": query.instance, "effects": effects, "reached": reached})),
    )
}

/// The effects of each action and lifecycle stage the fake performed.
fn counts(faults: &dyn Faults) -> BTreeMap<String, usize> {
    let stages = Stage::ALL.map(|s| format!("stage.{s}"));
    [
        "start",
        "stop",
        "checkpoint",
        "create",
        "delete",
        "allocate",
        "write",
    ]
    .into_iter()
    .chain(stages.iter().map(String::as_str))
    .map(|a| {
        let n = faults.effects(&Action::named(a.to_owned())).unwrap_or(0);
        (a.to_owned(), n)
    })
    .collect()
}

/// With `until`, waits, woken by each effect any fake records, for the effects of `of` to
/// add up to it, at most [`LEDGER_BOUND`]; answers whether they did. Without, answers true.
async fn reached(
    query: &LedgerQuery,
    faults: &dyn Faults,
    effected: &tokio::sync::watch::Sender<u64>,
) -> bool {
    let Some(until) = query.until else {
        return true;
    };
    let of: Option<Vec<&str>> = query.of.as_deref().map(|o| o.split(',').collect());
    let sum = || -> usize {
        counts(faults)
            .iter()
            .filter(|(a, _)| of.as_ref().is_none_or(|of| of.contains(&a.as_str())))
            .map(|(_, n)| n)
            .sum()
    };
    // Subscribed before the first count, so an effect after it is never missed.
    let mut changed = effected.subscribe();
    let waited = tokio::time::timeout(LEDGER_BOUND, async {
        while sum() < until {
            if changed.changed().await.is_err() {
                break;
            }
        }
    })
    .await;
    waited.is_ok() && sum() >= until
}
