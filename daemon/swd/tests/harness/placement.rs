//! Placement through the real daemon: the claims of the Go gate
//! TestTwoAppliesForOneCapacityAdmitOnlyOnce that no family test can make, since they need
//! the MCP export's own route and a second process. The plan, the stale apply and the
//! refusal's words are the compute family's (`families/compute/tests`).

use serde_json::{Value, json};
use sw_harness::{Client, Config};

use crate::daemon::{self, BOUND, Daemon};
use crate::wiring::PLACEMENT;

/// The person applies and releases placements without being asked.
const APPROVALS: &str =
    "- {principal: \"*@*\", action: \"placement.*\", resources: [\"*\"], scope: user}\n";

/// A daemon over [`PLACEMENT`] once its start's read has shown `local` healthy in the
/// providers View, which a plan reads.
fn placing() -> Daemon {
    let daemon = Daemon::start(Config::new(PLACEMENT).approvals(APPROVALS));
    let client = daemon.client();
    let cursor = client.get("/v1/views/providers").expect("the View").json["cursor"]
        .as_str()
        .expect("a cursor")
        .to_owned();
    daemon::follow(
        &daemon.home,
        &format!("/v1/events?view=providers&after={cursor}"),
        "the providers View",
        BOUND,
        |_| {
            let rows = client.get("/v1/views/providers").expect("the View").json["rows"].clone();
            rows.as_array().is_some_and(|r| r.len() == 2) && rows[0]["current"]["health"] == "ok"
        },
    )
    .expect("the start's read");
    daemon
}

/// `placement.apply.v1` of `apply` under `key` through the MCP export, as `forge mcp call`
/// relays it: the call's result.
fn apply(client: &Client, apply: &Value, key: &str) -> Value {
    let call = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": sw_names::PLACEMENT_APPLY_V1, "arguments": apply,
        "_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
            "dev.fairlycertain.somewhere/key": key,
        },
    }});
    let answer = client
        .send_with(
            "POST",
            "/v1/mcp",
            &call,
            &[
                ("Accept", "application/json, text/event-stream"),
                ("MCP-Protocol-Version", "2026-07-28"),
                ("Mcp-Method", "tools/call"),
                ("Mcp-Name", sw_names::PLACEMENT_APPLY_V1),
            ],
        )
        .expect("the MCP export answers");
    assert_eq!(answer.status, 200, "{}", answer.text);
    answer.json["result"].clone()
}

/// A plan for `memory_mib`, which records nothing.
fn plan(client: &Client, memory_mib: u64) -> Value {
    let plan = client
        .post("/v1/placements/plan", &json!({ "memory_mib": memory_mib }))
        .expect("the plan route answers");
    assert_eq!(plan.status, 200, "{}", plan.text);
    plan.json
}

/// Two applies of plans read at one placement Generation, sent at once to the MCP export,
/// admit exactly once, and the placements View holds the one admission. A second daemon,
/// with no federation, owns none of the first's instances: an apply of the first's plan sent
/// to it is refused, and its placements View stays empty. Was
/// TestTwoAppliesForOneCapacityAdmitOnlyOnce, with the providers View row of
/// `an_instances_placement_capacity_reaches_the_providers_view_and_the_plan`.
#[test]
fn two_applies_raced_through_the_mcp_export_admit_once_and_only_at_the_owner() {
    let daemon = placing();
    let client = daemon.client();
    let plans = [plan(&client, 2048), plan(&client, 2048)];
    for p in &plans {
        assert_eq!(p["selected"]["instance"], "local", "{p}");
    }
    // The two are sent at once, not forced to overlap: the loser meets the winner's Lease
    // or, when the winner has already settled, its moved Generation.
    let results: Vec<Value> = std::thread::scope(|s| {
        let racing: Vec<_> = plans
            .iter()
            .zip(["apply-a", "apply-b"])
            .map(|(p, key)| {
                let client = client.clone();
                s.spawn(move || apply(&client, &p["apply"], key))
            })
            .collect();
        racing.into_iter().map(|r| r.join().unwrap()).collect()
    });
    let text = |r: &Value| r["content"][0]["text"].as_str().map(str::to_owned);
    let admitted = |r: &Value| text(r).is_some_and(|t| t.contains("Admitted 2048 MiB on local"));
    let mut outcomes: Vec<_> = results
        .iter()
        .map(|r| (r["isError"] == true, admitted(r)))
        .collect();
    outcomes.sort_unstable();
    assert_eq!(outcomes, [(false, true), (true, false)], "{results:#?}");
    let reason = |r: &Value| r["_meta"]["dev.fairlycertain.somewhere/error"]["reason"].clone();
    let loser = results.iter().find(|r| r["isError"] == true).map(reason);
    assert!(
        matches!(loser, Some(Value::String(r)) if r == "SW_LEASE_HELD" || r == "SW_PLACEMENT_STALE"),
        "the loser's reason: {results:#?}"
    );
    // Sent again once the first settled, a plan read at Generation 0 is stale, and a new
    // plan finds no capacity left.
    let again = apply(&client, &plans[1]["apply"], "apply-again");
    assert_eq!(reason(&again), "SW_PLACEMENT_STALE", "{again}");
    let full = plan(&client, 2048);
    assert!(full["selected"].is_null(), "{full}");
    assert_eq!(
        full["candidates"][0]["reasons"][0]["code"], "capacity",
        "{full}"
    );
    let ledger = client.get("/v1/views/placements").unwrap().json["rows"].clone();
    assert_eq!(ledger.as_array().map(Vec::len), Some(1), "{ledger}");
    assert_eq!(ledger[0]["current"]["reserved_mib"], 2048, "{ledger}");
    assert_eq!(ledger[0]["current"]["generation"], 1, "{ledger}");

    let other = placing();
    let elsewhere = apply(
        &other.client(),
        &plan(&client, 1024)["apply"],
        "apply-elsewhere",
    );
    assert!(
        !admitted(&elsewhere) && text(&elsewhere).is_some_and(|t| t.contains("owns that instance")),
        "the other daemon admitted the first's capacity: {elsewhere}"
    );
    let rows = other.client().get("/v1/views/placements").unwrap();
    let held = rows.json["rows"].as_array().map_or(0, Vec::len);
    assert_eq!(held, 0, "the other daemon's placements: {}", rows.text);
}
