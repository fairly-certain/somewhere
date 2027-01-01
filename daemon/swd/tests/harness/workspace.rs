//! The workspace family through the real daemon: the composition root registers it over the
//! harness's checkouts, and a machine named by its bare name is the workspace the machines
//! family's row names. The turn under the writer Lease, the revert and the refusals are the
//! family's (`families/workspace/tests`).

use serde_json::json;
use sw_harness::Config;

use crate::daemon::{self, BOUND, Daemon};

/// A running fake machine on the instance `apple` whose `app` checkout holds two files.
const CHECKOUT: &str = "fleet:\n  local_name: gate\ninstances:\n  - id: apple\n    kind: fake\n    configuration:\n      resources:\n        - {name: int-9313, state: running}\n      checkouts:\n        - machine: int-9313\n          repository: app\n          revision: 4f1c2e9\n          files: {pom.xml: \"junit 4.13\", src/Billing.java: \"class Billing {}\"}\n";

/// The person edits workspaces without being asked.
const APPROVALS: &str =
    "- {principal: \"*@*\", action: \"workspace.*\", resources: [\"*\"], scope: user}\n";

/// `forged` registers the workspace family over the fake instance's checkout: an edit naming
/// the machine `int-9313` by its bare name, once the start's read has listed it, steps the
/// workspace the machines View names, `ws:apple/int-9313#app`, to Generation 1 and writes the
/// checkout's file; its revert puts the file back from the checkout's revision. Was
/// TestTwoDelegatedRunsEditOneCheckoutInTurnUnderLeases, its wiring.
#[test]
fn an_edit_by_a_bare_machine_name_steps_the_workspace_the_machines_view_names() {
    let daemon = Daemon::start(Config::new(CHECKOUT).approvals(APPROVALS));
    let client = daemon.client();
    let cursor = client.get("/v1/views/machines").unwrap().json["cursor"]
        .as_str()
        .expect("a cursor")
        .to_owned();
    daemon::follow(
        &daemon.home,
        &format!("/v1/events?view=machines&after={cursor}"),
        "the machines View",
        BOUND,
        |_| {
            let rows = client.get("/v1/views/machines").unwrap().json["rows"].clone();
            rows.as_array().is_some_and(|r| {
                r.iter().any(|r| {
                    let row = &r["current"];
                    row["machine"] == "apple/int-9313"
                        && row["provider_instance"] == "apple"
                        && row["fleet"]["provider"] == "fake"
                })
            })
        },
    )
    .unwrap();
    let core = daemon.home.core().expect("the client core opens");
    let submitted = core
        .submit(
            sw_names::WORKSPACE_EDIT_V1.into(),
            json!({"machine": "int-9313", "repository": "app", "command": ["write", "pom.xml", "junit 5.10"]})
                .to_string(),
            Some("edit-deps".into()),
        )
        .expect("the edit is submitted");
    let edit = submitted.operation.expect("an accepted Operation").id;
    assert_eq!(
        daemon::settled(&daemon.home, &edit, BOUND).unwrap(),
        "succeeded"
    );
    let op = client.get(&format!("/v1/operations/{edit}")).unwrap();
    assert_eq!(
        op.json["result"]["workspace"], "ws:apple/int-9313#app",
        "{}",
        op.text
    );
    assert_eq!(op.json["result"]["generation"], 1, "{}", op.text);
    let file = daemon
        .control()
        .get("/checkout?instance=apple&machine=int-9313&repository=app&path=pom.xml")
        .unwrap();
    assert_eq!(file.json["content"], "junit 5.10", "{}", file.text);

    // The revert of that step reads the checkout's revision and writes it back.
    let reverted = core
        .submit(
            sw_names::WORKSPACE_REVERT_V1.into(),
            json!({"machine": "int-9313", "repository": "app", "operation": edit}).to_string(),
            Some("revert-deps".into()),
        )
        .expect("the revert is submitted")
        .operation
        .expect("an accepted Operation")
        .id;
    let state = daemon::settled(&daemon.home, &reverted, BOUND).unwrap();
    assert_eq!(state, "succeeded");
    let file = daemon
        .control()
        .get("/checkout?instance=apple&machine=int-9313&repository=app&path=pom.xml")
        .unwrap();
    assert_eq!(file.json["content"], "junit 4.13", "{}", file.text);
}
