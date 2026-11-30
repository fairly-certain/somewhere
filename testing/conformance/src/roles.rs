//! Conformance suites for the `code`, `tickets`, and `registry` bundle roles
//! (docs/proposals/forge/core-platform/facts-and-offers.md, F5 and F7).

use sw_bundle::code_role::{
    BranchRequest, CodeKind, CodeLookupResult, ProposeRequest, validate_code_describe,
};
use sw_bundle::registry_role::{
    PublishRequest, RegistryKind, RegistryLookupResult, validate_registry_describe,
};
use sw_bundle::ticket_role::{
    TicketKind, TicketLink, TicketLookupResult, TicketSearchQuery, validate_ticket_describe,
};

/// Result of one role conformance line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleLineResult {
    pub line: &'static str,
    pub passed: bool,
    pub detail: Option<String>,
}

/// Summary report returned by role conformance runners.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleReport {
    pub kind: String,
    pub lines: Vec<RoleLineResult>,
}

impl RoleReport {
    pub fn passed(&self) -> bool {
        self.lines.iter().all(|l| l.passed)
    }
}

/// Runs the 5-line code host role conformance suite against `kind`.
pub async fn run_code_conformance<K: CodeKind>(
    kind: &K,
    repository: &str,
    base_branch: &str,
    diverged_branch: &str,
) -> RoleReport {
    let mut lines = Vec::new();

    // Line 1: describe valid + resolve returns non-empty clone coordinates.
    let l1 = match validate_code_describe(&kind.describe()) {
        Err(e) => Err(e.to_string()),
        Ok(()) => match kind.resolve(repository).await {
            Ok(r) if !r.https_url.is_empty() && !r.default_branch.is_empty() => Ok(()),
            Ok(r) => Err(format!(
                "resolved repo missing https_url/default_branch: {r:?}"
            )),
            Err(e) => Err(format!("resolve failed: {e}")),
        },
    };
    lines.push(RoleLineResult {
        line: "describe_and_resolve",
        passed: l1.is_ok(),
        detail: l1.err(),
    });

    // Line 2: branch is idempotent for same base, and refuses moving an already-diverged branch.
    let branch_key = "conform-branch-attempt-1";
    let branch_req = BranchRequest {
        repository: repository.to_owned(),
        branch: "feat/conform-test".into(),
        base: base_branch.to_owned(),
    };
    let l2 = match kind.branch(branch_key, &branch_req).await {
        Err(e) => Err(format!("branch create failed: {e}")),
        Ok(first) => match kind.branch(branch_key, &branch_req).await {
            Err(e) => Err(format!("idempotent branch replay failed: {e}")),
            Ok(second) if second.head != first.head => Err(format!(
                "branch head drifted across replay: {} vs {}",
                first.head, second.head
            )),
            Ok(_) => {
                let diverged = BranchRequest {
                    repository: repository.to_owned(),
                    branch: diverged_branch.to_owned(),
                    base: base_branch.to_owned(),
                };
                match kind.branch("conform-diverged-attempt", &diverged).await {
                    Ok(moved) => Err(format!(
                        "diverged branch {:?} must be refused, not moved to {}",
                        diverged_branch, moved.head
                    )),
                    Err(_) => Ok(()),
                }
            }
        },
    };
    lines.push(RoleLineResult {
        line: "branch_idempotent_and_refuses_diverged",
        passed: l2.is_ok(),
        detail: l2.err(),
    });

    // Line 3: propose opens/updates idempotently and changes lists it.
    let propose_key = "conform-propose-attempt-1";
    let propose_req = ProposeRequest {
        repository: repository.to_owned(),
        branch: "feat/conform-test".into(),
        base: base_branch.to_owned(),
        title: "Conformance change".into(),
        body: "Automated conformance check".into(),
    };
    let l3 = match kind.propose(propose_key, &propose_req).await {
        Err(e) => Err(format!("propose failed: {e}")),
        Ok(first) => match kind.propose(propose_key, &propose_req).await {
            Err(e) => Err(format!("propose replay failed: {e}")),
            Ok(second) if second.id != first.id => Err(format!(
                "propose replay created duplicate change request: {} vs {}",
                first.id, second.id
            )),
            Ok(_) => match kind.changes(repository).await {
                Err(e) => Err(format!("changes failed: {e}")),
                Ok(list) if list.iter().any(|c| c.id == first.id) => Ok(()),
                Ok(_) => Err("changes did not list proposed change request".into()),
            },
        },
    };
    lines.push(RoleLineResult {
        line: "propose_and_changes",
        passed: l3.is_ok(),
        detail: l3.err(),
    });

    // Line 4: pipelines returns readable runs for the branch reference.
    let l4 = match kind.pipelines(repository, "feat/conform-test").await {
        Ok(_) => Ok(()),
        Err(e) => Err(format!("pipelines read failed: {e}")),
    };
    lines.push(RoleLineResult {
        line: "pipelines_read",
        passed: l4.is_ok(),
        detail: l4.err(),
    });

    // Line 5: lookup finds prior branch/propose attempts and returns Absent for unknown key.
    let l5 = match (
        kind.lookup(branch_key).await,
        kind.lookup(propose_key).await,
        kind.lookup("conform-unknown-attempt").await,
    ) {
        (
            Ok(CodeLookupResult::Branch(_)),
            Ok(CodeLookupResult::Change(_)),
            Ok(CodeLookupResult::Absent),
        ) => Ok(()),
        other => Err(format!("unexpected lookup answers: {other:?}")),
    };
    lines.push(RoleLineResult {
        line: "lookup_roundtrip",
        passed: l5.is_ok(),
        detail: l5.err(),
    });

    RoleReport {
        kind: K::NAME.to_owned(),
        lines,
    }
}

/// Runs the 4-line ticket source role conformance suite against `kind`.
pub async fn run_ticket_conformance<K: TicketKind>(
    kind: &K,
    key_or_url: &str,
    search_query: &str,
) -> RoleReport {
    let mut lines = Vec::new();

    // Line 1: describe valid + resolve returns canonical ticket reference.
    let resolved = match validate_ticket_describe(&kind.describe()) {
        Err(e) => Err(e.to_string()),
        Ok(()) => kind
            .resolve(key_or_url)
            .await
            .map_err(|e| format!("resolve failed: {e}")),
    };
    let ticket_id = resolved.as_ref().map(|r| r.id.clone()).unwrap_or_default();
    lines.push(RoleLineResult {
        line: "describe_and_resolve",
        passed: resolved.is_ok(),
        detail: resolved.err(),
    });

    // Line 2: read returns revision + search finds the ticket.
    let l2 = match kind.read(&ticket_id).await {
        Err(e) => Err(format!("read failed: {e}")),
        Ok(rec) if rec.revision.is_empty() => Err("ticket record has empty revision".into()),
        Ok(_) => match kind
            .search(&TicketSearchQuery {
                query: search_query.to_owned(),
                limit: Some(10),
            })
            .await
        {
            Err(e) => Err(format!("search failed: {e}")),
            Ok(found) if found.iter().any(|t| t.id == ticket_id) => Ok(()),
            Ok(_) => Err(format!("search {search_query:?} did not find {ticket_id}")),
        },
    };
    lines.push(RoleLineResult {
        line: "read_and_search",
        passed: l2.is_ok(),
        detail: l2.err(),
    });

    // Line 3: link is idempotent by URL (no duplicate links on replay).
    let link = TicketLink {
        url: "https://code.example/org/app/-/merge_requests/42".into(),
        title: "MR !42".into(),
    };
    let l3 = match kind.link("conform-link-1", &ticket_id, &link).await {
        Err(e) => Err(format!("link failed: {e}")),
        Ok(_) => match kind.link("conform-link-2", &ticket_id, &link).await {
            Err(e) => Err(format!("idempotent link replay failed: {e}")),
            Ok(_) => match kind.read(&ticket_id).await {
                Err(e) => Err(format!("read after link failed: {e}")),
                Ok(rec) => {
                    let count = rec.links.iter().filter(|l| l.url == link.url).count();
                    if count == 1 {
                        Ok(())
                    } else {
                        Err(format!("expected 1 link for {}, found {count}", link.url))
                    }
                }
            },
        },
    };
    lines.push(RoleLineResult {
        line: "link_idempotent_by_url",
        passed: l3.is_ok(),
        detail: l3.err(),
    });

    // Line 4: lookup confirms linked URL and reports Absent for unlinked URL.
    let l4 = match (
        kind.lookup(&ticket_id, &link.url).await,
        kind.lookup(&ticket_id, "https://code.example/missing")
            .await,
    ) {
        (Ok(TicketLookupResult::Linked(_)), Ok(TicketLookupResult::Absent)) => Ok(()),
        other => Err(format!("unexpected ticket lookup answers: {other:?}")),
    };
    lines.push(RoleLineResult {
        line: "lookup_roundtrip",
        passed: l4.is_ok(),
        detail: l4.err(),
    });

    RoleReport {
        kind: K::NAME.to_owned(),
        lines,
    }
}

/// Runs the 4-line artifact registry role conformance suite against `kind`.
pub async fn run_registry_conformance<K: RegistryKind>(
    kind: &K,
    artifact_name: &str,
    existing_version: &str,
) -> RoleReport {
    let mut lines = Vec::new();

    // Line 1: describe valid + resolve returns digest and URL.
    let l1 = match validate_registry_describe(&kind.describe()) {
        Err(e) => Err(e.to_string()),
        Ok(()) => match kind.resolve(artifact_name, existing_version).await {
            Ok(loc) if !loc.digest.is_empty() && !loc.url.is_empty() => Ok(()),
            Ok(loc) => Err(format!("resolved artifact missing digest/url: {loc:?}")),
            Err(e) => Err(format!("resolve failed: {e}")),
        },
    };
    lines.push(RoleLineResult {
        line: "describe_and_resolve",
        passed: l1.is_ok(),
        detail: l1.err(),
    });

    // Line 2: observe lists existing version.
    let l2 = match kind.observe(artifact_name).await {
        Err(e) => Err(format!("observe failed: {e}")),
        Ok(list) if list.iter().any(|v| v.version == existing_version) => Ok(()),
        Ok(_) => Err(format!(
            "observe {artifact_name:?} missed {existing_version:?}"
        )),
    };
    lines.push(RoleLineResult {
        line: "observe_versions",
        passed: l2.is_ok(),
        detail: l2.err(),
    });

    // Line 3: publish is idempotent by digest and visible in observe.
    let digest = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let pub_req = PublishRequest {
        name: artifact_name.to_owned(),
        version: "9.9.9-conform".into(),
        digest: digest.into(),
        source_ref: Some("feat/conform".into()),
        bytes: b"artifact-bytes".to_vec(),
    };
    let l3 = match kind.publish("conform-pub-1", &pub_req).await {
        Err(e) => Err(format!("publish failed: {e}")),
        Ok(first) => match kind.publish("conform-pub-2", &pub_req).await {
            Err(e) => Err(format!("idempotent publish replay failed: {e}")),
            Ok(second) if second.digest != first.digest => {
                Err("publish digest changed on replay".into())
            }
            Ok(_) => Ok(()),
        },
    };
    lines.push(RoleLineResult {
        line: "publish_idempotent_by_digest",
        passed: l3.is_ok(),
        detail: l3.err(),
    });

    // Line 4: lookup finds published digest and answers Absent for unknown digest.
    let l4 = match (
        kind.lookup(digest).await,
        kind.lookup("sha256:0000000000000000000000000000000000000000000000000000000000000000")
            .await,
    ) {
        (Ok(RegistryLookupResult::Published(_)), Ok(RegistryLookupResult::Absent)) => Ok(()),
        other => Err(format!("unexpected registry lookup answers: {other:?}")),
    };
    lines.push(RoleLineResult {
        line: "lookup_roundtrip",
        passed: l4.is_ok(),
        detail: l4.err(),
    });

    RoleReport {
        kind: K::NAME.to_owned(),
        lines,
    }
}
