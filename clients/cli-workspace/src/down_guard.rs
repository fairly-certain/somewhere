//! Fail-closed dirty-workspace guard and checkout root matching for `sw down`.

use std::collections::HashMap;
use std::path::Path;

use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::daemon::DaemonClient;
use sw_client_cli_core::error::{CliError, CliResult};

use crate::helpers::{
    discover_somewhere_toml, is_forbidden_project_root, machine_bare_name, machine_id,
    machine_provider, machine_state, read_machine_rows, read_view_unwrapped, sanitize_machine_name,
    submit_and_follow_json,
};

const WORKSPACE_CHECKOUT_CLAIM_TYPE: &str = "workspace.checkout";

fn resource_id(row: &Value) -> &str {
    row.pointer("/resource/id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("")
}

fn display_machine_id(row: &Value) -> String {
    let provider = machine_provider(row);
    let bare = machine_bare_name(row);
    if !provider.is_empty() && !bare.is_empty() {
        format!("{provider}/{bare}")
    } else {
        machine_id(row).to_owned()
    }
}

/// Modern rows can be probed by the same qualified name the delete will use.
/// With an older kind-qualified row, prefer the row's resource ID.
pub(crate) fn observer_machine_selector(row: &Value) -> Option<&str> {
    let written = machine_id(row).trim();
    let resource = resource_id(row);
    let canonical = written
        .split_once('/')
        .is_some_and(|(id, _)| id == machine_provider(row));
    let selector = if canonical || resource.is_empty() {
        written
    } else {
        resource
    };
    (!selector.is_empty()).then_some(selector)
}

pub(crate) fn observer_selector_matches_row(selector: &str, row: &Value) -> bool {
    let resource = resource_id(row);
    let machine = row
        .get("machine")
        .and_then(Value::as_str)
        .unwrap_or(resource);
    let bare = machine.rsplit_once('/').map_or(machine, |(_, n)| n);
    !selector.is_empty() && [resource, machine, bare].contains(&selector)
}

pub(crate) fn resolve_expected_checkout_roots(
    client: &DaemonClient,
    dir: Option<&Path>,
    row: &Value,
) -> CliResult<Vec<String>> {
    let mut roots = Vec::new();
    let claims = read_view_unwrapped(client, "claims", &HashMap::new())?;
    for obj in &claims {
        if is_stale_or_ended_claim(obj)
            || obj.get("type").and_then(Value::as_str) != Some(WORKSPACE_CHECKOUT_CLAIM_TYPE)
            || !claim_matches_machine(obj, row)
        {
            continue;
        }
        if let Some(root) = extract_checkout_root(obj.get("object"))
            && !roots.contains(&root)
        {
            roots.push(root);
        }
    }
    if roots.is_empty() {
        let owned_cwd;
        let work_dir = match dir {
            Some(d) => Some(d),
            None => {
                owned_cwd = std::env::current_dir().ok();
                owned_cwd.as_deref()
            }
        };
        if let Some(wd) = work_dir
            && !is_forbidden_project_root(wd)
            && let Some((proj_root, manifest_path)) = discover_somewhere_toml(wd)
        {
            let manifest_root = std::fs::read_to_string(&manifest_path)
                .ok()
                .and_then(|raw| crate::up_helpers::parse_manifest_workdir(&raw));
            if let Some(mr) = manifest_root {
                roots.push(normalize_checkout_path(&mr));
            } else if let Some(name) = proj_root.file_name().and_then(|s| s.to_str()) {
                roots.push(format!("/workspace/{}", sanitize_machine_name(name)));
            }
        }
    }
    Ok(roots)
}

pub(crate) fn normalize_checkout_path(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else if let Some(rest) = trimmed.strip_prefix("~/") {
        format!("/~/{rest}")
    } else {
        format!("/{trimmed}")
    }
}

/// Calls `workspace.git.observe.v1` and hydrates the settled Operation before inspecting claims.
pub(crate) fn verify_remote_workspace_clean(
    ctx: &mut CliCtx<'_>,
    client: &DaemonClient,
    row: &Value,
    expected_roots: &[String],
) -> CliResult<()> {
    let m_id = display_machine_id(row);
    let state = machine_state(row);
    if !state.is_empty() && state != "unknown" && state != "running" {
        return Err(CliError::new(
            "SW_DOWN_WORKSPACE_STOPPED",
            format!(
                "cannot inspect workspace {m_id} for unsynced changes because it is {state}; wake it first or re-run with --force"
            ),
        ));
    }
    let selector = observer_machine_selector(row).ok_or_else(|| {
        dirty_workspace_error(
            &m_id,
            "cannot determine an observer machine selector for this row",
        )
    })?;
    if selector != m_id || !selector.contains('/') {
        // IDs can collide between providers. A match from a different instance or
        // incarnation cannot stand in for the selected machine, even if it is unique now.
        let rows = read_machine_rows(client).map_err(|e| {
            dirty_workspace_error(&m_id, &format!("cannot read machines View ({})", e.message))
        })?;
        let mut matches = rows
            .iter()
            .filter(|r| observer_selector_matches_row(selector, r));
        if !matches.next().is_some_and(|r| {
            machine_provider(r) == machine_provider(row)
                && machine_bare_name(r) == machine_bare_name(row)
                && r.pointer("/resource/generation") == row.pointer("/resource/generation")
        }) || matches.next().is_some()
        {
            return Err(dirty_workspace_error(
                &m_id,
                &format!(
                    "observer selector {selector:?} no longer identifies this machine uniquely"
                ),
            ));
        }
    }
    let mut roots = vec!["/workspace".to_owned()];
    for r in expected_roots {
        if !roots.contains(r) {
            roots.push(r.clone());
        }
    }
    let obs_args = json!({
        "machine": selector,
        "roots": collapse_overlapping_roots(&roots),
    });
    let (_, body) = submit_and_follow_json(
        ctx,
        client,
        sw_names::WORKSPACE_GIT_OBSERVE_V1,
        &obs_args,
        None,
        false,
    )
    .map_err(|e| {
        dirty_workspace_error(
            &m_id,
            &format!(
                "{} failed ({})",
                sw_names::WORKSPACE_GIT_OBSERVE_V1,
                e.message
            ),
        )
    })?;
    inspect_strict_git_observe_result(
        body.get("result").unwrap_or(&Value::Null),
        row,
        expected_roots,
    )
}

#[derive(Default)]
struct CheckoutState {
    has_dirty: bool,
    dirty_count: u64,
    has_ahead: bool,
    ahead_count: u64,
    has_checked_out_branch: bool,
    detached_head: bool,
    checkout_path: String,
}

/// Validates a hydrated `workspace.git.observe.v1` result strictly (fail-closed, exact paths).
pub(crate) fn inspect_strict_git_observe_result(
    result: &Value,
    row: &Value,
    expected_roots: &[String],
) -> CliResult<()> {
    let m_id = display_machine_id(row);
    let Some(obj) = result.as_object() else {
        return Err(dirty_workspace_error(&m_id, "returned empty result"));
    };
    if let Some(errs) = obj.get("probe_errors").and_then(Value::as_array)
        && !errs.is_empty()
    {
        return Err(dirty_workspace_error(
            &m_id,
            &format!("git probe reported {} error(s)", errs.len()),
        ));
    }
    let observed = obj
        .get("machines_observed")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if observed != 1 {
        return Err(dirty_workspace_error(
            &m_id,
            &format!("observed {observed} machines; expected exactly 1"),
        ));
    }

    let claims = obj
        .get("claims")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let mut checkouts: HashMap<String, CheckoutState> = HashMap::new();
    for raw in claims {
        let claim = match raw.get("current") {
            Some(curr) if curr.is_object() => curr,
            _ => raw,
        };
        if is_stale_or_ended_claim(claim) || !claim_matches_machine(claim, row) {
            continue;
        }
        let Some(subj) = claim
            .get("subject")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        match claim.get("type").and_then(Value::as_str).unwrap_or("") {
            "dirty" => {
                let Some(n) = extract_claim_int(claim.get("object")) else {
                    return Err(dirty_workspace_error(
                        &m_id,
                        &format!("malformed dirty claim for {subj}"),
                    ));
                };
                if n > 0 {
                    return Err(dirty_workspace_error(
                        &m_id,
                        &format!("{subj} has {n} dirty file(s)"),
                    ));
                }
                let st = checkouts.entry(subj.to_owned()).or_default();
                st.has_dirty = true;
                st.dirty_count = n;
            }
            "ahead" => {
                let Some(n) = extract_claim_int(claim.get("object")) else {
                    return Err(dirty_workspace_error(
                        &m_id,
                        &format!("malformed ahead claim for {subj}"),
                    ));
                };
                if n > 0 {
                    return Err(dirty_workspace_error(
                        &m_id,
                        &format!("{subj} has {n} unpushed commit(s) ahead"),
                    ));
                }
                let st = checkouts.entry(subj.to_owned()).or_default();
                st.has_ahead = true;
                st.ahead_count = n;
            }
            "checked_out" => {
                let st = checkouts.entry(subj.to_owned()).or_default();
                let target = extract_claim_str(claim.get("object")).unwrap_or("");
                if target.contains("/commit/") {
                    st.detached_head = true;
                } else if target.contains("/branch/") {
                    st.has_checked_out_branch = true;
                }
            }
            "path" => {
                if let Some(p) = extract_claim_str(claim.get("object"))
                    && !p.trim().is_empty()
                {
                    let st = checkouts.entry(subj.to_owned()).or_default();
                    st.checkout_path = normalize_checkout_path(p);
                }
            }
            _ => {}
        }
    }

    if checkouts.is_empty() {
        return Err(dirty_workspace_error(
            &m_id,
            "no git checkouts observed on target machine (pass --force to destroy)",
        ));
    }
    for (subj, st) in &checkouts {
        if !st.has_dirty || st.dirty_count != 0 {
            return Err(dirty_workspace_error(
                &m_id,
                &format!("{subj} missing clean dirty=0 confirmation"),
            ));
        }
        if st.detached_head {
            return Err(dirty_workspace_error(
                &m_id,
                &format!("{subj} is on a detached HEAD"),
            ));
        }
        if !st.has_checked_out_branch {
            return Err(dirty_workspace_error(
                &m_id,
                &format!("{subj} missing live checked_out branch claim"),
            ));
        }
        if !st.has_ahead || st.ahead_count != 0 {
            return Err(dirty_workspace_error(
                &m_id,
                &format!("{subj} missing clean ahead=0 confirmation"),
            ));
        }
    }
    for req in expected_roots {
        let req_norm = normalize_checkout_path(req);
        let matched = checkouts.iter().any(|(subj, st)| {
            if !st.checkout_path.is_empty() {
                normalize_checkout_path(&st.checkout_path) == req_norm
            } else if let Some(rel) = req_norm.strip_prefix("/workspace/") {
                subj.rsplit_once("/repo/")
                    .is_some_and(|(_, repo_name)| repo_name == rel)
            } else {
                false
            }
        });
        if !matched {
            return Err(dirty_workspace_error(
                &m_id,
                &format!("expected project checkout {req} was not observed clean"),
            ));
        }
    }
    Ok(())
}

fn extract_claim_int(val: Option<&Value>) -> Option<u64> {
    let v = val?;
    v.as_u64()
        .or_else(|| v.get("value").and_then(Value::as_u64))
}

fn extract_claim_str(val: Option<&Value>) -> Option<&str> {
    let v = val?;
    v.as_str().or_else(|| {
        v.get("subject")
            .or_else(|| v.get("value"))
            .and_then(Value::as_str)
    })
}

fn extract_checkout_root(val: Option<&Value>) -> Option<String> {
    let v = val?;
    if let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
        return Some(normalize_checkout_path(s));
    }
    v.get("root")
        .or_else(|| {
            v.get("value")
                .and_then(|inner| inner.get("root").or(Some(inner)))
        })
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(normalize_checkout_path)
}

fn is_stale_or_ended_claim(obj: &Value) -> bool {
    if obj
        .get("ended_at")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
    {
        return true;
    }
    if let Some(stale) = obj
        .get("stale_at")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && let Ok(ts) = stale.parse::<jiff::Timestamp>()
        && ts.as_millisecond() < sw_client_core::HostClock::now_ms(&sw_client_core::SystemClock)
    {
        return true;
    }
    false
}

pub(crate) fn claim_matches_machine(obj: &Value, row: &Value) -> bool {
    let full = machine_id(row).trim();
    let bare = machine_bare_name(row).trim();
    let prov = machine_provider(row).trim();
    let resource = resource_id(row);
    let matches_tok = |tok: &str| {
        let tok = tok.trim();
        !tok.is_empty()
            && ([full, bare, resource].contains(&tok)
                || (!prov.is_empty()
                    && !bare.is_empty()
                    && tok.split_once('/') == Some((prov, bare))))
    };
    if let Some(m) = obj.get("machine").and_then(Value::as_str) {
        return matches_tok(m);
    }
    if let Some(subj) = obj.get("subject").and_then(Value::as_str) {
        let head = subj.split_once("/repo/").map_or(subj, |(h, _)| h);
        return matches_tok(head.strip_prefix("machine/").unwrap_or(head));
    }
    false
}

pub(crate) fn collapse_overlapping_roots(candidates: &[String]) -> Vec<String> {
    let mut cleaned: Vec<String> = candidates
        .iter()
        .map(|s| normalize_checkout_path(s))
        .filter(|s| !s.is_empty())
        .collect();
    cleaned.sort();
    cleaned.dedup();
    let mut out: Vec<String> = Vec::new();
    for cand in cleaned {
        let covered = out.iter().any(|ancestor| {
            ancestor == &cand || ancestor == "/" || cand.starts_with(&format!("{ancestor}/"))
        });
        if !covered {
            out.push(cand);
        }
    }
    out
}

pub(crate) fn dirty_workspace_error(machine: &str, detail: &str) -> CliError {
    CliError::new(
        "SW_DOWN_DIRTY_WORKSPACE",
        format!(
            "refusing to destroy remote workspace {machine} with unsynced changes ({detail}); commit/sync or re-run with --force"
        ),
    )
    .with_hint("Sync or commit/push remote edits, or pass `--force` to destroy anyway.")
}
