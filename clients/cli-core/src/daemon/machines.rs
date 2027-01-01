//! Resolve compute and workspace targets against the same machine and provider Views.

use serde_json::Value;
use std::collections::HashMap;

use super::DaemonClient;
use crate::error::{CliError, CliResult};
use crate::shorthand::parse_machine_ref;

/// Unwraps `{"current": ...}` envelopes from a View document's rows.
pub fn unwrap_view_row(row: &Value) -> &Value {
    match row.get("current") {
        Some(cur) if !cur.is_null() => cur,
        _ => row,
    }
}

/// Resolved machine row from the `machines` View.
#[derive(Debug, Clone)]
pub struct ResolvedMachine {
    /// Canonical instance/name, even if an older daemon returned a kind/name alias.
    pub machine: String,
    pub name: String,
    pub provider: String,
    pub provider_instance: String,
    pub host: String,
    pub owner: String,
    pub observed: String,
    pub generation: Option<i64>,
    pub external_id: String,
    pub address: String,
    pub raw: Value,
}

impl ResolvedMachine {
    /// A named instance can be sent independently of the display name.
    pub fn instance(&self) -> Option<String> {
        (!self.provider_instance.is_empty()).then(|| self.provider_instance.clone())
    }

    /// Keep the canonical machine and its provider together on untyped submits.
    pub fn intent_args(&self) -> serde_json::Map<String, Value> {
        let mut args = serde_json::Map::new();
        args.insert("machine".into(), Value::String(self.machine.clone()));
        if let Some(instance) = self.instance() {
            args.insert("instance".into(), Value::String(instance));
        }
        args
    }

    /// Decode current or legacy machine rows, preserving the observer.
    pub fn from_view_row(row: &Value) -> Option<Self> {
        let cur = unwrap_view_row(row);
        let fleet = cur.get("fleet");
        let machine = cur.get("machine").and_then(Value::as_str).unwrap_or("");
        let name = fleet
            .and_then(|f| f.get("name"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                let tail = machine.split_once('/').map_or(machine, |(_, n)| n);
                (!tail.is_empty()).then_some(tail)
            })
            .unwrap_or("")
            .to_owned();
        if name.is_empty() {
            return None;
        }
        let provider = fleet
            .and_then(|f| f.get("provider"))
            .and_then(Value::as_str)
            .or_else(|| cur.get("provider").and_then(Value::as_str))
            .unwrap_or("")
            .to_owned();
        // Catalogue rows carry the same labels the daemon uses to route a call.
        // A legacy machine prefix may only identify the provider kind.
        let provider_instance = ["provider_instance", "instance"]
            .into_iter()
            .filter_map(|field| cur.get(field)?.as_str())
            .find(|id| !id.is_empty())
            .or_else(|| machine.split_once('/').map(|(inst, _)| inst))
            .unwrap_or("")
            .to_owned();
        let owner = row
            .get("owner")
            .and_then(Value::as_str)
            .or_else(|| cur.get("owner").and_then(Value::as_str))
            .unwrap_or("")
            .to_owned();
        let host = cur
            .get("host")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(if owner.is_empty() { "local" } else { &owner })
            .to_owned();
        let observed = cur
            .get("observed")
            .and_then(Value::as_str)
            .or_else(|| fleet.and_then(|f| f.get("state")).and_then(Value::as_str))
            .unwrap_or("unknown")
            .to_owned();
        let generation = cur
            .get("resource")
            .and_then(|r| r.get("generation"))
            .and_then(Value::as_i64)
            .or_else(|| cur.get("generation").and_then(Value::as_i64));
        let external_id = cur
            .get("external_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let address = cur
            .get("address")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| fleet.and_then(|f| f.get("address")).and_then(Value::as_str))
            .unwrap_or("")
            .to_owned();
        // The canonical `<instance>/<name>` reference, even when an older daemon sent
        // `<kind>/<name>` (or a bare name) in `machine`.
        let machine = if provider_instance.is_empty() {
            name.clone()
        } else {
            format!("{provider_instance}/{name}")
        };
        Some(Self {
            machine,
            name,
            provider,
            provider_instance,
            host,
            owner,
            observed,
            generation,
            external_id,
            address,
            raw: cur.clone(),
        })
    }
}

/// Resolve an explicit instance before considering a unique provider kind.
pub fn select_provider<'a>(
    providers: &'a [Value],
    requested: &str,
) -> CliResult<Option<&'a Value>> {
    if let Some(exact) = providers
        .iter()
        .find(|p| p.get("instance").and_then(Value::as_str) == Some(requested))
    {
        return Ok(Some(exact));
    }
    let mut matches = providers
        .iter()
        .filter(|p| p.get("kind").and_then(Value::as_str) == Some(requested));
    let first = matches.next();
    if matches.next().is_some() {
        return Err(CliError::new(
            "SW_PROVIDER_AMBIGUOUS",
            format!("multiple instances of {requested:?} are configured"),
        )
        .with_hint("Use --provider with an exact instance from sw provider list."));
    }
    Ok(first)
}

/// Resolves a machine reference (`<name>`, `<instance>/<name>`, or ticket number) against the
/// daemon's `machines` View.
pub fn resolve_machine(
    client: &DaemonClient,
    target: &str,
    host_filter: Option<&str>,
) -> CliResult<ResolvedMachine> {
    let (rows, local_daemon) = machine_rows_with_authority(client)?;
    resolve_in_view(
        &rows,
        target,
        host_filter,
        local_daemon.as_deref(),
        Names::Machine,
        |q| configured(client, q),
    )
}

fn cursor_authority(cursor: Option<&str>) -> Option<String> {
    cursor
        .and_then(|c| c.split(':').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn machine_rows_with_authority(
    client: &DaemonClient,
) -> CliResult<(Vec<ResolvedMachine>, Option<String>)> {
    let view = client.view_all_pages("machines", &HashMap::new())?;
    let local_daemon = cursor_authority(view.cursor.as_deref());
    let rows = view
        .rows
        .iter()
        .filter_map(ResolvedMachine::from_view_row)
        .collect();
    Ok((rows, local_daemon))
}

/// Workspace commands accept resource IDs and literal slugs. Only a sole row
/// may be inferred when there is no explicit or project-supplied target.
pub fn resolve_workspace(
    client: &DaemonClient,
    target: Option<&str>,
) -> CliResult<ResolvedMachine> {
    let (mut rows, local_daemon) = machine_rows_with_authority(client)?;
    if let Some(target) = target {
        return resolve_in_view(
            &rows,
            target,
            None,
            local_daemon.as_deref(),
            Names::Workspace,
            |q| configured(client, q),
        );
    }
    if rows.len() == 1 {
        return Ok(rows.remove(0));
    }
    Err(CliError::new(
        "SW_WORKSPACE_TARGET_REQUIRED",
        "specify a workspace target (or run inside a project directory with somewhere.toml)",
    ))
}

fn configured(client: &DaemonClient, qualifier: &str) -> CliResult<bool> {
    let providers = client.view_all_pages("providers", &HashMap::new())?;
    Ok(providers.rows.iter().any(|row| {
        unwrap_view_row(row)
            .get("instance")
            .and_then(Value::as_str)
            .is_some_and(|id| id.eq_ignore_ascii_case(qualifier))
    }))
}

/// Fetch the registry only when resolving a kind that might also be an empty instance.
/// A configured ID takes precedence even if all its machines are on another host.
pub fn resolve_machine_from_list(
    client: &DaemonClient,
    candidates: &[ResolvedMachine],
    target: &str,
    host_filter: Option<&str>,
) -> CliResult<ResolvedMachine> {
    resolve_in_view(candidates, target, host_filter, None, Names::Machine, |q| {
        configured(client, q)
    })
}

#[derive(Clone, Copy)]
enum Names {
    Machine,
    Workspace,
}

fn resolve_in_view(
    candidates: &[ResolvedMachine],
    target: &str,
    host_filter: Option<&str>,
    local_daemon: Option<&str>,
    names: Names,
    configured: impl FnOnce(&str) -> CliResult<bool>,
) -> CliResult<ResolvedMachine> {
    let trimmed = target.trim();
    let (qualifier, bare) = trimmed
        .split_once('/')
        .map_or((None, trimmed), |(q, name)| (Some(q.trim()), name.trim()));
    if bare.is_empty() || qualifier == Some("") || bare.contains('/') {
        return Err(CliError::new(
            "SW_MACHINE_NAME_INVALID",
            format!("invalid machine reference {trimmed:?}"),
        ));
    }
    let ticket = matches!(names, Names::Machine).then(|| parse_machine_ref(bare));
    let mut exact = false;
    if let Some(q) = qualifier {
        exact = candidates
            .iter()
            .any(|m| m.provider_instance.eq_ignore_ascii_case(q));
        if !exact {
            if !candidates
                .iter()
                .any(|m| m.provider.eq_ignore_ascii_case(q))
            {
                return Err(CliError::new(
                    "SW_MACHINE_NOT_FOUND",
                    format!(
                        "the machines View has no provider instance or kind {q:?} for {trimmed:?}"
                    ),
                )
                .with_hint(unknown_qualifier_hint(candidates)));
            }
            exact = configured(q)?;
        }
    }
    let host = host_filter.map(str::trim).filter(|s| !s.is_empty());
    let allowed = |m: &ResolvedMachine| {
        host.is_none_or(|h| m.host.eq_ignore_ascii_case(h) || m.owner.eq_ignore_ascii_case(h))
            && qualifier.is_none_or(|q| {
                let key = if exact {
                    &m.provider_instance
                } else {
                    &m.provider
                };
                key.eq_ignore_ascii_case(q)
            })
    };
    let mut matches: Vec<&ResolvedMachine> = candidates
        .iter()
        .filter(|m| {
            allowed(m)
                && match &ticket {
                    Some(ticket) => {
                        m.name.eq_ignore_ascii_case(ticket)
                            || m.machine.eq_ignore_ascii_case(trimmed)
                    }
                    None => m.name == bare || (qualifier.is_none() && matches_raw_id(m, trimmed)),
                }
        })
        .collect();
    // A raw resource ID (`bx_...`, UUID) never parses as a ticket, so look it up when no
    // name matched.
    if matches.is_empty() && matches!(names, Names::Machine) {
        matches = candidates
            .iter()
            .filter(|m| allowed(m) && matches_raw_id(m, trimmed))
            .collect();
    }
    one_machine(matches, trimmed, candidates, local_daemon)
}

fn is_local_machine(m: &ResolvedMachine, local_daemon: Option<&str>) -> bool {
    m.owner.is_empty()
        || m.owner.eq_ignore_ascii_case("local")
        || m.host.eq_ignore_ascii_case("local")
        || local_daemon.is_some_and(|id| m.owner.eq_ignore_ascii_case(id))
}

fn is_cloud_provider(m: &ResolvedMachine) -> bool {
    !m.provider.is_empty()
        && !["hostdir", "apple", "firecracker", "docker"]
            .iter()
            .any(|kind| m.provider.eq_ignore_ascii_case(kind))
}

fn mirror_id<'a>(m: &'a ResolvedMachine, key: &str, ptr: &str) -> Option<&'a str> {
    m.raw
        .pointer(ptr)
        .or_else(|| m.raw.get(key))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            (key == "external_id" && !m.external_id.is_empty()).then_some(m.external_id.as_str())
        })
}

fn mirror_ids(m: &ResolvedMachine) -> [Option<&str>; 3] {
    [
        mirror_id(m, "external_id", "/resource/external_id"),
        mirror_id(m, "provider_id", "/resource/provider_id"),
        mirror_id(m, "id", "/resource/id").or_else(|| mirror_id(m, "resource_id", "/resource/id")),
    ]
}

/// True when two rows are the same cloud machine mirrored across daemons.
fn same_cloud_mirror(a: &ResolvedMachine, b: &ResolvedMachine) -> bool {
    if !is_cloud_provider(a)
        || !is_cloud_provider(b)
        || a.provider_instance != b.provider_instance
        || a.name != b.name
    {
        return false;
    }
    let (x, y) = (mirror_ids(a), mirror_ids(b));
    x.iter().zip(y).any(|(a, b)| a.is_some() && *a == b)
        && x.iter()
            .zip(y)
            .all(|(a, b)| a.is_none() || b.is_none() || *a == b)
}

/// When exactly one matched row is local and every other row is a pairwise-consistent
/// mirror of the same cloud machine, the local row answers.
fn shared_mirror_local<'a>(
    matches: &[&'a ResolvedMachine],
    local_daemon: Option<&str>,
) -> Option<&'a ResolvedMachine> {
    let mut locals = matches
        .iter()
        .copied()
        .filter(|m| is_local_machine(m, local_daemon));
    let local = locals.next()?;
    if locals.next().is_some() {
        return None;
    }
    matches
        .iter()
        .all(|a| matches.iter().all(|b| same_cloud_mirror(a, b)))
        .then_some(local)
}

/// Matches a row's resource or external ID without assuming where the daemon put it.
fn matches_raw_id(m: &ResolvedMachine, id: &str) -> bool {
    let is = |value: Option<&str>| value.is_some_and(|s| s == id);
    is(m.raw.get("id").and_then(Value::as_str))
        || is(m.raw.get("resource_id").and_then(Value::as_str))
        || is(m.raw.get("external_id").and_then(Value::as_str))
        || is(m.raw.pointer("/resource/id").and_then(Value::as_str))
        || is(m
            .raw
            .pointer("/resource/external_id")
            .and_then(Value::as_str))
        || is((!m.external_id.is_empty()).then_some(m.external_id.as_str()))
}

/// The one machine `matches` names, or the refusal naming every candidate.
fn one_machine(
    mut matches: Vec<&ResolvedMachine>,
    trimmed: &str,
    candidates: &[ResolvedMachine],
    local_daemon: Option<&str>,
) -> CliResult<ResolvedMachine> {
    if matches.is_empty() {
        return Err(CliError::new(
            "SW_MACHINE_NOT_FOUND",
            format!("machine {trimmed:?} was not found in the machines View"),
        )
        .with_hint(unknown_qualifier_hint(candidates)));
    }
    if matches.len() > 1 {
        if let Some(local) = shared_mirror_local(&matches, local_daemon) {
            return Ok(local.clone());
        }
        matches.sort_by(|a, b| a.machine.cmp(&b.machine).then_with(|| a.host.cmp(&b.host)));
        let names: Vec<String> = matches
            .iter()
            .map(|m| format!("{} (host {})", m.machine, m.host))
            .collect();
        return Err(CliError::new(
            "SW_MACHINE_AMBIGUOUS",
            format!(
                "machine {trimmed:?} matches multiple machines: {}",
                names.join(", ")
            ),
        )
        .with_hint("Qualify with <instance>/<name> or pass --host <host>."));
    }
    Ok(matches.remove(0).clone())
}

/// The provider instances the View lists, for a refusal that says what could have been named.
fn unknown_qualifier_hint(candidates: &[ResolvedMachine]) -> String {
    let mut instances: Vec<&str> = candidates
        .iter()
        .map(|m| m.provider_instance.as_str())
        .filter(|id| !id.is_empty())
        .collect();
    instances.sort_unstable();
    instances.dedup();
    if instances.is_empty() {
        "`sw fleet` lists the machines this daemon reads.".to_owned()
    } else {
        format!(
            "Name one of this daemon's provider instances: {}.",
            instances.join(", ")
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    fn resolve_rows(
        rows: &[ResolvedMachine],
        target: &str,
        host: Option<&str>,
    ) -> CliResult<ResolvedMachine> {
        resolve_in_view(rows, target, host, None, Names::Machine, |_| Ok(false))
    }

    #[test]
    fn resolve_machine_from_list_handles_exact_short_ticket_and_ambiguity() {
        let mk = |machine: &str, name: &str, inst: &str, host: &str| ResolvedMachine {
            machine: machine.to_owned(),
            name: name.to_owned(),
            provider: inst.to_owned(),
            provider_instance: inst.to_owned(),
            host: host.to_owned(),
            owner: host.to_owned(),
            observed: "running".to_owned(),
            generation: Some(3),
            external_id: "ext_1".to_owned(),
            address: "10.0.0.1".to_owned(),
            raw: json!({"machine": machine}),
        };
        let list = vec![
            mk("boat/int-8920", "int-8920", "boat", "host-a"),
            mk("apple/int-42", "int-42", "apple", "host-a"),
            mk("docker/dup", "dup", "docker", "host-a"),
            mk("podman/dup", "dup", "podman", "host-b"),
        ];
        assert_eq!(
            resolve_rows(&list, "8920", None).expect("ticket").machine,
            "boat/int-8920"
        );
        assert_eq!(
            resolve_rows(&list, "apple/int-42", None)
                .expect("qualified")
                .machine,
            "apple/int-42"
        );
        assert_eq!(
            resolve_rows(&list, "dup", Some("host-b"))
                .expect("host filter")
                .machine,
            "podman/dup"
        );
        let err = resolve_rows(&list, "dup", None).expect_err("ambiguous");
        assert_eq!(err.code, "SW_MACHINE_AMBIGUOUS");
        let missing = resolve_rows(&list, "nope", None).expect_err("missing");
        assert_eq!(missing.code, "SW_MACHINE_NOT_FOUND");
    }

    #[test]
    fn resolve_machine_from_list_distinguishes_two_provider_instances() {
        let row = |machine: &str, instance: &str, kind: &str, name: &str, host: &str| {
            json!({
                "machine": machine,
                "provider_instance": instance,
                "fleet": { "name": name, "provider": kind },
                "host": host,
                "observed": "running",
            })
        };
        let resolved = |rows: &[Value]| -> Vec<ResolvedMachine> {
            rows.iter()
                .map(|r| ResolvedMachine::from_view_row(r).expect("row"))
                .collect()
        };

        // A newer daemon sends the canonical ref for each row.
        let canonical = resolved(&[
            row("boat/dup", "boat", "boat", "dup", "host-a"),
            row(
                "boat-android-emu/dup",
                "boat-android-emu",
                "boat",
                "dup",
                "host-b",
            ),
            row("boat/one", "boat", "boat", "one", "host-a"),
            row(
                "boat-android-emu/solo",
                "boat-android-emu",
                "boat",
                "solo",
                "host-b",
            ),
        ]);
        // An older daemon sent `<kind>/<name>` in both rows.
        let older = resolved(&[
            row("boat/dup", "boat", "boat", "dup", "host-a"),
            row("boat/dup", "boat-android-emu", "boat", "dup", "host-b"),
            row("boat/one", "boat", "boat", "one", "host-a"),
            row("boat/solo", "boat-android-emu", "boat", "solo", "host-b"),
        ]);

        for list in [&canonical, &older] {
            let boat = resolve_rows(list, "boat/dup", None).expect("boat");
            assert_eq!(boat.provider_instance, "boat");
            assert_eq!(boat.machine, "boat/dup");

            let emu = resolve_rows(list, "boat-android-emu/dup", None).expect("emu");
            assert_eq!(emu.provider_instance, "boat-android-emu");
            assert_eq!(emu.machine, "boat-android-emu/dup");

            // An explicit instance that does not list the name is not found, even though the
            // sibling of its kind does list it.
            let missing =
                resolve_rows(list, "boat/solo", None).expect_err("explicit instance wins");
            assert_eq!(missing.code, "SW_MACHINE_NOT_FOUND");

            // The same name on two hosts stays ambiguous until --host names the observer.
            let err = resolve_rows(list, "dup", None).expect_err("ambiguous");
            assert_eq!(err.code, "SW_MACHINE_AMBIGUOUS");
            assert!(err.message.contains("boat/dup"), "{}", err.message);
            assert!(
                err.message.contains("boat-android-emu/dup"),
                "{}",
                err.message
            );
            assert_eq!(
                resolve_rows(list, "dup", Some("host-b"))
                    .expect("host filter")
                    .machine,
                "boat-android-emu/dup"
            );
        }
    }

    #[test]
    fn empty_configured_instances_still_outrank_kind_aliases() {
        let rows = [machine_row("boat-android-emu", "boat", "only", "host-b")];
        let error = resolve_in_view(&rows, "boat/only", None, None, Names::Machine, |id| {
            Ok(id == "boat")
        })
        .unwrap_err();
        assert_eq!(error.code, "SW_MACHINE_NOT_FOUND");
        let mut rows = rows.to_vec();
        rows.push(machine_row("boat", "boat", "only", "host-a"));
        let error = resolve_rows(&rows, "boat/only", Some("host-b")).unwrap_err();
        assert_eq!(error.code, "SW_MACHINE_NOT_FOUND");
    }

    #[test]
    fn a_kind_only_name_resolves_the_one_instance_of_that_kind_that_lists_it() {
        let row = |instance: &str, name: &str| {
            json!({
                "machine": format!("{instance}/{name}"),
                "provider_instance": instance,
                "fleet": { "name": name, "provider": "daytona" },
                "host": "host-a",
                "observed": "running",
            })
        };
        let list: Vec<ResolvedMachine> = [
            row("daytona-a", "dup"),
            row("daytona-b", "dup"),
            row("daytona-b", "solo"),
        ]
        .iter()
        .map(|r| ResolvedMachine::from_view_row(r).expect("row"))
        .collect();

        let solo = resolve_rows(&list, "daytona/solo", None).expect("kind");
        assert_eq!(solo.machine, "daytona-b/solo");

        let both = resolve_rows(&list, "daytona/dup", None).expect_err("two own it");
        assert_eq!(both.code, "SW_MACHINE_AMBIGUOUS");
        assert!(both.message.contains("daytona-a/dup"), "{}", both.message);
        assert!(both.message.contains("daytona-b/dup"), "{}", both.message);

        let unknown = resolve_rows(&list, "firecracker/solo", None).expect_err("no such kind");
        assert_eq!(unknown.code, "SW_MACHINE_NOT_FOUND");
        assert!(
            unknown
                .hint
                .as_deref()
                .unwrap_or_default()
                .contains("daytona-a"),
            "{:?}",
            unknown.hint
        );
    }

    #[test]
    fn an_older_daemon_row_still_yields_the_canonical_instance_ref() {
        // An older daemon sent `<kind>/<name>` in `machine` while `provider_instance` was already
        // the instance id; the resolved row must still be canonical.
        let row = json!({
            "machine": "boat/x",
            "provider_instance": "boat-android-emu",
            "fleet": { "name": "x", "provider": "boat" },
            "host": "host-a",
            "observed": "running",
        });
        let m = ResolvedMachine::from_view_row(&row).expect("row");
        assert_eq!(m.machine, "boat-android-emu/x");
        assert_eq!(m.intent_args()["machine"], "boat-android-emu/x");
        assert_eq!(m.provider_instance, "boat-android-emu");
        assert_eq!(m.name, "x");
    }

    #[test]
    fn a_catalogue_row_preserves_its_instance_and_owner_before_using_legacy_names() {
        let mut row = json!({"current":{
            "machine":"boat/x", "instance":"boat-android-emu", "owner":"remote"
        }});
        let legacy = ResolvedMachine::from_view_row(&row).unwrap();
        assert_eq!(legacy.machine, "boat-android-emu/x");
        assert_eq!(legacy.intent_args()["instance"], "boat-android-emu");
        assert_eq!(legacy.owner, "remote");
        assert_eq!(legacy.host, "remote");

        row["owner"] = json!("catalogue");
        row["current"]["provider_instance"] = json!("boat");
        let current = ResolvedMachine::from_view_row(&row).unwrap();
        assert_eq!(current.machine, "boat/x");
        assert_eq!(current.intent_args()["instance"], "boat");
        assert_eq!(current.owner, "catalogue");
    }

    #[test]
    fn shared_account_mirrors_prefer_the_local_row_but_host_local_and_distinct_rows_stay_ambiguous()
    {
        let row = |instance: &str, kind: &str, name: &str, owner: &str, host: &str, ext: &str| {
            ResolvedMachine::from_view_row(&json!({
                "owner": owner,
                "current": {
                    "machine": format!("{instance}/{name}"),
                    "provider_instance": instance,
                    "external_id": ext,
                    "resource": {"id": format!("res_{name}"), "external_id": ext},
                    "fleet": {"name": name, "provider": kind},
                    "host": host,
                    "observed": "running",
                }
            }))
            .expect("row")
        };

        for (instance, kind, ext) in [
            ("boat", "boat", "sbx_123"),
            ("daytona", "daytona", "sbx_456"),
        ] {
            let local = row(instance, kind, "cloud-1", "local", "local", ext);
            let peer = row(instance, kind, "cloud-1", "dmn_peer", "host-b", ext);
            for rows in [vec![local.clone(), peer.clone()], vec![peer, local.clone()]] {
                let found = resolve_rows(&rows, "cloud-1", None).expect("mirror resolves local");
                assert_eq!(found.owner, "local");
                assert_eq!(found.machine, format!("{instance}/cloud-1"));
            }
        }

        let hlocal = row("hostdir", "hostdir", "app", "local", "local", "app-1");
        let hpeer = row("hostdir", "hostdir", "app", "dmn_peer", "host-b", "app-1");
        let err = resolve_rows(&[hlocal, hpeer], "hostdir/app", None).unwrap_err();
        assert_eq!(err.code, "SW_MACHINE_AMBIGUOUS");

        let local = row("boat", "boat", "cloud-1", "local", "local", "sbx_1");
        let distinct = row("boat", "boat", "cloud-1", "dmn_peer", "host-b", "sbx_2");
        let err = resolve_rows(&[local, distinct], "cloud-1", None).unwrap_err();
        assert_eq!(err.code, "SW_MACHINE_AMBIGUOUS");
    }

    fn machine_row(instance: &str, kind: &str, name: &str, host: &str) -> ResolvedMachine {
        ResolvedMachine {
            machine: format!("{instance}/{name}"),
            name: name.to_owned(),
            provider: kind.to_owned(),
            provider_instance: instance.to_owned(),
            host: host.to_owned(),
            owner: host.to_owned(),
            observed: "running".to_owned(),
            generation: Some(1),
            external_id: String::new(),
            address: String::new(),
            raw: json!({}),
        }
    }

    /// The reference oracle: keep the machines the arguments allow, then the one that answers.
    /// Written as a filter rather than the production ladder, so a precedence slip in one
    /// shows up as a disagreement instead of a shared mistake.
    fn resolve_oracle(
        rows: &[ResolvedMachine],
        target: &str,
        host_filter: Option<&str>,
        ids: &[&str],
    ) -> Result<String, (&'static str, Vec<String>)> {
        let (qualifier, bare) = match target.split_once('/') {
            Some((qual, name)) => (Some(qual), name),
            None => (None, target),
        };
        let visible: Vec<&ResolvedMachine> = rows
            .iter()
            .filter(|m| host_filter.is_none_or(|h| m.host == h))
            .collect();
        let allowed: Vec<&ResolvedMachine> = match qualifier {
            Some(qual) if ids.contains(&qual) => visible
                .iter()
                .copied()
                .filter(|m| m.provider_instance == qual)
                .collect(),
            Some(qual) if visible.iter().any(|m| m.provider == qual) => visible
                .iter()
                .copied()
                .filter(|m| m.provider == qual)
                .collect(),
            Some(_) => return Err(("SW_MACHINE_NOT_FOUND", Vec::new())),
            None => visible.clone(),
        };
        let mut matches: Vec<&ResolvedMachine> =
            allowed.into_iter().filter(|m| m.name == bare).collect();
        matches.sort_by(|a, b| a.machine.cmp(&b.machine));
        match matches.as_slice() {
            [] => Err(("SW_MACHINE_NOT_FOUND", Vec::new())),
            [one] => Ok(format!("{}/{}", one.provider_instance, one.name)),
            many => Err((
                "SW_MACHINE_AMBIGUOUS",
                many.iter()
                    .map(|m| format!("{}/{}", m.provider_instance, m.name))
                    .collect(),
            )),
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(1000))]

        #[test]
        fn provider_selection_matches_an_independent_ranked_list(
            order in prop::collection::vec(0u8..=8, 4),
            present in prop::array::uniform4(any::<bool>()),
            requested in prop::sample::select(vec!["boat","boat-android-emu","daytona","daytona-a","missing"]),
        ) {
            let ids = ["boat","boat-android-emu","daytona-a","daytona-b"];
            let mut rows = Vec::new();
            let mut ranked = Vec::new();
            for (i,id) in ids.into_iter().enumerate() {
                if present[i] {
                    let kind = if i < 2 { "boat" } else { "daytona" };
                    rows.push((order[i],json!({"instance":id,"kind":kind})));
                    if requested == id || requested == kind {
                        ranked.push((requested != id, id));
                    }
                }
            }
            ranked.sort_unstable();
            rows.sort_by_key(|(key,_)| *key);
            let providers:Vec<_> = rows.into_iter().map(|(_,row)| row).collect();
            let result = select_provider(&providers, requested);
            match ranked.as_slice() {
                [] => prop_assert_eq!(result.unwrap(), None),
                [(true,_),(true,_),..] => prop_assert_eq!(result.as_ref().unwrap_err().code.as_ref(), "SW_PROVIDER_AMBIGUOUS"),
                [(_,id),..] => prop_assert_eq!(result.unwrap().unwrap()["instance"].as_str(), Some(*id)),
            }
        }

        /// The resolver answers exactly what an independent filter over the same rows says: an
        /// explicit instance never reaches a sibling, and a kind or bare name resolves only
        /// when exactly one machine answers it.
        #[test]
        fn the_resolver_matches_the_reference_filter(
            owned in prop::collection::vec(any::<bool>(), 4 * 3 * 2),
            legacy in prop::collection::vec(any::<bool>(), 4 * 3 * 2),
            qualifier in prop::option::of(prop::sample::select(vec![
                "boat", "boat-android-emu", "daytona", "daytona-a", "ghost",
            ])),
            name in prop::sample::select(vec!["dup", "one", "solo", "missing"]),
            host in prop::option::of(prop::sample::select(vec!["host-a", "host-b", "ghost"])),
        ) {
            const INSTANCES: [(&str, &str); 4] = [
                ("boat", "boat"),
                ("boat-android-emu", "boat"),
                ("daytona-a", "daytona"),
                ("daytona-b", "daytona"),
            ];
            const NAMES: [&str; 3] = ["dup", "one", "solo"];
            const HOSTS: [&str; 2] = ["host-a", "host-b"];
            let mut rows = Vec::new();
            let mut world = Vec::new();
            let mut slot = 0;
            for (instance, kind) in INSTANCES {
                for machine_name in NAMES {
                    for host_name in HOSTS {
                        if owned[slot] {
                            world.push(machine_row(instance, kind, machine_name, host_name));
                            let row = if legacy[slot] {
                                json!({"current":{"machine":format!("{kind}/{machine_name}"),
                                    "instance":instance,"owner":host_name,"provider":kind}})
                            } else {
                                json!({"owner":host_name,"current":{"machine":format!("{instance}/{machine_name}"),
                                    "provider_instance":instance,"fleet":{"provider":kind,"name":machine_name}}})
                            };
                            rows.push(ResolvedMachine::from_view_row(&row).unwrap());
                        }
                        slot += 1;
                    }
                }
            }
            let target = match qualifier {
                Some(qual) => format!("{qual}/{name}"),
                None => name.to_owned(),
            };
            let ids = INSTANCES.map(|(id, _)| id);
            let got = resolve_in_view(&rows, &target, host, None, Names::Machine, |q| {
                Ok(ids.contains(&q))
            });
            let workspace =
                resolve_in_view(&rows, &target, host, None, Names::Workspace, |q| {
                    Ok(ids.contains(&q))
                });
            prop_assert_eq!(
                workspace.as_ref().map(|m| &m.machine).map_err(|e| &e.code),
                got.as_ref().map(|m| &m.machine).map_err(|e| &e.code),
            );
            let want = resolve_oracle(&world, &target, host, &ids);
            match (&got, &want) {
                (Ok(found), Ok(canonical)) => {
                    prop_assert_eq!(found.machine.as_str(), canonical.as_str())
                }
                (Err(error), Err((code, candidates))) => {
                    prop_assert_eq!(error.code.as_ref(), *code);
                    for candidate in candidates {
                        prop_assert!(
                            error.message.contains(candidate.as_str()),
                            "{} is missing {}",
                            error.message,
                            candidate
                        );
                    }
                }
                (got, want) => prop_assert!(
                    false,
                    "target {target:?} host {host:?}: got {got:?}, want {want:?}"
                ),
            }
        }
    }

    #[test]
    fn raw_resource_ids_resolve_when_no_name_matches() {
        let row = |machine: &str, name: &str, extra: Value| {
            let mut current = json!({
                "machine": machine,
                "provider_instance": "boat",
                "fleet": {"provider": "boat", "name": name},
                "host": "host-a",
                "observed": "running",
            });
            if let Some(extra) = extra.as_object() {
                for (key, value) in extra {
                    current[key] = value.clone();
                }
            }
            ResolvedMachine::from_view_row(&current).expect("row")
        };
        let rows = [
            row(
                "boat/sandbox-1",
                "sandbox-1",
                json!({"external_id": "bx_123", "resource": {"id": "res_9"}}),
            ),
            row("boat/sandbox-2", "sandbox-2", json!({"id": "uuid-456"})),
        ];
        for target in ["bx_123", "res_9", "uuid-456"] {
            let found = resolve_rows(&rows, target, None).expect(target);
            assert!(!found.name.is_empty(), "{target}");
        }
        assert_eq!(
            resolve_rows(&rows, "bx_123", None).unwrap().machine,
            "boat/sandbox-1"
        );
        assert_eq!(
            resolve_rows(&rows, "uuid-456", None).unwrap().machine,
            "boat/sandbox-2"
        );
    }

    #[test]
    fn workspace_preserves_literal_slugs_resource_ids_and_legacy_rows() {
        let row = |id: &str, name: &str| {
            ResolvedMachine::from_view_row(&json!({
                "machine": format!("boat/{name}"),
                "provider_instance":id, "fleet":{"provider":"boat","name":name},
                "resource":{"id":"res_1"}
            }))
            .unwrap()
        };
        let rows = [row("boat-android-emu", "123")];
        let by = |rows: &[ResolvedMachine], target: &str| {
            resolve_in_view(rows, target, None, None, Names::Workspace, |q| {
                Ok(q == "boat")
            })
        };
        for target in ["123", "res_1", "boat-android-emu/123"] {
            let m = by(&rows, target).unwrap();
            assert_eq!(m.machine, "boat-android-emu/123");
            assert_eq!(m.intent_args()["instance"], "boat-android-emu");
        }
        assert_eq!(
            by(&rows, "boat/123").unwrap_err().code,
            "SW_MACHINE_NOT_FOUND"
        );
        let both = [row("boat", "123"), row("boat-android-emu", "123")];
        for target in ["123", "res_1"] {
            assert_eq!(by(&both, target).unwrap_err().code, "SW_MACHINE_AMBIGUOUS");
        }
        assert_eq!(by(&both, "boat/123").unwrap().provider_instance, "boat");
    }

    #[test]
    fn shared_cloud_mirror_matches_local_daemon_id_from_cursor() {
        let local_id = cursor_authority(Some("dmn_01M8W66JHC0PKSDS59VTH2D95J:148:4409158"));
        assert_eq!(local_id.as_deref(), Some("dmn_01M8W66JHC0PKSDS59VTH2D95J"));
        let rows = [
            ResolvedMachine::from_view_row(&json!({
                "key": "bx_7wp5jxtg",
                "owner": "dmn_01M8W66JHC0PKSDS59VTH2D95J",
                "current": {
                    "machine": "boat/qblood-boat",
                    "provider_instance": "boat",
                    "host": "micheals-macbook-pro",
                    "fleet": {"provider": "boat", "name": "qblood-boat", "state": "running"},
                    "resource": {"id": "bx_7wp5jxtg"},
                    "external_id": "bx_7wp5jxtg"
                }
            }))
            .unwrap(),
            ResolvedMachine::from_view_row(&json!({
                "key": "bx_7wp5jxtg",
                "owner": "dmn_01M8Q3HAEDKPJBW74TDR9J5YK8",
                "current": {
                    "machine": "boat/qblood-boat",
                    "provider_instance": "boat",
                    "host": "actuallymaybe-linux",
                    "fleet": {"provider": "boat", "name": "qblood-boat", "state": "running"},
                    "resource": {"id": "bx_7wp5jxtg"},
                    "external_id": "bx_7wp5jxtg"
                }
            }))
            .unwrap(),
        ];
        let resolved = resolve_in_view(
            &rows,
            "boat/qblood-boat",
            None,
            local_id.as_deref(),
            Names::Machine,
            |_| Ok(true),
        )
        .expect("local daemon ID from cursor disambiguates mirrored cloud row");
        assert_eq!(resolved.host, "micheals-macbook-pro");
        assert_eq!(resolved.owner, "dmn_01M8W66JHC0PKSDS59VTH2D95J");
    }
}
