//! Owner-only projection. Discovery never greets an untrusted device, opens an
//! interactive login or writes policy. Only the normal enrolment effect can bind it.
use jiff::Timestamp;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sw_federation::links::Link;
use sw_federation::listener::{ListenerState, Waiting};
use sw_federation::localapi::{BackendState, Node, Status};
use sw_federation::peers::nodes_match;
use sw_federation::{Federation, Peer, Role};
use sw_kernel::{Health, IntentKey, OperationState, Scope, Terminal};

pub(super) async fn observe(
    fed: &Federation,
    status: &Status,
    now: Timestamp,
    daemon: &sw_core::Daemon,
    scope: &Scope,
) -> Value {
    let rows = sw_federation::capabilities::peers_now(fed).await;
    let mut setup = project(
        status,
        &fed.listener().state(),
        rows.as_deref().ok(),
        now,
        |id| fed.links.link(id).filter(|_| !fed.links.is_draining(id)),
    );
    if let Some(candidates) = setup["candidates"].as_array_mut() {
        for candidate in candidates {
            for field in ["enroll", "catalogue_enroll"] {
                if let Some(plan) = candidate.get_mut(field)
                    && let Some(key) = retry_key(daemon, scope, &plan["arguments"]).await
                {
                    plan["key"] = json!(key);
                }
            }
        }
    }
    setup
}

fn project(
    status: &Status,
    listener: &ListenerState,
    known: Option<&[Peer]>,
    now: Timestamp,
    link: impl Fn(&str) -> Option<Link>,
) -> Value {
    let result = |state: &str, message: &str, candidates: Vec<Value>| {
        json!({
            "version":1, "state":state, "message":message, "candidates":candidates,
            "local_node_id":status.this.as_ref().map_or("", |n| n.id.as_str())
        })
    };
    let blocked = |state, msg| result(state, msg, Vec::new());
    match status.backend_state {
        BackendState::NeedsLogin => {
            return blocked("sign_in", "Sign in to Tailscale on this device.");
        }
        BackendState::NeedsMachineAuth => {
            return blocked(
                "needs_admin",
                "Ask your Tailscale administrator to approve this device.",
            );
        }
        BackendState::Running => {}
        _ => return blocked("unavailable", "Start Tailscale and check again."),
    }
    let Some(local) = status.this.as_ref().filter(|n| valid_id(&n.id)) else {
        return blocked("unavailable", "Waiting for a Tailscale device identity.");
    };
    let port = match listener {
        ListenerState::Off => {
            return blocked(
                "unavailable",
                "Start the Somewhere daemon with --tailnet to connect devices.",
            );
        }
        ListenerState::Waiting(Waiting::NoCertificate(_)) => {
            return blocked(
                "needs_admin",
                "Ask your Tailscale administrator to enable HTTPS certificates.",
            );
        }
        ListenerState::Serving {
            name, addresses, ..
        } if !local.name().is_empty()
            && local
                .name()
                .eq_ignore_ascii_case(name.trim_end_matches('.')) =>
        {
            addresses.first().map(|a| a.port())
        }
        _ => None,
    };
    let (Some(port), Some(known)) = (port, known) else {
        return blocked(
            "unavailable",
            "Waiting for Somewhere’s Tailscale listener and device list.",
        );
    };
    let mut peers: Vec<_> = status
        .peer
        .iter()
        .flat_map(|p| p.values())
        .filter(|p| {
            valid_id(&p.id)
                && p.id != local.id
                && valid_dns(p.name())
                && !p.name().eq_ignore_ascii_case(local.name())
        })
        .collect();
    peers.sort_by_key(|p| (!p.online, p.name(), &p.id));
    if peers.is_empty() {
        return blocked(
            "no_peers",
            "Join another device to this Tailscale network to connect it.",
        );
    }
    let mut names = std::collections::BTreeSet::new();
    let mut ids = std::collections::BTreeSet::new();
    if peers
        .iter()
        .any(|p| !names.insert(p.name().to_ascii_lowercase()) || !ids.insert(&p.id))
    {
        return blocked(
            "unavailable",
            "Tailscale returned duplicate devices. Refresh before connecting.",
        );
    }
    let candidates = peers
        .into_iter()
        .map(|peer| candidate_for(local, peer, known, port, now, &link))
        .collect();
    result("ready", "Choose a device running Somewhere.", candidates)
}

fn candidate_for(
    local: &Node,
    peer: &Node,
    known: &[Peer],
    port: u16,
    now: Timestamp,
    link: &impl Fn(&str) -> Option<Link>,
) -> Value {
    let mut rows = known.iter().filter(|row| nodes_match(&row.node, &peer.id));
    let row = rows.next();
    let mut candidate = json!({"node_id":peer.id, "dns_name":peer.name(), "online":peer.online});
    let (state, message) = if rows.next().is_some() || row.is_some_and(|p| !p.active_peer()) {
        (
            "blocked",
            "Review the existing device trust before reconnecting.",
        )
    } else if !peer.online {
        ("offline", "This device is offline in Tailscale.")
    } else if let Some(record) = row {
        candidate["daemon"] = json!(record.daemon);
        let current = link(&record.daemon);
        if !record.roles.contains(&Role::Authority) {
            (
                "enrolled",
                "Fleet access allowed here. Choose Connect on the other device to read this fleet.",
            )
        } else if let Some(Link::Answered(answer)) = current
            && answer.epoch >= record.epoch
            && !answer.meta.draining
            && answer.at >= record.enrolled_at
            && answer.at <= now
            && Health::of(Some(answer.at), now) == Health::Current
        {
            candidate["verified_at"] = json!(answer.at);
            (
                "connected",
                "Somewhere received a recent authenticated response.",
            )
        } else {
            (
                "enrolled",
                "Waiting for the other device. Choose Allow fleet access there. If both chose Connect, review the viewer’s catalogue role with sw daemon peers on the other device.",
            )
        }
    } else {
        candidate["enroll"] = intent(local, peer, Role::Authority);
        candidate["catalogue_enroll"] = intent(local, peer, Role::Catalogue);
        (
            "available",
            "Connect only if you trust this device and it runs Somewhere.",
        )
    };
    if matches!(state, "available" | "enrolled")
        && let Some(request) = crate::network_policy::peer_request(local, peer, port)
    {
        candidate["access_request"] = request;
    }
    candidate["state"] = json!(state);
    candidate["message"] = json!(message);
    candidate
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn valid_dns(name: &str) -> bool {
    name.len() <= 253
        && name.contains('.')
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn intent(local: &Node, peer: &Node, role: Role) -> Value {
    let arguments = json!({"peer":peer.name(),"identity":"new","roles":[role.as_str()],
        "selection":{"local_node_id": local.id, "node_id":peer.id}});
    json!({"key":attempt_key(&arguments, None), "arguments":arguments})
}

fn attempt_key(arguments: &Value, previous: Option<&str>) -> String {
    let digest: String =
        Sha256::digest(format!("{arguments}/{}", previous.unwrap_or_default()).as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
    format!("network-setup-{digest}")
}

// Only a known terminal failure makes a new attempt possible. A pending
// decision, restart or lost acknowledgement keeps the same idempotency key.
async fn retry_key(daemon: &sw_core::Daemon, scope: &Scope, arguments: &Value) -> Option<String> {
    let mut key = attempt_key(arguments, None);
    for _ in 0..32 {
        let Some(id) = daemon
            .by_key(scope.clone(), IntentKey::new(key.clone()).ok()?)
            .await
            .ok()?
        else {
            return Some(key);
        };
        let op = daemon.operation(id).await.ok()??;
        if op.record.arguments != *arguments
            || op.record.capability.as_str() != sw_federation::capabilities::ENROLL
            || !matches!(
                op.record.state,
                OperationState::Settled(
                    Terminal::Failed(_) | Terminal::Cancelled | Terminal::Faulted(_)
                )
            )
        {
            return Some(key);
        }
        key = attempt_key(arguments, Some(&id.to_string()));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use sw_federation::links::Answer;
    use sw_federation::peers::EnrollArguments;

    fn now() -> Timestamp {
        "2026-12-12T10:00:00Z".parse().unwrap()
    }

    fn fixture() -> (Status, ListenerState) {
        let status = serde_json::from_value(json!({
            "BackendState":"Running", "AuthURL":"https://login.example/private",
            "Self":{"ID":"nMac", "DNSName":"mac.example.ts.net.", "TailscaleIPs":["100.70.0.1"]},
            "Peer":{
                "key1":{"ID":"nLinux","DNSName":"linux.example.ts.net.","TailscaleIPs":["100.70.0.2"],
                    "Online":true,"Tags":["tag:sensitive"],"CurAddr":"192.0.2.1:1234"},
                "key2":{"ID":"nOffline","DNSName":"also.example.ts.net."},
                "key3":{"ID":"nMac","DNSName":"myself.example.ts.net."},
                "key4":{"ID":"nUnsafe","DNSName":"unsafe.example.ts.net/other"}
            }
        })).unwrap();
        let listener = ListenerState::Serving {
            name: "mac.example.ts.net".into(),
            url: "https://mac.example.ts.net:9456".into(),
            addresses: vec!["100.70.0.1:9456".parse().unwrap()],
            health_warnings: vec![],
        };
        (status, listener)
    }

    #[test]
    fn only_a_selected_online_device_can_be_enrolled_in_one_direction() {
        let (status, listener) = fixture();
        let read = || {
            project(&status, &listener, Some(&[]), now(), |_| {
                panic!("unexpected lookup")
            })
        };
        let setup = read();
        assert_eq!(setup, read());
        let later = project(
            &status,
            &listener,
            Some(&[]),
            "2026-12-12T10:01:01Z".parse().unwrap(),
            |_| None,
        );
        assert_eq!(setup, later);
        let plan = &setup["candidates"][0]["enroll"];
        assert_ne!(
            plan["key"],
            attempt_key(&plan["arguments"], Some("op_failed"))
        );
        assert_eq!(setup["state"], "ready");
        let choices = setup["candidates"].as_array().unwrap();
        assert_eq!(choices.len(), 2);
        let linux = &choices[0];
        assert_eq!(linux["state"], "available");
        assert_eq!(linux["access_request"]["grant"]["ip"], json!(["tcp:9456"]));
        for (field, role) in [
            ("enroll", Role::Authority),
            ("catalogue_enroll", Role::Catalogue),
        ] {
            let (args, _) = EnrollArguments::parse(&linux[field]["arguments"]).unwrap();
            assert_eq!(args.roles, vec![role]);
            assert_eq!(args.peer.as_deref(), Some("linux.example.ts.net"));
            let selected = args.selection.unwrap();
            assert_eq!(selected.node_id, "nLinux");
            assert_eq!(selected.local_node_id, "nMac");
        }
        assert_ne!(linux["enroll"]["key"], linux["catalogue_enroll"]["key"]);
        assert_eq!(choices[1]["state"], "offline");
        assert!(choices[1].get("enroll").is_none());
        for hidden in [
            "login.example",
            "tag:sensitive",
            "192.0.2.1",
            "key1",
            "nUnsafe",
            "myself",
        ] {
            assert!(!setup.to_string().contains(hidden));
        }
    }

    #[test]
    fn no_actions_without_a_trustworthy_snapshot() {
        let (mut status, listener) = fixture();
        let state = |s: &Status, l: &ListenerState, known: Option<&[Peer]>| {
            let result = project(s, l, known, now(), |_| None);
            assert_eq!(result["candidates"], json!([]));
            result["state"].clone()
        };
        assert_eq!(state(&status, &listener, None), "unavailable");
        assert_eq!(
            state(&status, &ListenerState::Off, Some(&[])),
            "unavailable"
        );
        let mut duplicate = status.peer.as_ref().unwrap()["key1"].clone();
        duplicate.id = "nOther".into();
        status
            .peer
            .as_mut()
            .unwrap()
            .insert("dup".into(), duplicate);
        assert_eq!(state(&status, &listener, Some(&[])), "unavailable");
        status.peer = None;
        assert_eq!(state(&status, &listener, Some(&[])), "no_peers");
        status.backend_state = BackendState::NeedsLogin;
        assert_eq!(state(&status, &listener, None), "sign_in");
        status.backend_state = BackendState::NeedsMachineAuth;
        assert_eq!(state(&status, &listener, None), "needs_admin");
    }

    #[test]
    fn connected_requires_fresh_evidence_after_enrolment_and_at_the_same_epoch() {
        let (status, listener) = fixture();
        let mut peer: Peer = serde_json::from_value(json!({
            "daemon":"dmn_linux","epoch":2,"node":"tailscale:nLinux","roles":["authority"],
            "enrolled_at":"2026-12-12T09:55:00Z"
        }))
        .unwrap();
        let check = |p: &Peer, link: Link| {
            let setup = project(
                &status,
                &listener,
                Some(std::slice::from_ref(p)),
                now(),
                |id| {
                    assert_eq!(id, "dmn_linux");
                    Some(link.clone())
                },
            );
            let c = &setup["candidates"][0];
            assert!(c.get("enroll").is_none() && c.get("catalogue_enroll").is_none());
            c["state"].clone()
        };
        let answer = Answer {
            at: now(),
            epoch: 2,
            build: String::new(),
            api: None,
            heartbeat_at: Some(now()),
            meta: Default::default(),
        };
        assert_eq!(check(&peer, Link::Unheard), "enrolled");
        assert_eq!(check(&peer, Link::Answered(answer.clone())), "connected");
        assert_eq!(
            check(
                &peer,
                Link::Answered(Answer {
                    epoch: 1,
                    ..answer.clone()
                })
            ),
            "enrolled"
        );
        assert_eq!(
            check(
                &peer,
                Link::Answered(Answer {
                    at: "2026-12-12T09:59:00Z".parse().unwrap(),
                    ..answer.clone()
                })
            ),
            "enrolled"
        );
        assert_eq!(
            check(
                &peer,
                Link::Answered(answer.clone()).failed(now(), "offline".into())
            ),
            "enrolled"
        );
        assert_eq!(
            check(
                &peer,
                Link::Answered(Answer {
                    epoch: 3,
                    ..answer.clone()
                })
            ),
            "connected"
        );
        peer.roles = vec![Role::Catalogue];
        assert_eq!(check(&peer, Link::Answered(answer.clone())), "enrolled");
        peer.revoked_at = Some(now());
        assert_eq!(check(&peer, Link::Answered(answer)), "blocked");
    }
}
