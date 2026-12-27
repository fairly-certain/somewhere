//! The catalogue Views (core-and-federation.md, "Knowing the fleet over Tailscale"): this
//! daemon's own rows and every replicated authority's, read from memory and never from a
//! provider or a peer, so a View answers at once while an authority is unreachable.
//!
//! Each row keeps its fold's shape and gains its owner's labels: `owner` and `origin`, the
//! authority whose log holds it (no transitive peer is trusted, so they are the same
//! daemon); `last_seen`, the owner's newest heartbeat; `owner_freshness`, that heartbeat's
//! age, current under 45 s, stale after and unavailable past 120 s, stale for a revoked
//! owner until the next pass drops its rows; `reachable`, whether the owner answered the
//! last exchange; and `revoked`. A replicated row's source is `origin/source`, since every
//! daemon names its own provider instance, and so is its coverage entry. Each replicated
//! authority adds one coverage entry of its own, the daemon itself, which says whether it
//! is heard: [`Heard`].
//!
//! A machine another daemon owns has its raw output relayed: [`Relayed`] reads one batch at
//! a time from the owner's `GET /v1/peers/output/{machine}`, and the transport's stream
//! follows it as it follows a machine of its own.

use std::sync::Arc;
use std::time::Duration;

use jiff::Timestamp;
use serde_json::{Map, Value, json};
use sw_core::{
    Catalogue, Daemon, OutputBatch, OutputCursor, OutputFuture, OutputLine, OutputReader,
    OutputRequest, Part, PartFuture, SizedPart, SizedPartFuture,
};
use sw_kernel::{Code, Coverage, CoverageStatus, Freshness, Health, Refusal};

use crate::Federation;
use crate::client::{PeerClient, query_value};
use crate::peers::reason;

/// The Views a catalogue serves with its replicated authorities' rows.
pub const VIEWS: &[&str] = &[
    "machines",
    "claims",
    "providers",
    "placements",
    "updates",
    "endpoints",
    "shares",
    "grants",
    "personas",
];

/// The person's queue, which also lists the asks other daemons raised on the Operations this
/// daemon carried to them.
pub const DECISIONS: &str = "decisions";

/// Resolved metadata for a replicated peer endpoint looked up by service name or port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerEndpointResolution {
    pub port: u16,
    pub machine_generation: Option<String>,
    pub host_rewrite: Option<String>,
}

fn trimmed_field(obj: &Value, key: &str) -> Option<String> {
    let s = obj.get(key)?.as_str()?.trim();
    (!s.is_empty()).then(|| s.to_owned())
}

fn eq_ci(obj: &Value, key: &str, want: &str) -> bool {
    obj.get(key)
        .and_then(Value::as_str)
        .is_some_and(|s| s.eq_ignore_ascii_case(want))
}

/// Whether a replicated authority is heard, as its own coverage entry says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Heard {
    /// It answered the last exchange and its heartbeat is current.
    Current,
    /// It answered and is actively catching up its catalogue or taking a bounded snapshot.
    Syncing { detail: String },
    /// It answered or refused with a non-transport replication/identity/protocol failure.
    Blocked { detail: String },
    /// It answers, and its newest heartbeat is late.
    Late { seconds: i64 },
    /// It did not answer the last exchange, or its heartbeat is past the unavailable age.
    Silent { seconds: Option<i64> },
    /// A person revoked it; its rows leave at the next pass.
    Revoked,
}

fn sanitize_detail(text: &str) -> String {
    let single_line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    const MAX_CHARS: usize = 200;
    if single_line.chars().count() <= MAX_CHARS {
        single_line
    } else {
        let truncated: String = single_line.chars().take(MAX_CHARS).collect();
        format!("{truncated}…")
    }
}

impl Heard {
    pub(crate) fn of_with_link(
        health: Health,
        reachable: bool,
        revoked: bool,
        heartbeat: Option<Timestamp>,
        failure: Option<(Option<&str>, &str)>,
        sync: &crate::link_state::SyncState,
        now: Timestamp,
    ) -> Heard {
        if revoked {
            return Heard::Revoked;
        }
        if reachable && sync.is_active() {
            let detail = match sync {
                crate::link_state::SyncState::CatchingUp { through, last } => {
                    format!("Syncing catalogue ({through}/{last}); showing last known rows.")
                }
                crate::link_state::SyncState::Snapshotting { offset, total } if *total > 0 => {
                    format!(
                        "Refreshing catalogue snapshot ({offset}/{total}); showing last known rows."
                    )
                }
                crate::link_state::SyncState::Snapshotting { .. } => {
                    "Refreshing catalogue snapshot; showing last known rows.".to_owned()
                }
                crate::link_state::SyncState::Current => unreachable!(),
            };
            return Heard::Syncing { detail };
        }
        if !reachable
            && let Some((Some(reason), error)) = failure
            && reason != crate::peers::reason::SW_PEER_UNREACHABLE.as_str()
        {
            let brief = sanitize_detail(error);
            return Heard::Blocked {
                detail: format!(
                    "Replication blocked ({reason}): {brief}; showing last known rows."
                ),
            };
        }
        let seconds = heartbeat.map(|at| now.duration_since(at).as_secs());
        match (reachable, health) {
            (true, Health::Current) => Heard::Current,
            (true, Health::Stale) => Heard::Late {
                seconds: seconds.unwrap_or_default(),
            },
            _ => Heard::Silent { seconds },
        }
    }

    pub(crate) fn coverage(self, origin: &str, heartbeat: Option<Timestamp>) -> Coverage {
        let (status, freshness, complete, detail) = match self {
            Heard::Current => (CoverageStatus::Checked, Freshness::Current, true, None),
            Heard::Syncing { detail } | Heard::Blocked { detail } => (
                CoverageStatus::Unavailable,
                Freshness::Stale,
                false,
                Some(detail),
            ),
            Heard::Late { seconds } => (
                CoverageStatus::Checked,
                Freshness::Stale,
                true,
                Some(format!(
                    "No heartbeat for {seconds} s; showing last known rows."
                )),
            ),
            Heard::Silent { seconds: Some(s) } => (
                CoverageStatus::Unavailable,
                Freshness::Stale,
                false,
                Some(format!("No heartbeat for {s} s; showing last known rows.")),
            ),
            Heard::Silent { seconds: None } => (
                CoverageStatus::Unavailable,
                Freshness::Unknown,
                false,
                Some("No heartbeat received yet.".to_owned()),
            ),
            Heard::Revoked => (
                CoverageStatus::Unavailable,
                Freshness::Stale,
                false,
                Some("Revoked; its rows leave at the next pass.".to_owned()),
            ),
        };
        Coverage {
            source: origin.to_owned(),
            status,
            freshness,
            complete,
            observed_at: heartbeat,
            received_at: None,
            detail,
        }
    }
}

/// The labels of one owner's rows; `draining` while the owner said a pre-sleep goodbye.
pub(crate) fn owner_labels(
    owner: &str,
    heartbeat: Option<Timestamp>,
    freshness: &str,
    reachable: bool,
    revoked: bool,
    draining: bool,
) -> Map<String, Value> {
    let mut out = Map::new();
    out.insert("owner".into(), json!(owner));
    out.insert("origin".into(), json!(owner));
    if let Some(at) = heartbeat {
        out.insert("last_seen".into(), json!(at));
    }
    out.insert("owner_freshness".into(), json!(freshness));
    out.insert("reachable".into(), json!(reachable));
    if revoked {
        out.insert("revoked".into(), json!(true));
    }
    if draining {
        out.insert("draining".into(), json!(true));
    }
    out
}

impl Federation {
    /// What the catalogue adds to `view` at `now`: this daemon's labels, and every replicated
    /// authority's rows and coverage, served from the per-replica / merged View cache (F36).
    async fn catalogue_part(&self, daemon: &Daemon, view: &str, now: Timestamp) -> Option<Part> {
        if view == DECISIONS {
            return Some(self.remote_asks(daemon));
        }
        if !VIEWS.contains(&view) {
            return None;
        }
        let me = daemon.info().id.to_string();
        let own = self.own_heartbeat_at(daemon).await;
        let freshness = Health::of(own, now).freshness();
        let own_labels = owner_labels(&me, own, freshness, true, false, self.is_draining());
        self.replicas.load();
        Some(
            self.view_cache
                .part(&self.replicas, &self.links, view, own_labels, now),
        )
    }

    /// Pre-sized counterpart to [`Self::catalogue_part`] carrying already-measured
    /// [`sw_kernel::SizedRow`]s from `view_cache` without double-serialization.
    async fn catalogue_sized_part(
        &self,
        daemon: &Daemon,
        view: &str,
        now: Timestamp,
    ) -> Option<SizedPart> {
        if view == DECISIONS {
            return Some(SizedPart::from(self.remote_asks(daemon)));
        }
        if !VIEWS.contains(&view) {
            return None;
        }
        let me = daemon.info().id.to_string();
        let own = self.own_heartbeat_at(daemon).await;
        let freshness = Health::of(own, now).freshness();
        let own_labels = owner_labels(&me, own, freshness, true, false, self.is_draining());
        self.replicas.load();
        Some(
            self.view_cache
                .sized_part(&self.replicas, &self.links, view, own_labels, now),
        )
    }

    fn scan_peer_endpoints(
        &self,
        owner: &str,
        machine: &str,
        service: Option<&str>,
        port: Option<u16>,
        realm: Option<&str>,
    ) -> (Option<PeerEndpointResolution>, Option<String>) {
        self.replicas.load();
        let mut fallback: Option<String> = None;
        let per_replica = self.replicas.each(|replica| {
            if replica.origin != owner {
                return None;
            }
            let (_, latest) = replica.fold().view("endpoints")?;
            let (mut mgen, mut found) = (None, None);
            for (_, row, _) in latest.rows(Timestamp::UNIX_EPOCH) {
                let cur = &row.current;
                if cur.get("machine").and_then(Value::as_str) != Some(machine) {
                    continue;
                }
                let rgen = trimmed_field(cur, "machine_generation");
                if mgen.is_none() {
                    mgen.clone_from(&rgen);
                }
                if found.is_some() || !realm.is_none_or(|w| eq_ci(cur, "realm", w)) {
                    continue;
                }
                let p = cur.get("port").and_then(Value::as_u64);
                let svc_ok = service.is_some_and(|w| eq_ci(cur, "service", w));
                let port_ok = port.is_some_and(|w| p == Some(u64::from(w)));
                let Some(rp) = p.and_then(|v| u16::try_from(v).ok()).filter(|v| *v > 0) else {
                    continue;
                };
                if svc_ok || port_ok {
                    let host_rewrite = trimmed_field(cur, "host_rewrite")
                        .map(|s| s.to_ascii_lowercase())
                        .filter(|s| s == "localhost" || s == "preserve");
                    found = Some(PeerEndpointResolution {
                        port: rp,
                        machine_generation: rgen,
                        host_rewrite,
                    });
                }
            }
            Some((found, mgen))
        });
        for (found, mgen) in per_replica.into_iter().flatten() {
            if found.is_some() {
                return (found, mgen.or(fallback));
            }
            fallback = fallback.or(mgen);
        }
        (None, fallback)
    }

    /// Looks up the replicated `machine_generation` for `(owner, machine, port)` from `owner`'s
    /// folded `endpoints` View so peer tunnel dials can fence against stale recreated VMs.
    pub fn peer_endpoint_generation(
        &self,
        owner: &str,
        machine: &str,
        port: u16,
    ) -> Option<String> {
        let (exact, fallback) = self.scan_peer_endpoints(owner, machine, None, Some(port), None);
        exact.and_then(|r| r.machine_generation).or(fallback)
    }

    /// Resolves a replicated peer endpoint by service name (case-insensitive) or port,
    /// optionally filtered by `realm`, falling back to machine-level `machine_generation`.
    pub fn resolve_peer_endpoint(
        &self,
        owner: &str,
        machine: &str,
        service: Option<&str>,
        port: Option<u16>,
        realm: Option<&str>,
    ) -> Option<PeerEndpointResolution> {
        if service.is_none() && port.is_none() {
            return None;
        }
        let (exact, fallback) = self.scan_peer_endpoints(owner, machine, service, port, realm);
        exact.map(|mut res| {
            res.machine_generation = res.machine_generation.or(fallback);
            res
        })
    }

    /// Returns sorted distinct guest ports (`>= 1024`) currently advertised by running
    /// replicated peer endpoints in folded `endpoints` Views so `WebProxy` can proactively
    /// bind direct loopback listeners for `<machine>.<peer>.sw.localhost:<port>`.
    pub fn peer_endpoint_ports(&self) -> Vec<u16> {
        self.replicas.load();
        let mut ports = std::collections::BTreeSet::new();
        let per_replica = self.replicas.each(|replica| {
            let (_, latest) = replica.fold().view("endpoints")?;
            let found: Vec<u16> = latest
                .rows(Timestamp::UNIX_EPOCH)
                .into_iter()
                .filter(|(_, row, _)| eq_ci(&row.current, "state", "running"))
                .filter_map(|(_, row, _)| {
                    u16::try_from(row.current.get("port")?.as_u64()?)
                        .ok()
                        .filter(|p| *p >= 1024)
                })
                .collect();
            Some(found)
        });
        for found in per_replica.into_iter().flatten() {
            ports.extend(found);
        }
        ports.into_iter().collect()
    }

    /// Returns resources currently reported as held by enrolled non-revoked peers in their
    /// newest heartbeat (`resource -> owner_daemon_id`).
    pub fn peer_owned_resources(&self) -> std::collections::BTreeMap<String, String> {
        self.replicas.load();
        let mut owned = std::collections::BTreeMap::new();
        let per_replica = self.replicas.each(|replica| {
            let list: Vec<(String, String)> = replica
                .owned_resources()
                .iter()
                .map(|r| (r.clone(), replica.origin.clone()))
                .collect();
            (!list.is_empty()).then_some(list)
        });
        for list in per_replica.into_iter().flatten() {
            for (resource, origin) in list {
                owned.entry(resource).or_insert(origin);
            }
        }
        owned
    }

    /// Slices one paged catalogue View directly from the cached merged snapshot in
    /// O(page_size) with O(1) omission accounting.
    pub fn catalogue_page(
        &self,
        view: &str,
        own: sw_kernel::ViewPage,
        own_labels: Map<String, Value>,
        budget: sw_kernel::Budget,
        offset: usize,
        now: Timestamp,
    ) -> sw_kernel::ViewPage {
        self.replicas.load();
        self.view_cache.slice_page(
            &self.replicas,
            &self.links,
            view,
            own,
            own_labels,
            budget,
            offset,
            now,
        )
    }

    /// The asks other daemons raised on the Operations this daemon carried to them, as the
    /// replicas hold them: the person answers them here, and the answer is carried there.
    fn remote_asks(&self, daemon: &Daemon) -> Part {
        let registry = daemon.registry();
        let rows = self
            .replicas
            .all_proxied()
            .into_iter()
            .filter_map(|(origin, journal)| {
                let record = sw_kernel::fold(&journal).ok()?;
                sw_kernel::remote_decision_row(&record, registry, &origin)
            })
            .collect();
        Part {
            own: Map::new(),
            rows,
            coverage: Vec::new(),
            fold: None,
        }
    }

    /// The relay of the output of the machines `owner` runs.
    fn relayed(&self, owner: &str) -> Result<Arc<dyn OutputReader>, Refusal> {
        let unrelayed = |detail: String| {
            Refusal::new(
                Code::AuthorityUnavailable,
                reason::SW_PEER_UNREACHABLE,
                detail,
            )
        };
        let node = self.node().map_err(|e| unrelayed(e.message))?;
        let daemon = self.daemon().map_err(|e| unrelayed(e.message))?;
        let peer = self.links.peer(owner).ok_or_else(|| {
            unrelayed(format!(
                "{owner} owns the machine and is not enrolled here as a peer this daemon reaches"
            ))
        })?;
        let address = crate::sync::address_of(&peer).map_err(|e| unrelayed(e.message))?;
        Ok(Arc::new(Relayed {
            client: node.client.clone(),
            address,
            claim: daemon.info().id.to_string(),
            owner: owner.to_owned(),
            node: peer.node.clone(),
            last_seen: self.replicas.heartbeat_at(owner),
        }))
    }
}

impl Catalogue for Federation {
    fn part<'a>(&'a self, daemon: &'a Daemon, view: &'a str, now: Timestamp) -> PartFuture<'a> {
        Box::pin(self.catalogue_part(daemon, view, now))
    }

    fn sized_part<'a>(
        &'a self,
        daemon: &'a Daemon,
        view: &'a str,
        now: Timestamp,
    ) -> SizedPartFuture<'a> {
        Box::pin(self.catalogue_sized_part(daemon, view, now))
    }

    fn has_remote_rows(&self, view: &str) -> bool {
        VIEWS.contains(&view) && self.replicas.has_any()
    }

    fn peer_owned_resources(&self) -> std::collections::BTreeMap<String, String> {
        Federation::peer_owned_resources(self)
    }

    fn relay(&self, owner: &str) -> Result<Arc<dyn OutputReader>, Refusal> {
        self.relayed(owner)
    }

    fn carry<'a>(
        &'a self,
        daemon: &'a Daemon,
        owner: &'a str,
        intent: sw_kernel::Intent,
    ) -> sw_core::CarryFuture<'a> {
        Box::pin(self.carry_intent(daemon, owner, intent))
    }

    fn remote_changes(&self) -> Option<tokio::sync::watch::Receiver<()>> {
        Some(self.replicas.journal_changes.subscribe())
    }

    fn remote<'a>(
        &'a self,
        daemon: &'a Daemon,
        id: sw_kernel::OperationId,
    ) -> sw_core::RemoteFuture<'a> {
        Box::pin(self.remote_operation(daemon, id))
    }

    fn carried_at_owner<'a>(
        &'a self,
        daemon: &'a Daemon,
        owner: &'a str,
        intent: &'a sw_kernel::Intent,
    ) -> sw_core::KeyedFuture<'a> {
        Box::pin(self.find_carried_at_owner(daemon, owner, intent))
    }
}

/// How long one relayed batch may take, the owner's read included.
const RELAY_READ: Duration = Duration::from_secs(20);

/// The raw output of a machine another daemon owns, read a batch at a time from it.
#[derive(Debug)]
pub struct Relayed {
    client: PeerClient,
    address: String,
    claim: String,
    owner: String,
    node: String,
    last_seen: Option<Timestamp>,
}

impl Relayed {
    fn unreachable(&self, error: &dyn std::fmt::Display) -> Refusal {
        let seen = self
            .last_seen
            .map_or_else(|| "never seen".to_owned(), |at| format!("last seen {at}"));
        Refusal::new(
            Code::AuthorityUnavailable,
            reason::SW_PEER_UNREACHABLE,
            format!(
                "{}, which runs the machine, did not answer ({seen}): {error}",
                self.owner
            ),
        )
        .with_hint(
            "sw daemon peers shows whether it answers; its output is read there once it does",
        )
    }

    async fn batch(&self, machine: &str, request: &OutputRequest) -> Result<OutputBatch, Refusal> {
        let cursors: Map<String, Value> = request
            .cursors
            .iter()
            .map(|(name, c)| (name.clone(), json!({"id": c.id, "offset": c.offset})))
            .collect();
        let mut query = format!("components={}", query_value(&request.components.join(",")));
        if !cursors.is_empty() {
            query.push_str(&format!(
                "&cursor={}",
                query_value(&Value::Object(cursors).to_string())
            ));
        }
        let answer = self
            .client
            .output(&self.address, &self.claim, machine, &query, RELAY_READ)
            .await
            .map_err(|e| match e {
                crate::client::PeerError::Refused {
                    code,
                    reason,
                    message,
                    ..
                } => Refusal::new(
                    serde_json::from_value(Value::String(code)).unwrap_or(Code::Failed),
                    sw_kernel::Reason::read(reason),
                    message,
                ),
                other => self.unreachable(&other),
            })?;
        if answer.identity.node != self.node {
            return Err(self.unreachable(&format!(
                "it was answered by tailscale:{}, not the enrolled tailscale:{}",
                answer.identity.node, self.node
            )));
        }
        let mut batch = OutputBatch::default();
        for frame in answer.body {
            match frame.get("kind").and_then(Value::as_str) {
                Some("line") => batch.lines.push(OutputLine {
                    component: frame
                        .get("component")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    message: frame
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                }),
                Some("cursor") => {
                    for (name, c) in frame
                        .get("cursors")
                        .and_then(Value::as_object)
                        .into_iter()
                        .flatten()
                    {
                        batch.cursors.insert(
                            name.clone(),
                            OutputCursor {
                                id: c
                                    .get("id")
                                    .and_then(Value::as_str)
                                    .unwrap_or_default()
                                    .to_owned(),
                                offset: c.get("offset").and_then(Value::as_u64).unwrap_or_default(),
                            },
                        );
                    }
                }
                Some("error") => {
                    let error = frame.get("error").cloned().unwrap_or_default();
                    return Err(Refusal::new(
                        serde_json::from_value(error.get("code").cloned().unwrap_or_default())
                            .unwrap_or(Code::Failed),
                        sw_kernel::Reason::read(
                            error
                                .get("reason")
                                .and_then(Value::as_str)
                                .unwrap_or("SW_OUTPUT_RELAY")
                                .to_owned(),
                        ),
                        error
                            .get("message")
                            .and_then(Value::as_str)
                            .unwrap_or_default(),
                    ));
                }
                _ => {}
            }
        }
        Ok(batch)
    }
}

impl OutputReader for Relayed {
    fn read<'a>(&'a self, machine: &'a str, request: &'a OutputRequest) -> OutputFuture<'a> {
        Box::pin(self.batch(machine, request))
    }
}
