//! Zero-downtime hot-swap primitives on [`Session`] (Stage 3): pre-swap candidate
//! configuration + health probe (`prepare_swap`), atomic live link flip (`commit_swap`),
//! rollback/abort (`abort_swap`), and bounded in-flight RPC draining (`drain_flights`).

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use serde_json::json;
use sw_compute::{Clock, InstanceId};

use crate::frame::{self, Conn};
use crate::limit::Limit;
use crate::remote::{CONFIGURE_TIMEOUT, End, Link, Session, Shared, lock};

impl Shared {
    pub(crate) fn clock(&self, instance: &InstanceId) -> Arc<dyn Clock> {
        self.configured(instance).map_or_else(
            || Arc::new(sw_compute::SystemClock) as Arc<dyn Clock>,
            |c| c.clock.clone(),
        )
    }
}

/// A staged candidate process link validated with `instance.configure` and `probe`, ready
/// for atomic activation via [`Session::commit_swap`].
pub struct PreparedSwap {
    link: Link,
}

impl std::fmt::Debug for PreparedSwap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedSwap")
            .field("epoch", &self.link.epoch)
            .field("generation", &self.link.generation)
            .finish()
    }
}

impl PreparedSwap {
    /// Epoch allocated for the candidate process.
    pub fn epoch(&self) -> u64 {
        self.link.epoch
    }

    /// Bundle Generation served by the candidate process.
    pub fn generation(&self) -> &str {
        &self.link.generation
    }
}

impl Session {
    /// Whether this session applies third-party (untrusted) text and capability restrictions.
    pub fn is_third_party(&self) -> bool {
        self.shared.third_party
    }

    /// Returns the currently active link's epoch, if a process is serving.
    pub fn active_epoch(&self) -> Option<u64> {
        self.shared.link.borrow().as_ref().map(|l| l.epoch)
    }

    /// Returns the currently active link's Generation, if a process is serving.
    pub fn active_generation(&self) -> Option<String> {
        self.shared
            .link
            .borrow()
            .as_ref()
            .map(|l| l.generation.clone())
    }

    /// Number of RPC calls currently in flight across this session.
    pub fn in_flight(&self) -> usize {
        lock(&self.shared.flights).len()
    }

    /// Serves through `conn`, a started process of the bundle's Generation `generation` with
    /// its limit: every configured instance is configured on it first. Answers the link's
    /// epoch, which [`Session::detach`] and [`Session::serve`] name, or why an instance's
    /// configuration was refused.
    pub async fn attach(
        &self,
        conn: Conn,
        limit: Arc<Limit>,
        generation: String,
        end: Option<End>,
    ) -> Result<u64, String> {
        self.attach_with_broker(conn, limit, generation, end, None)
            .await
    }

    /// Like [`Self::attach`], also recording the process's own broker socket announced in
    /// `hello` so confined provider bundles (such as `[.Stdio]` Blood providers) can reach
    /// their broker listener via `deps.http` without opening sockets directly.
    pub async fn attach_with_broker(
        &self,
        conn: Conn,
        limit: Arc<Limit>,
        generation: String,
        end: Option<End>,
        broker_socket: Option<PathBuf>,
    ) -> Result<u64, String> {
        let epoch = self.shared.epochs.fetch_add(1, Ordering::SeqCst) + 1;
        let link = Link {
            conn,
            limit,
            generation,
            epoch,
            runtime: tokio::runtime::Handle::current(),
            configured: Arc::default(),
            end,
            broker_socket,
        };
        let instances: Vec<InstanceId> = lock(&self.shared.instances).keys().cloned().collect();
        for instance in instances {
            self.shared
                .configure(&link, &instance)
                .await
                .map_err(|e| e.to_string())?;
        }
        self.shared.publish_link(link)?;
        Ok(epoch)
    }

    /// Stages a new candidate process (`conn`, `limit`, `generation`, `end`) by configuring
    /// every configured instance and running a `probe` health check BEFORE touching the
    /// active [`Link`]. If any step fails, the active process continues uninterrupted.
    pub async fn prepare_swap(
        &self,
        conn: Conn,
        limit: Arc<Limit>,
        generation: String,
        end: Option<End>,
    ) -> Result<PreparedSwap, String> {
        self.prepare_swap_with_broker(conn, limit, generation, end, None)
            .await
    }

    /// Like [`Self::prepare_swap`], also recording the candidate process's own broker socket
    /// announced in `hello` so confined provider bundles can reach their broker via `deps.http`.
    pub async fn prepare_swap_with_broker(
        &self,
        conn: Conn,
        limit: Arc<Limit>,
        generation: String,
        end: Option<End>,
        broker_socket: Option<PathBuf>,
    ) -> Result<PreparedSwap, String> {
        let epoch = self.shared.epochs.fetch_add(1, Ordering::SeqCst) + 1;
        let link = Link {
            conn,
            limit,
            generation,
            epoch,
            runtime: tokio::runtime::Handle::current(),
            configured: Arc::default(),
            end,
            broker_socket,
        };
        let instances: Vec<InstanceId> = lock(&self.shared.instances).keys().cloned().collect();
        for instance in instances {
            self.shared
                .configure(&link, &instance)
                .await
                .map_err(|e| e.to_string())?;
        }
        let probe =
            tokio::time::timeout(CONFIGURE_TIMEOUT, link.conn.call(frame::PROBE, json!({}))).await;
        match probe {
            Ok(Ok(answer)) if answer["ready"].as_bool() == Some(true) => Ok(PreparedSwap { link }),
            Ok(Ok(answer)) => Err(format!(
                "candidate {} probe reported not ready: {}",
                self.shared.provider.bundle, answer["detail"]
            )),
            Ok(Err(err)) => Err(format!(
                "candidate {} probe failed: {err}",
                self.shared.provider.bundle
            )),
            Err(_) => Err(format!(
                "candidate {} probe timed out",
                self.shared.provider.bundle
            )),
        }
    }

    /// Atomically flips the active link and availability state to the prepared candidate,
    /// returning the replaced link's epoch (if one was active).
    pub fn commit_swap(&self, prepared: PreparedSwap) -> Option<u64> {
        let previous = self.shared.publish_link(prepared.link).ok().flatten();
        previous.map(|l| l.epoch)
    }

    /// Aborts a staged swap without touching the active link.
    pub fn abort_swap(&self, prepared: PreparedSwap) {
        let epoch = prepared.link.epoch;
        let ended: Vec<_> = {
            let mut flights = lock(&self.shared.flights);
            let keys: Vec<(u64, i64)> = flights
                .keys()
                .filter(|(e, _)| *e == epoch)
                .copied()
                .collect();
            keys.iter().filter_map(|k| flights.remove(k)).collect()
        };
        for flight in ended {
            flight.ended.send_replace(true);
        }
    }

    /// Waits up to `timeout` for all currently active in-flight RPCs to finish without
    /// cancelling or stopping running workloads. Returns `Ok(())` when all complete, or
    /// `Err(remaining)` with the count still active when `timeout` elapses.
    pub async fn drain_flights(&self, timeout: Duration) -> Result<(), usize> {
        let mut watchers: Vec<_> = lock(&self.shared.flights)
            .values()
            .map(|f| f.ended.subscribe())
            .collect();
        if watchers.is_empty() {
            return Ok(());
        }
        let wait_all = async {
            for rx in &mut watchers {
                let _ = rx.wait_for(|done| *done).await;
            }
        };
        if tokio::time::timeout(timeout, wait_all).await.is_ok() {
            return Ok(());
        }
        let remaining = watchers.iter().filter(|rx| !*rx.borrow()).count().max(1);
        Err(remaining)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remote::{Forbidden, Session};
    use crate::role::Provider;
    use crate::wire::method;
    use sw_compute::{Deps, InstanceConfig, InstanceId, InventoryQuery, SystemClock};
    use sw_kernel_types::SchemaDoc;
    use tokio::io::BufReader;

    fn test_session() -> Session {
        let member = json!({
            "kind": "k",
            "verbs": ["inventory"],
            "file_transfer": true,
            "constraints": {
                "architectures": ["amd64"],
                "isolation": "container",
                "persistence": "persistent",
                "allocation": "allocate",
                "hosts": []
            },
            "class": "evidence_only",
        });
        let schema = SchemaDoc::parse(r#"{"type":"object"}"#).expect("a schema");
        let session = Session::new(
            Provider::read("k", &member, schema).expect("a role"),
            Forbidden::default(),
        );
        let factory = session.factory();
        let deps = Deps {
            clock: Arc::new(SystemClock),
            process: None,
            http: None,
            secrets: None,
        };
        let cfg = InstanceConfig {
            id: InstanceId::new("inst-1").unwrap(),
            kind: factory.kind.clone(),
            configuration: json!({}),
        };
        let _ = (factory.build)(&factory, &cfg, &deps).expect("built");
        session
    }

    fn spawn_responder(
        configure_ok: bool,
        probe_ready: bool,
        delay_inventory: Option<tokio::sync::oneshot::Receiver<()>>,
        tag: &'static str,
    ) -> (Conn, tokio::task::JoinHandle<()>) {
        let (ours, theirs) = tokio::io::duplex(4096);
        let (r1, w1) = tokio::io::split(ours);
        let (r2, w2) = tokio::io::split(theirs);
        let (conn, _inbox) = Conn::open(BufReader::new(r1), w1);
        let (peer, mut peer_inbox) = Conn::open(BufReader::new(r2), w2);
        let handle = tokio::spawn(async move {
            let mut delay = delay_inventory;
            while let Some(req) = peer_inbox.requests.recv().await {
                match req.method.as_str() {
                    method::CONFIGURE => {
                        if configure_ok {
                            let mut caps =
                                sw_compute::TransferCapabilities::bounded_exec_baseline(1);
                            caps.atomic_file_replace = tag != "v1";
                            caps.max_request_bytes = if tag == "v1" { 65536 } else { 1024 };
                            peer.answer(req.id, Ok(json!({"file_transfer": caps})))
                                .expect("configure reply");
                        } else {
                            let _ = peer.answer(
                                req.id,
                                Err(crate::frame::RpcError {
                                    code: crate::frame::FAILED,
                                    message: "configure refused".into(),
                                    data: None,
                                }),
                            );
                        }
                    }
                    frame::PROBE => {
                        let _ =
                            peer.answer(req.id, Ok(json!({ "ready": probe_ready, "detail": tag })));
                    }
                    method::INVENTORY => {
                        if let Some(gate) = delay.take() {
                            let _ = gate.await;
                        }
                        let page = sw_compute::InventoryPage {
                            resources: vec![sw_compute::Resource {
                                id: sw_compute::ResourceId(tag.into()),
                                name: tag.into(),
                                external_id: None,
                                generation: sw_compute::ResourceGeneration(1),
                                state: sw_compute::MachineState::Running,
                                platform: sw_compute::Platform::default(),
                                memory_mib: None,
                                actions: Default::default(),
                                idle_since: None,
                                provenance: None,
                                channel: None,
                                address: None,
                                metadata: Default::default(),
                            }],
                            coverage: Vec::new(),
                            etag: None,
                            not_modified: false,
                        };
                        let _ = peer.answer(req.id, Ok(json!(page)));
                    }
                    _ => {}
                }
            }
        });
        (conn, handle)
    }

    #[tokio::test]
    async fn prepare_abort_and_commit_preserve_active_link_and_drain_flights() {
        let session = test_session();
        let factory = session.factory();
        let deps = Deps {
            clock: Arc::new(SystemClock),
            process: None,
            http: None,
            secrets: None,
        };
        let inst = (factory.build)(
            &factory,
            &InstanceConfig {
                id: InstanceId::new("inst-1").unwrap(),
                kind: factory.kind.clone(),
                configuration: json!({}),
            },
            &deps,
        )
        .unwrap();
        let inv = inst.inventory.clone().unwrap();
        let ft = inst.file_transfer.clone().expect("transfer");
        let cold = ft.capabilities();
        assert!(cold.atomic_file_replace && !cold.binary_stream);

        let (gate_tx, gate_rx) = tokio::sync::oneshot::channel();
        let (conn1, h1) = spawn_responder(true, true, Some(gate_rx), "v1");
        let ep1 = session
            .attach(conn1, Arc::new(Limit::new(2)), "gen-v1".into(), None)
            .await
            .unwrap();
        assert_eq!(session.active_epoch(), Some(ep1));

        let v1 = ft.capabilities();
        assert!(!v1.atomic_file_replace);
        assert_eq!(ft.configured_capabilities().await.unwrap(), v1);
        assert_eq!(v1.max_request_bytes, 65536);

        // Failing candidate (probe ready=false) does not disrupt v1.
        let (bad_conn, h_bad) = spawn_responder(true, false, None, "bad");
        let err = session
            .prepare_swap(bad_conn, Arc::new(Limit::new(2)), "gen-bad".into(), None)
            .await
            .unwrap_err();
        assert!(err.contains("not ready"), "{err}");
        assert_eq!(ft.capabilities(), v1);
        assert_eq!(session.active_epoch(), Some(ep1));
        assert_eq!(session.active_generation().as_deref(), Some("gen-v1"));

        // Start an in-flight RPC on v1, verify drain_flights times out while held, then completes.
        let call = tokio::spawn({
            let inv = inv.clone();
            async move { inv.observe(InventoryQuery::default()).await }
        });
        // Yield until the RPC flight is registered.
        for _ in 0..10_000 {
            if session.in_flight() > 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(session.in_flight() > 0, "RPC flight was never registered");
        assert_eq!(
            session.drain_flights(Duration::from_millis(5)).await,
            Err(1)
        );

        // Stage v2 while v1 is in-flight; active link stays v1.
        let (conn2, h2) = spawn_responder(true, true, None, "v2");
        let prepared = session
            .prepare_swap(conn2, Arc::new(Limit::new(2)), "gen-v2".into(), None)
            .await
            .unwrap();
        assert_eq!(session.active_epoch(), Some(ep1));

        assert_eq!(
            ft.capabilities(),
            v1,
            "the prepared link cannot change active caps"
        );
        // Let v1's in-flight RPC finish and verify drain succeeds.
        let _ = gate_tx.send(());
        assert_eq!(session.drain_flights(Duration::from_secs(1)).await, Ok(()));
        let page1 = call.await.unwrap().unwrap();
        assert_eq!(page1.resources[0].name, "v1");

        // Flip to v2 atomically and confirm new calls hit v2.
        let prev = session.commit_swap(prepared);
        assert_eq!(prev, Some(ep1));
        assert_eq!(session.active_generation().as_deref(), Some("gen-v2"));
        let page2 = inv.observe(InventoryQuery::default()).await.unwrap();
        assert_eq!(page2.resources[0].name, "v2");

        assert_eq!(ft.capabilities().max_request_bytes, 1024);
        assert!(ft.capabilities().atomic_file_replace);
        let rebuilt = (factory.build)(
            &factory,
            &InstanceConfig {
                id: InstanceId::new("inst-1").unwrap(),
                kind: factory.kind.clone(),
                configuration: json!({"revision": 2}),
            },
            &deps,
        )
        .expect("rebuild");
        let ft = rebuilt.file_transfer.expect("rebuilt transfer");
        assert_eq!(
            ft.capabilities(),
            cold,
            "rebuild invalidates the old answer"
        );
        // A plan may be the first call after rebuild. No inventory round trip
        // or running guest is required to learn the configured 1 KiB ceiling.
        let planned = ft.configured_capabilities().await.expect("reconfigure");
        assert_eq!(planned.max_request_bytes, 1024);
        assert_eq!(planned, ft.capabilities());
        assert_eq!(ft.capabilities().max_request_bytes, 1024);
        session.detach(session.active_epoch().expect("attached"));
        assert_eq!(ft.capabilities(), cold);

        h1.abort();
        h_bad.abort();
        h2.abort();
    }
}
