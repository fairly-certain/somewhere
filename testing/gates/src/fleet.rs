//! Multi-authority `Fleet` harness: one catalogue and `n` authorities on a fake tailnet.

use std::sync::Arc;

use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::harness::{Harness, Options, short_dir};
use crate::pair::{FakeNode, FakeTailnet, LocalApi, PAIR_APPROVALS, wait_for_peer_hello};

/// One catalogue (`forge-cat.fake.ts.net`) and `n` authorities (`forge-a0000.fake.ts.net`, ...)
/// on one [`FakeTailnet`], each reaching the catalogue through its own TCP forwarder so the
/// catalogue's fake LocalAPI identifies every peer by source port.
pub struct Fleet {
    pub catalogue: Harness,
    pub authorities: Vec<Harness>,
    pub catalogue_api: Arc<LocalApi>,
    pub forwards: Vec<u16>,
    pub tailnet: FakeTailnet,
    _apis: Vec<LocalApi>,
    shutdown_tx: watch::Sender<bool>,
    forward_tasks: JoinSet<()>,
    forward_rt: Option<tokio::runtime::Runtime>,
    _dir: TempDir,
}

impl std::fmt::Debug for Fleet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Fleet")
            .field("catalogue", &self.catalogue)
            .field("authorities", &self.authorities)
            .field("forwards", &self.forwards)
            .field("tailnet", &self.tailnet)
            .finish_non_exhaustive()
    }
}

impl Fleet {
    /// Returns the catalogue node (`nodes[0]`).
    pub fn catalogue_node(&self) -> &FakeNode {
        &self.tailnet.nodes[0]
    }

    /// Returns authority `i`'s node (`nodes[i + 1]`).
    pub fn authority_node(&self, i: usize) -> &FakeNode {
        &self.tailnet.nodes[i + 1]
    }

    /// Returns the address authority `i` enrols the catalogue at (`<cat-name>:<forward-port>`).
    pub fn forward_address(&self, i: usize) -> String {
        format!("{}:{}", self.catalogue_node().name, self.forwards[i])
    }

    /// Starts the catalogue and `n` authorities, panicking if `SOMEWHERE_SWD_HARNESS` is unset.
    pub fn start<F>(test_name: &str, n: usize, catalogue: &str, authority: F) -> Self
    where
        F: FnMut(usize) -> String,
    {
        Self::try_start(test_name, n, catalogue, authority)
            .unwrap_or_else(|| panic!("SOMEWHERE_SWD_HARNESS is unset"))
    }

    /// Starts the catalogue and `n` authorities, returning `None` when `SOMEWHERE_SWD_HARNESS`
    /// is unset and optional.
    pub fn try_start<F>(
        test_name: &str,
        n: usize,
        catalogue: &str,
        mut authority: F,
    ) -> Option<Self>
    where
        F: FnMut(usize) -> String,
    {
        let dir = short_dir("ff").unwrap_or_else(|e| panic!("{e}"));
        let mut owned_names = Vec::with_capacity(n + 1);
        owned_names.push("cat".to_owned());
        for i in 0..n {
            owned_names.push(format!("a{i:04}"));
        }
        let name_refs: Vec<&str> = owned_names.iter().map(String::as_str).collect();
        let tailnet = FakeTailnet::new(dir.path(), &name_refs).unwrap_or_else(|e| panic!("{e}"));

        let start_node =
            |label: &str, node: &FakeNode, extra_cfg: String| -> Option<(Harness, LocalApi)> {
                let api = tailnet
                    .serve_local_api(node)
                    .unwrap_or_else(|e| panic!("serve local api {label}: {e}"));
                let local_name = node.name.split('.').next().unwrap_or(&node.name);
                let cfg = format!(
                    "fleet:\n  local_name: {local_name}\n  port: {}\n{extra_cfg}",
                    node.port
                );
                let h = Harness::try_start(
                    &format!("{test_name}-{label}"),
                    Options {
                        config: cfg,
                        approvals: Some(PAIR_APPROVALS.to_owned()),
                        args: vec![
                            "--tailnet".to_owned(),
                            "--localapi".to_owned(),
                            api.socket.display().to_string(),
                            "--peer-roots".to_owned(),
                            tailnet.roots.display().to_string(),
                        ],
                        ..Options::default()
                    },
                )?;
                Some((h, api))
            };

        let (cat_h, cat_api) = start_node("cat", &tailnet.nodes[0], catalogue.to_owned())?;
        let catalogue_api = Arc::new(cat_api);
        let mut authorities = Vec::with_capacity(n);
        let mut apis = Vec::with_capacity(n);
        for i in 0..n {
            let (h, api) = start_node(&format!("a{i:04}"), &tailnet.nodes[i + 1], authority(i))?;
            authorities.push(h);
            apis.push(api);
        }

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap_or_else(|e| panic!("build fleet forwarder runtime: {e}"));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut forward_tasks = JoinSet::new();
        let mut forwards = Vec::with_capacity(n);
        let target = tailnet.nodes[0].address();
        {
            let _guard = rt.enter();
            for i in 0..n {
                let node = tailnet.nodes[i + 1].clone();
                let api = Arc::clone(&catalogue_api);
                let target = target.clone();
                let mut rx = shutdown_rx.clone();
                let listener = rt
                    .block_on(TcpListener::bind("127.0.0.1:0"))
                    .unwrap_or_else(|e| panic!("bind forwarder for {}: {e}", node.name));
                let port = listener
                    .local_addr()
                    .unwrap_or_else(|e| panic!("forwarder local_addr: {e}"))
                    .port();
                forwards.push(port);
                forward_tasks.spawn(async move {
                    let mut pipes = JoinSet::new();
                    loop {
                        tokio::select! {
                            _ = rx.changed() => break,
                            accepted = listener.accept() => {
                                let Ok((mut inbound, _)) = accepted else {
                                    break;
                                };
                                let Ok(mut outbound) = TcpStream::connect(&target).await else {
                                    continue;
                                };
                                if let Ok(local) = outbound.local_addr() {
                                    api.learn(&local.to_string(), node.clone());
                                }
                                pipes.spawn(async move {
                                    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                                });
                            }
                        }
                    }
                    pipes.abort_all();
                });
            }
        }

        let client = tailnet.client().unwrap_or_else(|e| panic!("{e}"));
        for node in &tailnet.nodes {
            wait_for_peer_hello(&client, node);
        }

        Some(Self {
            catalogue: cat_h,
            authorities,
            catalogue_api,
            forwards,
            tailnet,
            _apis: apis,
            shutdown_tx,
            forward_tasks,
            forward_rt: Some(rt),
            _dir: dir,
        })
    }
}

impl Drop for Fleet {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.forward_tasks.abort_all();
        if let Some(rt) = self.forward_rt.take() {
            rt.shutdown_background();
        }
    }
}
