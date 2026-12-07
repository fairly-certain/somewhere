//! Composition-root Plugged-In device-seat coordinator (`swd/src/serve/devices.rs`).
//!
//! Bridges:
//! - Local user-session `plugged-in-agent` over its peer-UID-verified Unix socket (`seat.sock`)
//! - `sw-federation`'s [`PeerSeatBackend`] (`/v1/peers/seat/*` over Tailscale HTTPS)
//! - `sw-transport`'s [`DeviceSeats`] (`/v1/devices/*` over `swd`'s local Unix socket)
//!
//! `swd` remains a pure control plane: zero input or QUIC traffic ever passes through `swd`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::future::join_all;
use serde_json::{Value, json};
use sw_federation::{Federation, Peer, PeerSeatBackend, PeerSeatCaller};
use sw_kernel::{Code, EffectError, EffectFuture, Reason};
use sw_transport::DeviceSeats;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

const AGENT_IO_TIMEOUT: Duration = Duration::from_secs(10);
const PEER_STATUS_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_AGENT_LINE_BYTES: usize = 1024 * 1024;

static SESSION_COUNTER: AtomicU64 = AtomicU64::new(1);

fn fail(code: Code, reason: &str, message: impl Into<String>) -> EffectError {
    EffectError {
        code,
        reason: Reason::read(reason.to_owned()),
        message: message.into(),
        retryable: false,
        chain: Vec::new(),
    }
}

fn peer_display_name(peer: &Peer) -> String {
    peer.display_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| peer.daemon.clone(), str::to_owned)
}

fn default_seat_socket_path() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("PLUGGED_IN_SEAT_DIR") {
        let p = PathBuf::from(explicit.trim());
        if p.is_absolute() {
            return Some(p.join("seat.sock"));
        }
    }
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var("HOME").ok()?;
        let h = PathBuf::from(home);
        if h.is_absolute() {
            return Some(h.join("Library/Application Support/plugged-in/run/seat.sock"));
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
            let p = PathBuf::from(xdg);
            if p.is_absolute() && p != Path::new("/tmp") {
                return Some(p.join("plugged-in/seat.sock"));
            }
        }
        let home = std::env::var("HOME").ok()?;
        let h = PathBuf::from(home);
        if h.is_absolute() {
            return Some(h.join(".local/state/plugged-in/run/seat.sock"));
        }
    }
    None
}

async fn call_local_agent(req: &Value) -> Result<Value, EffectError> {
    let Some(sock_path) = default_seat_socket_path() else {
        return Err(fail(
            Code::Failed,
            "SW_DEVICE_AGENT_UNAVAILABLE",
            "could not determine plugged-in-agent seat.sock path",
        ));
    };
    let io_fut = async {
        let mut stream = UnixStream::connect(&sock_path).await.map_err(|e| {
            fail(
                Code::AuthorityUnavailable,
                "SW_DEVICE_AGENT_UNAVAILABLE",
                format!(
                    "local plugged-in-agent is not running at {} ({e}); run install-agent script to start it",
                    sock_path.display()
                ),
            )
        })?;
        let mut payload = serde_json::to_vec(req).map_err(|e| {
            fail(
                Code::Failed,
                "SW_DEVICE_SEAT_PROTOCOL",
                format!("failed to serialize seat request: {e}"),
            )
        })?;
        payload.push(b'\n');
        stream.write_all(&payload).await.map_err(|e| {
            fail(
                Code::Failed,
                "SW_DEVICE_AGENT_IO",
                format!("failed writing to plugged-in-agent: {e}"),
            )
        })?;
        stream.flush().await.map_err(|e| {
            fail(
                Code::Failed,
                "SW_DEVICE_AGENT_IO",
                format!("failed flushing plugged-in-agent socket: {e}"),
            )
        })?;

        let (read_half, _) = stream.into_split();
        let mut reader = BufReader::new(tokio::io::AsyncReadExt::take(
            read_half,
            MAX_AGENT_LINE_BYTES as u64,
        ));
        let mut line = String::new();
        let n = reader.read_line(&mut line).await.map_err(|e| {
            fail(
                Code::Failed,
                "SW_DEVICE_AGENT_IO",
                format!("failed reading plugged-in-agent reply: {e}"),
            )
        })?;
        if n == 0 {
            return Err(fail(
                Code::Failed,
                "SW_DEVICE_AGENT_IO",
                "plugged-in-agent closed connection without replying",
            ));
        }
        let resp: Value = serde_json::from_str(line.trim()).map_err(|e| {
            fail(
                Code::Failed,
                "SW_DEVICE_SEAT_PROTOCOL",
                format!("invalid JSON from plugged-in-agent: {e}"),
            )
        })?;
        if resp.get("kind").and_then(Value::as_str) == Some("error") {
            let code_str = resp
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or("seat_error");
            let msg = resp
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("plugged-in-agent returned an error");
            let reason = match code_str {
                "needs_consent" => "SW_DEVICE_PERMISSION_REQUIRED",
                _ => "SW_DEVICE_SEAT_ERROR",
            };
            return Err(fail(Code::Failed, reason, msg));
        }
        Ok(resp)
    };

    tokio::time::timeout(AGENT_IO_TIMEOUT, io_fut)
        .await
        .map_err(|_| {
            fail(
                Code::Timeout,
                "SW_DEVICE_AGENT_TIMEOUT",
                "timed out waiting for local plugged-in-agent",
            )
        })?
}

fn normalize_edge(raw: &str) -> Result<&'static str, EffectError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "left" => Ok("left"),
        "right" => Ok("right"),
        "top" => Ok("top"),
        "bottom" => Ok("bottom"),
        other => Err(fail(
            Code::Failed,
            "SW_INTENT_ARGUMENTS",
            format!("invalid edge {other:?} (expected left|right|top|bottom)"),
        )),
    }
}

#[derive(Debug)]
struct Coordinator {
    federation: Arc<Federation>,
    edges_path: PathBuf,
    grants_path: PathBuf,
    edges: Mutex<BTreeMap<String, String>>,
    active_remote: Mutex<Option<(String, String)>>,
}

impl Coordinator {
    fn new(federation: Arc<Federation>, home: &Path) -> Self {
        let edges_path = home.join("device_edges.json");
        let grants_path = home.join("device_grants.json");
        let edges = std::fs::read_to_string(&edges_path)
            .ok()
            .and_then(|s| serde_json::from_str::<BTreeMap<String, String>>(&s).ok())
            .unwrap_or_default();
        Self {
            federation,
            edges_path,
            grants_path,
            edges: Mutex::new(edges),
            active_remote: Mutex::new(None),
        }
    }

    fn remembered_edge(&self, peer_id: &str) -> String {
        self.edges
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(peer_id)
            .cloned()
            .unwrap_or_else(|| "left".to_owned())
    }

    fn save_edge(&self, peer_id: &str, edge: &str) {
        let snapshot = {
            let mut map = self
                .edges
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            drop(map.insert(peer_id.to_owned(), edge.to_owned()));
            map.clone()
        };
        if let Ok(bytes) = serde_json::to_vec_pretty(&snapshot) {
            drop(sw_store::durable::replace(&self.edges_path, &bytes));
        }
    }

    fn has_explicit_grant(&self, daemon_id: &str) -> bool {
        std::fs::read_to_string(&self.grants_path)
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
            .is_some_and(|list| list.iter().any(|id| id == daemon_id))
    }

    fn is_authorized_caller(&self, caller: &PeerSeatCaller) -> bool {
        if let (Some(remote_login), Some(local_login)) = (
            caller.caller_login.as_deref(),
            caller.local_login.as_deref(),
        ) && !remote_login.is_empty()
            && remote_login.eq_ignore_ascii_case(local_login)
        {
            return true;
        }
        self.has_explicit_grant(&caller.peer.daemon)
    }

    fn next_session_id(&self) -> String {
        let seq = SESSION_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        format!("seat-{pid}-{seq}")
    }
}

impl PeerSeatBackend for Coordinator {
    fn seat_status(&self) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async move {
            let resp = call_local_agent(&json!({ "op": "status" })).await?;
            Ok(resp.get("descriptor").cloned().unwrap_or(resp))
        })
    }

    fn accept_offer(
        &self,
        caller: PeerSeatCaller,
        offer: Value,
        modifier_policy: String,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async move {
            if !self.is_authorized_caller(&caller) {
                let label = peer_display_name(&caller.peer);
                return Err(fail(
                    Code::DecisionDenied,
                    "SW_DEVICE_GRANT_REQUIRED",
                    format!(
                        "peer {label} ({}) is not under the same Tailscale login and has no explicit input-control grant in {}",
                        caller.peer.daemon,
                        self.grants_path.display()
                    ),
                ));
            }
            let resp = call_local_agent(&json!({
                "op": "accept_offer",
                "offer": offer,
                "modifier_policy": modifier_policy,
            }))
            .await?;
            Ok(resp.get("answer").cloned().unwrap_or(resp))
        })
    }

    fn stop_session(
        &self,
        _caller: Peer,
        session_id: Option<String>,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async move {
            let resp = call_local_agent(&json!({
                "op": "stop_session",
                "session_id": session_id,
            }))
            .await?;
            Ok(resp)
        })
    }
}

impl DeviceSeats for Coordinator {
    fn seats(&self) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async move {
            let local = match call_local_agent(&json!({ "op": "status" })).await {
                Ok(resp) => json!({
                    "agent_running": true,
                    "descriptor": resp.get("descriptor").cloned().unwrap_or(resp),
                }),
                Err(err) => json!({
                    "agent_running": false,
                    "error": err.message,
                }),
            };

            let remote_peers = self
                .federation
                .enrolled_remote_peers()
                .await
                .unwrap_or_default();
            let probes = remote_peers.into_iter().map(|peer| {
                let fed = self.federation.clone();
                let remembered_edge = self.remembered_edge(&peer.daemon);
                async move {
                    let display_name = peer_display_name(&peer);
                    let probe = tokio::time::timeout(
                        PEER_STATUS_TIMEOUT,
                        fed.peer_seat_status(&peer.daemon),
                    )
                    .await;
                    match probe {
                        Ok(Ok(desc)) => json!({
                            "daemon": peer.daemon,
                            "display_name": display_name,
                            "reachable": true,
                            "agent_running": true,
                            "readiness": desc.get("readiness").and_then(Value::as_str).unwrap_or("ready"),
                            "os": desc.get("os").and_then(Value::as_str).unwrap_or("unknown"),
                            "form_factor": desc.get("form_factor").and_then(Value::as_str).unwrap_or("desktop"),
                            "remembered_edge": remembered_edge,
                            "active_session": desc.get("active_session").cloned().unwrap_or(Value::Null),
                            "descriptor": desc,
                        }),
                        Ok(Err(err)) => json!({
                            "daemon": peer.daemon,
                            "display_name": display_name,
                            "reachable": false,
                            "agent_running": false,
                            "readiness": "unavailable",
                            "os": "unknown",
                            "form_factor": "desktop",
                            "remembered_edge": remembered_edge,
                            "error": err.message,
                        }),
                        Err(_) => json!({
                            "daemon": peer.daemon,
                            "display_name": display_name,
                            "reachable": false,
                            "agent_running": false,
                            "readiness": "unavailable",
                            "os": "unknown",
                            "form_factor": "desktop",
                            "remembered_edge": remembered_edge,
                            "error": "timed out probing peer seat status",
                        }),
                    }
                }
            });
            let peers = join_all(probes).await;

            Ok(json!({
                "local": local,
                "peers": peers,
            }))
        })
    }

    fn share(
        &self,
        peer_query: String,
        edge: String,
        enable_clipboard: bool,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async move {
            let edge = normalize_edge(&edge)?;
            let query_trimmed = peer_query.trim();
            let remote_peers = self.federation.enrolled_remote_peers().await?;
            let target = remote_peers
                .into_iter()
                .find(|p| {
                    p.daemon == query_trimmed
                        || p.display_name
                            .as_deref()
                            .is_some_and(|n| n.trim().eq_ignore_ascii_case(query_trimmed))
                })
                .ok_or_else(|| {
                    fail(
                        Code::AuthorityUnavailable,
                        "SW_PEER_UNKNOWN",
                        format!("no enrolled remote peer matches {peer_query:?}"),
                    )
                })?;

            let peer_label = peer_display_name(&target);
            let session_id = self.next_session_id();

            // 1. Prepare ephemeral mutually-pinned sender offer on local plugged-in-agent.
            let prep = call_local_agent(&json!({
                "op": "prepare_sender",
                "session_id": session_id,
                "peer_label": peer_label,
                "trigger_edge": edge,
                "enable_clipboard": enable_clipboard,
            }))
            .await?;
            let offer = prep.get("offer").cloned().ok_or_else(|| {
                fail(
                    Code::Failed,
                    "SW_DEVICE_SEAT_PROTOCOL",
                    "local plugged-in-agent did not return an offer",
                )
            })?;

            let modifier_policy = if cfg!(target_os = "macos") {
                "swap_gui_ctrl"
            } else {
                "physical"
            };

            // 2. Relay offer over Tailscale HTTPS to remote peer's swd -> activates remote agent.
            let answer = self
                .federation
                .peer_seat_offer(&target.daemon, offer, modifier_policy)
                .await?;

            // 3. Commit mutually-pinned QUIC sender on local plugged-in-agent.
            let commit = call_local_agent(&json!({
                "op": "commit_sender",
                "session_id": session_id,
                "answer": answer,
            }))
            .await?;

            self.save_edge(&target.daemon, edge);
            {
                let mut active = self
                    .active_remote
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *active = Some((target.daemon.clone(), session_id.clone()));
            }

            let message = commit
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("Mouse & keyboard sharing connected")
                .to_owned();

            Ok(json!({
                "message": message,
                "session_id": session_id,
                "peer": target.daemon,
                "peer_label": peer_label,
                "edge": edge,
            }))
        })
    }

    fn stop(
        &self,
        peer: Option<String>,
        session_id: Option<String>,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async move {
            let local_resp = call_local_agent(&json!({
                "op": "stop_session",
                "session_id": session_id,
            }))
            .await?;

            let remembered = {
                self.active_remote
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
            };
            let target_peer = peer.or_else(|| remembered.as_ref().map(|(p, _)| p.clone()));
            let target_sess = session_id.or_else(|| remembered.map(|(_, s)| s));
            if let Some(remote_id) = target_peer {
                drop(
                    self.federation
                        .peer_seat_stop(&remote_id, target_sess.as_deref())
                        .await,
                );
            }

            let message = local_resp
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("Mouse & keyboard sharing stopped")
                .to_owned();
            Ok(json!({ "message": message }))
        })
    }

    fn focus(&self, remote: bool) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async move {
            call_local_agent(&json!({
                "op": "request_focus",
                "remote": remote,
            }))
            .await
        })
    }

    fn permission(&self, kind: String) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async move {
            if kind == "reveal" {
                return call_local_agent(&json!({ "op": "reveal_agent_in_finder" })).await;
            }
            call_local_agent(&json!({
                "op": "request_permission",
                "kind": kind,
            }))
            .await
        })
    }
}

pub(super) fn adapter(federation: Arc<Federation>, home: &Path) -> Arc<dyn DeviceSeats> {
    let coordinator = Arc::new(Coordinator::new(federation.clone(), home));
    federation.set_seat_backend(coordinator.clone());
    coordinator
}
