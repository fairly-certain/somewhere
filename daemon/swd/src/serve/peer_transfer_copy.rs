//! Production daemon-mediated cross-host and cloud file copy coordinator (`POST /v1/transfers/copy`).
//!
//! Selects and executes the real Phase 5 transfer planes:
//! - Brokered object rendezvous (`rendezvous-r2` / `rendezvous-s3` / `rendezvous-gcs`) via
//!   [`sw_compute::RendezvousCoordinator`] when above the crossover threshold under `approved_network`.
//! - Authenticated federated peer streams (`federated_peer_stream` / `cloud_to_host_to_peer_relay`
//!   / `peer_to_local_stream`) via [`sw_federation::copy_peer_to_peer`] and
//!   [`sw_federation::relay_reader_to_peer`].
//! - Direct local `FileTransfer` streaming (`local_file_transfer`) when both machines live on this
//!   daemon, preserving source file mode when `--mode` is omitted.

use std::io::{Seek as _, SeekFrom, Write as _};
use std::sync::Arc;

use sw_compute::{
    DEFAULT_RENDEZVOUS_CROSSOVER_BYTES, DEFAULT_RENDEZVOUS_PART_BYTES, NetworkScope,
    RendezvousConfig, RendezvousCoordinator, RendezvousCredentials, RendezvousHttp,
    RendezvousProviderKind, RendezvousUploadRequest, check_rendezvous_policy, sha256_hex,
    validate_transfer_path,
};
use sw_federation::transfer::{PeerTransferTarget, reason as transfer_reason};
use sw_federation::{Federation, PeerTransferTransport, copy_peer_to_peer, relay_reader_to_peer};
use sw_kernel::{EffectError, EffectFuture};
use sw_transport::{TransferCopy, TransferCopyRequest, TransferCopyResponse, Transport};

use super::{ReqwestRendezvousHttp, SwdPeerTransferBackend, effect_err, map_provider_err};

#[path = "peer_transfer_io.rs"]
mod io;

/// Runtime rendezvous configuration + HTTP implementation used by [`SwdTransferCopy`].
#[derive(Debug, Clone)]
pub(crate) struct RendezvousRuntime {
    pub config: RendezvousConfig,
    pub credentials: RendezvousCredentials,
    pub http: Arc<dyn RendezvousHttp>,
}

/// Resolves a peer host label to an authenticated [`PeerTransferTransport`].
pub(crate) trait PeerTransportResolver: Send + Sync + std::fmt::Debug {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
    ) -> EffectFuture<'a, Result<Arc<dyn PeerTransferTransport>, EffectError>>;

    fn local_daemon_id(&self) -> Option<String> {
        None
    }
}

#[derive(Debug)]
struct FederationPeerResolver {
    federation: Arc<Federation>,
}

impl PeerTransportResolver for FederationPeerResolver {
    fn local_daemon_id(&self) -> Option<String> {
        self.federation.own_daemon_id().map(|id| id.to_string())
    }

    fn resolve<'a>(
        &'a self,
        host: &'a str,
    ) -> EffectFuture<'a, Result<Arc<dyn PeerTransferTransport>, EffectError>> {
        let fed = self.federation.clone();
        let needle = host.trim().to_owned();
        Box::pin(async move {
            let (_, peers) = fed.peers_now_cached().await?;
            let matched = peers.iter().find(|p| {
                p.active_peer()
                    && (p.daemon.eq_ignore_ascii_case(&needle)
                        || p.node.eq_ignore_ascii_case(&needle)
                        || p.display_name
                            .as_deref()
                            .is_some_and(|d| d.eq_ignore_ascii_case(&needle))
                        || p.address
                            .as_deref()
                            .is_some_and(|a| a.eq_ignore_ascii_case(&needle)))
            });
            let Some(peer) = matched else {
                return Err(effect_err(
                    transfer_reason::SW_TRANSFER_UNSUPPORTED,
                    format!("peer host {needle:?} is not an enrolled active peer"),
                ));
            };
            let addr = peer
                .address
                .as_deref()
                .or_else(|| peer.endpoints.first().map(String::as_str))
                .ok_or_else(|| {
                    effect_err(
                        transfer_reason::SW_TRANSFER_UNSUPPORTED,
                        format!("enrolled peer {needle:?} has no reachable address"),
                    )
                })?;
            let tx = fed.peer_transfer_transport(addr, Some(peer.node.clone()))?;
            Ok(Arc::new(tx) as Arc<dyn PeerTransferTransport>)
        })
    }
}

/// Composition-root coordinator backing `POST /v1/transfers/copy`.
pub(crate) struct SwdTransferCopy {
    backend: Arc<SwdPeerTransferBackend>,
    local_host: String,
    peer_resolver: Arc<dyn PeerTransportResolver>,
    rendezvous: Option<RendezvousRuntime>,
}

impl std::fmt::Debug for SwdTransferCopy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SwdTransferCopy")
            .field("local_host", &self.local_host)
            .field("has_rendezvous", &self.rendezvous.is_some())
            .finish_non_exhaustive()
    }
}

/// Attaches `POST /v1/transfers/copy` onto `transport` whenever [`SwdPeerTransferBackend`] is
/// registered on `federation`.
pub(crate) fn with_transport(transport: Transport, federation: &Arc<Federation>) -> Transport {
    let Some(raw) = federation.transfer_backend() else {
        return transport;
    };
    let Some(concrete) = (&**raw as &dyn std::any::Any).downcast_ref::<SwdPeerTransferBackend>()
    else {
        return transport;
    };
    let backend = Arc::new(SwdPeerTransferBackend {
        instances: concrete.instances.clone(),
        offload_artifacts: concrete.offload_artifacts.clone(),
        daemon: concrete.daemon.clone(),
        clock: concrete.clock.clone(),
        artifact_io_budget: concrete.artifact_io_budget.clone(),
    });
    let coordinator = Arc::new(SwdTransferCopy {
        backend,
        local_host: crate::config::short_host_name(),
        peer_resolver: Arc::new(FederationPeerResolver {
            federation: federation.clone(),
        }),
        rendezvous: rendezvous_from_env(),
    });
    transport.with_transfer_copy(coordinator)
}

fn rendezvous_from_env() -> Option<RendezvousRuntime> {
    let endpoint = std::env::var("SW_RENDEZVOUS_ENDPOINT").ok()?;
    let bucket = std::env::var("SW_RENDEZVOUS_BUCKET").ok()?;
    let kind = match std::env::var("SW_RENDEZVOUS_PROVIDER")
        .unwrap_or_else(|_| "r2".into())
        .to_ascii_lowercase()
        .as_str()
    {
        "s3" => RendezvousProviderKind::S3,
        "gcs" => RendezvousProviderKind::Gcs,
        _ => RendezvousProviderKind::R2,
    };
    let credentials = match kind {
        RendezvousProviderKind::Gcs => RendezvousCredentials::Bearer {
            token: std::env::var("SW_RENDEZVOUS_BEARER_TOKEN").ok()?,
        },
        RendezvousProviderKind::R2 | RendezvousProviderKind::S3 => RendezvousCredentials::SigV4 {
            access_key_id: std::env::var("SW_RENDEZVOUS_ACCESS_KEY_ID").ok()?,
            secret_access_key: std::env::var("SW_RENDEZVOUS_SECRET_ACCESS_KEY").ok()?,
            session_token: std::env::var("SW_RENDEZVOUS_SESSION_TOKEN").ok(),
        },
    };
    let http = Arc::new(ReqwestRendezvousHttp::new().ok()?);
    let crossover_bytes = std::env::var("SW_RENDEZVOUS_CROSSOVER_BYTES")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(DEFAULT_RENDEZVOUS_CROSSOVER_BYTES);
    Some(RendezvousRuntime {
        config: RendezvousConfig {
            kind,
            endpoint,
            region: std::env::var("SW_RENDEZVOUS_REGION").unwrap_or_else(|_| "auto".into()),
            bucket,
            key_prefix: std::env::var("SW_RENDEZVOUS_PREFIX")
                .unwrap_or_else(|_| "sw-rendezvous".into()),
            part_size_bytes: DEFAULT_RENDEZVOUS_PART_BYTES,
            crossover_bytes,
            allow_insecure_loopback: false,
            allow_small_test_parts: false,
        },
        credentials,
        http,
    })
}

fn parse_network_scope(raw: &str) -> Result<NetworkScope, EffectError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "local_only" => Ok(NetworkScope::LocalOnly),
        "existing_control_only" => Ok(NetworkScope::ExistingControlOnly),
        "" | "approved_network" => Ok(NetworkScope::ApprovedNetwork),
        other => Err(effect_err(
            transfer_reason::SW_TRANSFER_UNSUPPORTED,
            format!("invalid network_scope {other:?}"),
        )),
    }
}

impl SwdTransferCopy {
    fn is_remote_host(&self, host: Option<&str>) -> Option<String> {
        let h = host.map(str::trim).filter(|s| !s.is_empty())?;
        if h.eq_ignore_ascii_case(&self.local_host)
            || self
                .peer_resolver
                .local_daemon_id()
                .is_some_and(|id| h.eq_ignore_ascii_case(&id))
        {
            None
        } else {
            Some(h.to_owned())
        }
    }
}

impl TransferCopy for SwdTransferCopy {
    fn copy_file<'a>(
        &'a self,
        req: TransferCopyRequest,
    ) -> EffectFuture<'a, Result<TransferCopyResponse, EffectError>> {
        Box::pin(async move {
            let scope = parse_network_scope(&req.network_scope)?;
            let src_remote_host = self.is_remote_host(req.src_host.as_deref());
            let dst_remote_host = self.is_remote_host(req.dst_host.as_deref());
            if (src_remote_host.is_some() || dst_remote_host.is_some())
                && !scope.permits(NetworkScope::ApprovedNetwork)
            {
                return Err(effect_err(
                    transfer_reason::SW_TRANSFER_NETWORK_FORBIDDEN,
                    format!(
                        "cross-host transfer requires approved_network (current policy: {})",
                        req.network_scope
                    ),
                ));
            }
            let op_id = format!(
                "xcopy_{}",
                &sha256_hex(
                    format!(
                        "{}:{}:{}:{}:{}",
                        req.src_machine,
                        req.src_path,
                        req.dst_machine,
                        req.dst_path,
                        self.backend.clock.now()
                    )
                    .as_bytes()
                )[..16]
            );

            // Case 1: Both source and destination live on remote peers -> federated peer stream!
            if let (Some(sh), Some(dh)) = (&src_remote_host, &dst_remote_host) {
                let src_tx = self.peer_resolver.resolve(sh).await?;
                let dst_tx = self.peer_resolver.resolve(dh).await?;
                let receipt = copy_peer_to_peer(
                    src_tx.as_ref(),
                    PeerTransferTarget::MachineFile {
                        machine: req.src_machine,
                        path: req.src_path,
                        expected_generation: None,
                    },
                    dst_tx.as_ref(),
                    PeerTransferTarget::MachineFile {
                        machine: req.dst_machine,
                        path: req.dst_path,
                        expected_generation: None,
                    },
                    req.mode,
                    &req.network_scope,
                    req.chunk_bytes,
                )
                .await?;
                return Ok(TransferCopyResponse {
                    route: receipt.route,
                    bytes: receipt.bytes_copied,
                    chunks: receipt.chunks_transferred,
                    sha256: receipt.sha256,
                    mode: receipt.mode,
                    resumed_bytes: 0,
                });
            }

            // Case 2: Remote peer source -> local destination!
            if let Some(sh) = &src_remote_host {
                let src_tx = self.peer_resolver.resolve(sh).await?;
                let (dst_inst, dst_name) = self.backend.resolve_target(&req.dst_machine).await?;
                let dst_clean =
                    validate_transfer_path(&req.dst_path, &dst_name).map_err(map_provider_err)?;
                return io::pull_peer_to_local(
                    &self.backend,
                    src_tx.as_ref(),
                    PeerTransferTarget::MachineFile {
                        machine: req.src_machine,
                        path: req.src_path,
                        expected_generation: None,
                    },
                    &dst_inst,
                    &dst_name,
                    &dst_clean,
                    &op_id,
                    req.mode,
                    &req.network_scope,
                    req.chunk_bytes,
                )
                .await;
            }

            // Source lives on THIS daemon: stream bounded chunks into an anonymous private temp
            // file so large files never sit in daemon RAM.
            let (src_inst, src_name) = self.backend.resolve_target(&req.src_machine).await?;
            let src_clean =
                validate_transfer_path(&req.src_path, &src_name).map_err(map_provider_err)?;
            let mut staged_src = io::stream_local_to_temp_file(
                &self.backend,
                &src_inst,
                &src_name,
                &src_clean,
                &op_id,
                req.chunk_bytes,
            )
            .await?;
            let effective_mode = req.mode.unwrap_or(staged_src.mode);

            // Check brokered object rendezvous crossover (R2 / S3 / GCS) when configured!
            if let Some(rv) = &self.rendezvous {
                let crossover = req.crossover_bytes.unwrap_or(rv.config.crossover_bytes);
                let use_rv = check_rendezvous_policy(
                    staged_src.size,
                    crossover,
                    scope,
                    false,
                    &req.dst_machine,
                )
                .map_err(map_provider_err)?;
                if use_rv {
                    let coord = RendezvousCoordinator {
                        config: &rv.config,
                        credentials: &rv.credentials,
                        http: rv.http.as_ref(),
                        clock: self.backend.clock.as_ref(),
                    };
                    let up = coord
                        .upload_stream(
                            RendezvousUploadRequest {
                                transfer_id: &op_id,
                                resource: &req.dst_machine,
                                total_size_bytes: staged_src.size,
                                expected_sha256: &staged_src.sha256,
                                generation: 1,
                                allowed_network: scope,
                                checkpoint: None,
                                on_checkpoint: None,
                            },
                            &mut staged_src.file,
                        )
                        .await
                        .map_err(map_provider_err)?;
                    // Stream downloaded rendezvous chunks directly to a private disk temp file!
                    let mut dl_file = tempfile::tempfile().map_err(|e| {
                        effect_err(
                            transfer_reason::SW_TRANSFER_INTEGRITY,
                            format!("create rendezvous download temp file: {e}"),
                        )
                    })?;
                    let _ = coord
                        .download_stream(
                            &up.object_key,
                            staged_src.size,
                            &staged_src.sha256,
                            scope,
                            true,
                            &req.dst_machine,
                            |chunk| {
                                dl_file.write_all(chunk).map_err(|e| {
                                    sw_compute::ProviderError::Failed {
                                        reason: sw_compute::reason::SW_PROVIDER_FAILED,
                                        message: format!(
                                            "write rendezvous download temp file: {e}"
                                        ),
                                    }
                                })
                            },
                        )
                        .await
                        .map_err(map_provider_err)?;
                    dl_file.seek(SeekFrom::Start(0)).map_err(|e| {
                        effect_err(
                            transfer_reason::SW_TRANSFER_INTEGRITY,
                            format!("rewind rendezvous download temp file: {e}"),
                        )
                    })?;
                    if let Some(dh) = &dst_remote_host {
                        let dst_tx = self.peer_resolver.resolve(dh).await?;
                        let receipt = relay_reader_to_peer(
                            &mut dl_file,
                            dst_tx.as_ref(),
                            PeerTransferTarget::MachineFile {
                                machine: req.dst_machine,
                                path: req.dst_path,
                                expected_generation: None,
                            },
                            effective_mode,
                            &req.network_scope,
                            req.chunk_bytes,
                        )
                        .await?;
                        return Ok(TransferCopyResponse {
                            route: format!("rendezvous-{}", rv.config.kind.as_str()),
                            bytes: receipt.bytes_copied,
                            chunks: up.parts_uploaded.saturating_add(receipt.chunks_transferred),
                            sha256: receipt.sha256,
                            mode: receipt.mode,
                            resumed_bytes: 0,
                        });
                    }
                    let (dst_inst, dst_name) =
                        self.backend.resolve_target(&req.dst_machine).await?;
                    let dst_clean = validate_transfer_path(&req.dst_path, &dst_name)
                        .map_err(map_provider_err)?;
                    let dst_chunks = io::stream_file_to_local(
                        &self.backend,
                        &dst_inst,
                        &dst_name,
                        &dst_clean,
                        &op_id,
                        &mut dl_file,
                        staged_src.size,
                        &staged_src.sha256,
                        effective_mode,
                        req.chunk_bytes,
                    )
                    .await?;
                    return Ok(TransferCopyResponse {
                        route: format!("rendezvous-{}", rv.config.kind.as_str()),
                        bytes: staged_src.size,
                        chunks: up.parts_uploaded.saturating_add(dst_chunks),
                        sha256: staged_src.sha256,
                        mode: effective_mode,
                        resumed_bytes: 0,
                    });
                }
            }

            // Case 3: Local source -> remote peer destination (two-hop relay)!
            if let Some(dh) = &dst_remote_host {
                let dst_tx = self.peer_resolver.resolve(dh).await?;
                let receipt = relay_reader_to_peer(
                    &mut staged_src.file,
                    dst_tx.as_ref(),
                    PeerTransferTarget::MachineFile {
                        machine: req.dst_machine,
                        path: req.dst_path,
                        expected_generation: None,
                    },
                    effective_mode,
                    &req.network_scope,
                    req.chunk_bytes,
                )
                .await?;
                return Ok(TransferCopyResponse {
                    route: receipt.route,
                    bytes: receipt.bytes_copied,
                    chunks: staged_src.chunks.saturating_add(receipt.chunks_transferred),
                    sha256: receipt.sha256,
                    mode: receipt.mode,
                    resumed_bytes: 0,
                });
            }

            // Case 4: Both machines live on this daemon -> direct local FileTransfer streaming!
            let (dst_inst, dst_name) = self.backend.resolve_target(&req.dst_machine).await?;
            let dst_clean =
                validate_transfer_path(&req.dst_path, &dst_name).map_err(map_provider_err)?;
            let dst_chunks = io::stream_file_to_local(
                &self.backend,
                &dst_inst,
                &dst_name,
                &dst_clean,
                &op_id,
                &mut staged_src.file,
                staged_src.size,
                &staged_src.sha256,
                effective_mode,
                req.chunk_bytes,
            )
            .await?;
            Ok(TransferCopyResponse {
                route: "local_file_transfer".into(),
                bytes: staged_src.size,
                chunks: staged_src.chunks.saturating_add(dst_chunks),
                sha256: staged_src.sha256,
                mode: effective_mode,
                resumed_bytes: 0,
            })
        })
    }
}

#[cfg(test)]
#[path = "peer_transfer_copy_tests.rs"]
mod tests;
