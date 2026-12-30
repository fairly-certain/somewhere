//! Thin compatibility and wiring shim for the extracted `sw-mobile-session` crate.
//!
//! Keeps `crate::mobile_session::*` intact for `swd` callers while injecting `swd`'s own
//! `crate::process::Runner`, `sw_transport::guard::guard`, and
//! `crate::network_work::mobile_adb_reverse`.

pub use sw_mobile_session::*;

/// Converts a `sw_mobile_session::MobileNetworkConfig` into `ConfiguredNetwork::MobileAdbReverse`.
pub fn into_configured_network(cfg: MobileNetworkConfig) -> sw_family_network::ConfiguredNetwork {
    crate::network_work::mobile_adb_reverse(cfg.instance, cfg.boot_id)
}

/// Produces a `ConfiguredNetwork::MobileAdbReverse` bound to `handle`'s `boot_id`.
pub fn mobile_binding(
    handle: &ManagedSessionHandle,
    instance: &str,
) -> sw_family_network::ConfiguredNetwork {
    handle.mobile_binding_with(instance, |inst, boot_id| {
        crate::network_work::mobile_adb_reverse(inst, boot_id)
    })
}

/// Local Unix-socket HTTP router wired with `crate::process::Runner` and
/// `sw_transport::guard::guard`.
pub mod http {
    use std::path::PathBuf;
    use std::sync::Arc;

    use axum::Router;
    use sw_bundle::network_role::GuestRunner;
    pub use sw_mobile_session::http::*;

    /// Builds the local Unix-socket HTTP router for `/v1/mobile/*`, protected by
    /// `sw_transport::guard::guard`.
    pub fn router(
        manager: Arc<super::MobileSessionManager>,
        guest_runner: Option<Arc<dyn GuestRunner>>,
        socket_dir: PathBuf,
        owner: sw_transport::Owner,
    ) -> Router {
        router_unprotected(
            manager,
            guest_runner,
            Some(Arc::new(crate::process::Runner)),
            socket_dir,
        )
        .layer(axum::middleware::from_fn_with_state(
            Arc::new(owner),
            sw_transport::guard::guard,
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt;
    use std::sync::Arc;

    use http_body_util::{BodyExt, Full};
    use hyper::body::Bytes;
    use hyper::{Method, Request, StatusCode};
    use hyper_util::rt::TokioIo;
    use jiff::Timestamp;
    use sw_compute::ManualClock;
    use sw_kernel::Principal;
    use tokio::net::{UnixListener, UnixStream};
    use tokio::task::JoinSet;

    use super::*;

    #[tokio::test]
    async fn http_router_rejects_missing_api_header() {
        let dir = tempfile::tempdir_in("/tmp")
            .or_else(|_| tempfile::tempdir())
            .unwrap();
        let api_sock = dir.path().join("api-guard.sock");
        let ts: Timestamp = "2026-12-27T12:00:00Z".parse().unwrap();
        let mgr = Arc::new(MobileSessionManager::new(Arc::new(ManualClock::new(ts))));
        let owner = sw_transport::Owner {
            uid: std::fs::metadata(dir.path()).unwrap().uid(),
            principal: Principal::Person("dev@local".into()),
        };
        let router = http::router(mgr, None, dir.path().join("mob"), owner);
        let listener = UnixListener::bind(&api_sock).unwrap();
        let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
        let mut server_set = JoinSet::new();
        server_set.spawn(async move {
            let _ = sw_transport::serve(listener, router, async move {
                let _ = stop_rx.wait_for(|&s| s).await;
            })
            .await;
        });

        let stream = UnixStream::connect(&api_sock).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        let mut conn_set = JoinSet::new();
        conn_set.spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method(Method::GET)
            .uri("/v1/mobile/sessions")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let _ = resp.into_body().collect().await;
        drop(sender);
        conn_set.abort_all();
        while conn_set.join_next().await.is_some() {}
        let _ = stop_tx.send(true);
        while server_set.join_next().await.is_some() {}
    }

    #[test]
    fn into_configured_network_preserves_instance_and_boot_id() {
        let cfg = MobileNetworkConfig {
            instance: "mob-inst-1".into(),
            boot_id: "boot-1".into(),
        };
        match into_configured_network(cfg) {
            sw_family_network::ConfiguredNetwork::MobileAdbReverse(kind) => {
                assert_eq!(kind.instance, "mob-inst-1");
                assert_eq!(kind.boot_id, "boot-1");
            }
            other => panic!("expected MobileAdbReverse, got {other:?}"),
        }
    }
}
